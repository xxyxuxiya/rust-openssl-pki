//! 数据库连接配置：非敏感信息写入用户目录，密码存入系统凭据。

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

const APP_DIR_NAME: &str = "rust-openssl-pki";
const KEYRING_SERVICE: &str = "rust-openssl-pki";
const KEYRING_USER: &str = "database-password";

/// 当前支持的数据库类型。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DbKind {
    #[default]
    Sqlite,
    Postgres,
    Mysql,
}

impl DbKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Sqlite => "SQLite",
            Self::Postgres => "PostgreSQL",
            Self::Mysql => "MySQL",
        }
    }

    pub fn is_remote(self) -> bool {
        !matches!(self, Self::Sqlite)
    }

    pub fn default_url(self) -> &'static str {
        match self {
            Self::Sqlite => "",
            Self::Postgres => "postgres://user@127.0.0.1:5432/pki",
            Self::Mysql => "mysql://user@127.0.0.1:3306/pki",
        }
    }
}

/// 不含密码的数据库配置。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DbConfig {
    pub kind: DbKind,
    pub url: String,
}

pub fn data_dir() -> Result<PathBuf, String> {
    let base = dirs::data_dir().ok_or_else(|| "无法确定用户数据目录".to_owned())?;
    let dir = base.join(APP_DIR_NAME);
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建数据目录失败：{e}"))?;
    Ok(dir)
}

pub fn config_path() -> Result<PathBuf, String> {
    Ok(data_dir()?.join("config.json"))
}

pub fn load() -> Result<DbConfig, String> {
    let path = config_path()?;
    if !path.exists() {
        return Ok(DbConfig::default());
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("读取配置失败：{e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("解析配置失败：{e}"))
}

pub fn save(config: &DbConfig) -> Result<(), String> {
    let path = config_path()?;
    let text = serde_json::to_string_pretty(config).map_err(|e| format!("序列化配置失败：{e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("写入配置失败：{e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("保存配置失败：{e}"))
}

fn keyring_entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER).map_err(|e| format!("系统凭据不可用：{e}"))
}

fn is_missing(err: &keyring::Error) -> bool {
    matches!(err, keyring::Error::NoEntry)
}

pub fn load_password() -> Result<Option<String>, String> {
    let entry = keyring_entry()?;
    match entry.get_password() {
        Ok(password) => Ok(Some(password)),
        Err(error) if is_missing(&error) => Ok(None),
        Err(error) => Err(format!("读取系统凭据失败：{error}")),
    }
}

pub fn save_password(password: &str) -> Result<(), String> {
    keyring_entry()?
        .set_password(password)
        .map_err(|e| format!("写入系统凭据失败：{e}"))
}

pub fn delete_password() -> Result<(), String> {
    let entry = keyring_entry()?;
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(error) if is_missing(&error) => Ok(()),
        Err(error) => Err(format!("删除系统凭据失败：{error}")),
    }
}

/// 校验 URL 与数据库类型是否匹配；URL 中不应包含密码。
pub fn validate_url(kind: DbKind, url: &str) -> Result<(), String> {
    if kind == DbKind::Sqlite {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let parsed = url::Url::parse(trimmed).map_err(|e| format!("连接 URL 无效：{e}"))?;
        if parsed.scheme() != "sqlite" {
            return Err("SQLite 的连接 URL scheme 应为 sqlite".to_owned());
        }
        return Ok(());
    }
    let parsed = url::Url::parse(url).map_err(|e| format!("连接 URL 无效：{e}"))?;
    let scheme = parsed.scheme();
    let scheme_ok = match kind {
        DbKind::Sqlite => true,
        DbKind::Postgres => scheme == "postgres" || scheme == "postgresql",
        DbKind::Mysql => scheme == "mysql" || scheme == "mariadb",
    };
    if !scheme_ok {
        return Err(format!(
            "{} 的连接 URL scheme 应为 {}",
            kind.label(),
            match kind {
                DbKind::Postgres => "postgres/postgresql",
                DbKind::Mysql => "mysql/mariadb",
                DbKind::Sqlite => "sqlite",
            }
        ));
    }
    if parsed.host_str().unwrap_or("").is_empty() {
        return Err("连接 URL 缺少主机".to_owned());
    }
    if parsed.path().trim_matches('/').is_empty() {
        return Err("连接 URL 缺少数据库名".to_owned());
    }
    if parsed.username().is_empty() {
        return Err("连接 URL 缺少用户名".to_owned());
    }
    if parsed.password().is_some() {
        return Err("密码请填写在密码框，不要写进 URL".to_owned());
    }
    Ok(())
}

/// 把密码注入 URL，供 sqlx 使用。
pub fn connection_url(kind: DbKind, url: &str, password: &str) -> Result<String, String> {
    if kind == DbKind::Sqlite {
        return Ok(url.to_owned());
    }
    validate_url(kind, url)?;
    if password.is_empty() {
        return Err("请输入数据库密码".to_owned());
    }
    let mut parsed = url::Url::parse(url).map_err(|e| format!("连接 URL 无效：{e}"))?;
    parsed
        .set_password(Some(password))
        .map_err(|_| "无法写入数据库密码".to_owned())?;
    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip() {
        let config = DbConfig {
            kind: DbKind::Postgres,
            url: "postgres://user@localhost:5432/pki".to_owned(),
        };
        let text = serde_json::to_string(&config).unwrap();
        let parsed: DbConfig = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed.kind, DbKind::Postgres);
        assert_eq!(parsed.url, config.url);
    }

    #[test]
    fn connection_url_injects_password() {
        let url = connection_url(
            DbKind::Postgres,
            "postgres://user@localhost:5432/pki",
            "p@ss word",
        )
        .unwrap();
        assert!(url.contains("p%40ss%20word"));
        assert!(url.starts_with("postgres://user:"));
    }

    #[test]
    fn validate_rejects_wrong_scheme_and_embedded_password() {
        assert!(validate_url(DbKind::Mysql, "postgres://u@h/db").is_err());
        assert!(validate_url(DbKind::Postgres, "postgres://u:p@h/db").is_err());
        assert!(validate_url(DbKind::Postgres, "postgres://u@h/").is_err());
    }

    #[test]
    fn validate_sqlite_url() {
        assert!(validate_url(DbKind::Sqlite, "").is_ok());
        assert!(validate_url(DbKind::Sqlite, "sqlite://pki.db").is_ok());
        assert!(validate_url(DbKind::Sqlite, "postgres://u@h/db").is_err());
    }
}
