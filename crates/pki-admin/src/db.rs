//! 模板数据库访问：默认 SQLite，可切换到 PostgreSQL / MySQL。
//!
//! 持有独立 tokio runtime，向管理端暴露阻塞方法；
//! 远程数据库连接失败时回退 SQLite，并在 `warning` 中说明原因。

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sqlx::any::{install_default_drivers, AnyPoolOptions};
use sqlx::{AnyPool, Row};
use tokio::runtime::Runtime;

use crate::config::{self, DbConfig, DbKind};

const SCHEMA_VERSION: i32 = 1;

const MIGRATIONS_TABLE: &str = "CREATE TABLE IF NOT EXISTS pki_schema_migrations (\
     version INTEGER NOT NULL PRIMARY KEY)";

const SQLITE_TEMPLATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS certificate_template (\
     id INTEGER PRIMARY KEY AUTOINCREMENT, \
     name TEXT NOT NULL UNIQUE, \
     asn1 TEXT NOT NULL, \
     description TEXT, \
     created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, \
     updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)";

const POSTGRES_TEMPLATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS certificate_template (\
     name VARCHAR(255) PRIMARY KEY, \
     asn1 TEXT NOT NULL, \
     updated_at VARCHAR(32) NOT NULL)";

const MYSQL_TEMPLATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS certificate_template (\
     name VARCHAR(255) PRIMARY KEY, \
     asn1 LONGTEXT NOT NULL, \
     updated_at VARCHAR(32) NOT NULL)";

/// 默认 SQLite 文件：用户数据目录下的 `pki.db`。
pub fn default_db_path() -> Result<PathBuf, String> {
    Ok(config::data_dir()?.join("pki.db"))
}

fn sqlite_url() -> Result<String, String> {
    let path = default_db_path()?;
    Ok(format!(
        "sqlite:{}?mode=rwc",
        path.to_string_lossy().replace('\\', "/")
    ))
}

fn template_ddl(kind: DbKind) -> &'static str {
    match kind {
        DbKind::Sqlite => SQLITE_TEMPLATE_TABLE,
        DbKind::Postgres => POSTGRES_TEMPLATE_TABLE,
        DbKind::Mysql => MYSQL_TEMPLATE_TABLE,
    }
}

async fn migrate(pool: &AnyPool, kind: DbKind) -> Result<(), sqlx::Error> {
    sqlx::query(MIGRATIONS_TABLE).execute(pool).await?;
    let row = sqlx::query("SELECT COALESCE(MAX(version), 0) AS version FROM pki_schema_migrations")
        .fetch_one(pool)
        .await?;
    let version: i32 = row.try_get("version")?;
    if version < SCHEMA_VERSION {
        sqlx::query(template_ddl(kind)).execute(pool).await?;
        // 当前只有 v1；新增迁移时追加 `if version < N` 分支。
        sqlx::query("INSERT INTO pki_schema_migrations (version) VALUES (1)")
            .execute(pool)
            .await?;
    }
    Ok(())
}

async fn open_pool(kind: DbKind, url: &str) -> Result<AnyPool, String> {
    install_default_drivers();
    let pool = AnyPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(url)
        .await
        .map_err(|e| format!("连接{}失败：{e}", kind.label()))?;
    if kind == DbKind::Sqlite {
        let _ = sqlx::query("PRAGMA journal_mode = WAL")
            .fetch_optional(&pool)
            .await;
        let _ = sqlx::query("PRAGMA busy_timeout = 5000")
            .execute(&pool)
            .await;
    }
    Ok(pool)
}

/// 模板数据库（SQLite / PostgreSQL / MySQL）。
pub struct TemplateDb {
    rt: Runtime,
    pool: Option<AnyPool>,
    config: DbConfig,
    active: DbKind,
    pub error: Option<String>,
    pub warning: Option<String>,
}

impl TemplateDb {
    /// 读取配置并连接；远程失败时回退 SQLite。
    pub fn connect() -> Self {
        let (config, load_warning) = match config::load() {
            Ok(config) => (config, None),
            Err(error) => (DbConfig::default(), Some(error)),
        };
        let password = if config.kind.is_remote() {
            match config::load_password() {
                Ok(password) => password,
                Err(error) => {
                    return Self::fallback_sqlite(config, format!("{error}；已回退 SQLite"));
                }
            }
        } else {
            None
        };
        match Self::try_connect(&config, password.as_deref()) {
            Ok(mut db) => {
                if let Some(warning) = load_warning {
                    db.warning = Some(warning);
                }
                db
            }
            Err(error) => Self::fallback_sqlite(
                config.clone(),
                format!("{} 连接失败，已回退 SQLite：{error}", config.kind.label()),
            ),
        }
    }

    /// 按给定配置连接，失败时回退 SQLite（供设置页“保存并重连”使用）。
    pub fn connect_with_fallback(config: DbConfig, password: Option<&str>) -> Self {
        match Self::try_connect(&config, password) {
            Ok(db) => db,
            Err(error) => Self::fallback_sqlite(
                config.clone(),
                format!("{} 连接失败，已回退 SQLite：{error}", config.kind.label()),
            ),
        }
    }

    fn try_connect(config: &DbConfig, password: Option<&str>) -> Result<Self, String> {
        let rt = Runtime::new().map_err(|e| format!("创建 tokio runtime 失败：{e}"))?;
        let url = if config.kind == DbKind::Sqlite {
            sqlite_url()?
        } else {
            let password = password.ok_or_else(|| "未找到数据库密码".to_owned())?;
            config::connection_url(config.kind, &config.url, password)?
        };
        let pool = rt.block_on(open_pool(config.kind, &url))?;
        rt.block_on(migrate(&pool, config.kind))
            .map_err(|e| format!("初始化{} schema 失败：{e}", config.kind.label()))?;
        Ok(Self {
            rt,
            pool: Some(pool),
            config: config.clone(),
            active: config.kind,
            error: None,
            warning: None,
        })
    }

    /// 启动时远程库占位：先用 SQLite 保证窗口立即可用，随后后台尝试远程连接。
    pub fn connect_sqlite_stub(config: DbConfig) -> Self {
        Self::fallback_sqlite(config, "正在连接远程数据库…".to_owned())
    }

    /// 仅测试连接，不创建 schema。
    pub fn test_connection(config: &DbConfig, password: Option<&str>) -> Result<(), String> {
        let rt = Runtime::new().map_err(|e| format!("创建 tokio runtime 失败：{e}"))?;
        let url = if config.kind == DbKind::Sqlite {
            sqlite_url()?
        } else {
            let password = password.ok_or_else(|| "未找到数据库密码".to_owned())?;
            config::connection_url(config.kind, &config.url, password)?
        };
        rt.block_on(async {
            let pool = open_pool(config.kind, &url).await?;
            sqlx::query("SELECT 1")
                .fetch_one(&pool)
                .await
                .map_err(|e| format!("测试查询失败：{e}"))?;
            pool.close().await;
            Ok::<(), String>(())
        })
    }

    fn fallback_sqlite(config: DbConfig, warning: String) -> Self {
        let rt = Runtime::new().expect("创建 tokio runtime 失败");
        let result = rt.block_on(async {
            let url = sqlite_url()?;
            let pool = open_pool(DbKind::Sqlite, &url).await?;
            migrate(&pool, DbKind::Sqlite)
                .await
                .map_err(|e| format!("初始化 SQLite schema 失败：{e}"))?;
            Ok::<AnyPool, String>(pool)
        });
        match result {
            Ok(pool) => Self {
                rt,
                pool: Some(pool),
                config,
                active: DbKind::Sqlite,
                error: None,
                warning: Some(warning),
            },
            Err(error) => Self {
                rt,
                pool: None,
                config,
                active: DbKind::Sqlite,
                error: Some(error.clone()),
                warning: Some(format!("{warning}；{error}")),
            },
        }
    }

    pub fn active(&self) -> DbKind {
        self.active
    }

    pub fn config(&self) -> &DbConfig {
        &self.config
    }

    fn pool(&self) -> Result<&AnyPool, String> {
        self.pool.as_ref().ok_or_else(|| {
            self.error
                .clone()
                .unwrap_or_else(|| "数据库未连接".to_owned())
        })
    }

    /// 确保迁移表/模板表存在。
    pub fn ensure_table(&self) -> Result<(), String> {
        let pool = self.pool()?;
        self.rt
            .block_on(migrate(pool, self.active))
            .map_err(|e| e.to_string())
    }

    /// 列出全部模板（名称, ASN.1）。
    pub fn list(&self) -> Result<Vec<(String, String)>, String> {
        let pool = self.pool()?;
        self.rt
            .block_on(async {
                let rows = sqlx::query("SELECT name, asn1 FROM certificate_template ORDER BY name")
                    .fetch_all(pool)
                    .await?;
                rows.into_iter()
                    .map(|row| {
                        Ok((
                            row.try_get::<String, _>("name")?,
                            row.try_get::<String, _>("asn1")?,
                        ))
                    })
                    .collect::<Result<Vec<_>, sqlx::Error>>()
            })
            .map_err(|e| e.to_string())
    }

    /// 读取单个模板的 ASN.1 字符串。
    pub fn get(&self, name: &str) -> Result<Option<String>, String> {
        let pool = self.pool()?;
        let sql = match self.active {
            DbKind::Postgres => "SELECT asn1 FROM certificate_template WHERE name = $1",
            _ => "SELECT asn1 FROM certificate_template WHERE name = ?",
        };
        self.rt
            .block_on(async {
                sqlx::query(sql)
                    .bind(name)
                    .fetch_optional(pool)
                    .await?
                    .map(|row| row.try_get::<String, _>("asn1"))
                    .transpose()
            })
            .map_err(|e| e.to_string())
    }

    /// 保存（按 name 更新，不存在则插入）。
    pub fn save(&self, name: &str, asn1: &str) -> Result<(), String> {
        let pool = self.pool()?;
        let update_sql = match self.active {
            DbKind::Postgres => {
                "UPDATE certificate_template SET asn1 = $1, updated_at = $2 WHERE name = $3"
            }
            _ => "UPDATE certificate_template SET asn1 = ?, updated_at = ? WHERE name = ?",
        };
        let insert_sql = match self.active {
            DbKind::Postgres => {
                "INSERT INTO certificate_template (name, asn1, updated_at) VALUES ($1, $2, $3)"
            }
            _ => "INSERT INTO certificate_template (name, asn1, updated_at) VALUES (?, ?, ?)",
        };
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs()
            .to_string();
        self.rt
            .block_on(async {
                let updated = sqlx::query(update_sql)
                    .bind(asn1)
                    .bind(&stamp)
                    .bind(name)
                    .execute(pool)
                    .await?
                    .rows_affected();
                if updated == 0 {
                    if let Err(insert_error) = sqlx::query(insert_sql)
                        .bind(name)
                        .bind(asn1)
                        .bind(&stamp)
                        .execute(pool)
                        .await
                    {
                        // 并发插入冲突时再尝试一次更新。
                        let retried = sqlx::query(update_sql)
                            .bind(asn1)
                            .bind(&stamp)
                            .bind(name)
                            .execute(pool)
                            .await?
                            .rows_affected();
                        if retried == 0 {
                            return Err(insert_error);
                        }
                    }
                }
                Ok(())
            })
            .map_err(|e| e.to_string())
    }

    /// 删除模板。
    pub fn delete(&self, name: &str) -> Result<(), String> {
        let pool = self.pool()?;
        let sql = match self.active {
            DbKind::Postgres => "DELETE FROM certificate_template WHERE name = $1",
            _ => "DELETE FROM certificate_template WHERE name = ?",
        };
        self.rt
            .block_on(async {
                sqlx::query(sql).bind(name).execute(pool).await?;
                Ok::<(), sqlx::Error>(())
            })
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory_pool() -> (Runtime, AnyPool) {
        let rt = Runtime::new().unwrap();
        install_default_drivers();
        let pool = rt
            .block_on(
                AnyPoolOptions::new()
                    .max_connections(1)
                    .connect("sqlite::memory:"),
            )
            .unwrap();
        (rt, pool)
    }

    #[test]
    fn migrate_sets_version_and_is_idempotent() {
        let (rt, pool) = memory_pool();
        rt.block_on(async {
            migrate(&pool, DbKind::Sqlite).await.unwrap();
            let row = sqlx::query("SELECT MAX(version) AS version FROM pki_schema_migrations")
                .fetch_one(&pool)
                .await
                .unwrap();
            let version: i32 = row.try_get("version").unwrap();
            assert_eq!(version, SCHEMA_VERSION);

            migrate(&pool, DbKind::Sqlite).await.unwrap();
            let count: i32 = sqlx::query("SELECT COUNT(*) AS count FROM certificate_template")
                .fetch_one(&pool)
                .await
                .unwrap()
                .try_get("count")
                .unwrap();
            assert_eq!(count, 0);
        });
    }

    #[test]
    fn migrate_upgrades_legacy_database_without_losing_rows() {
        let (rt, pool) = memory_pool();
        rt.block_on(async {
            sqlx::query(SQLITE_TEMPLATE_TABLE)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("INSERT INTO certificate_template (name, asn1) VALUES (?, ?)")
                .bind("legacy")
                .bind("{}")
                .execute(&pool)
                .await
                .unwrap();

            migrate(&pool, DbKind::Sqlite).await.unwrap();
            let name: String = sqlx::query("SELECT name FROM certificate_template LIMIT 1")
                .fetch_one(&pool)
                .await
                .unwrap()
                .try_get("name")
                .unwrap();
            assert_eq!(name, "legacy");
        });
    }

    #[test]
    fn dialect_ddl_is_provider_specific() {
        assert!(template_ddl(DbKind::Postgres).contains("VARCHAR(255) PRIMARY KEY"));
        assert!(template_ddl(DbKind::Mysql).contains("LONGTEXT"));
        assert!(template_ddl(DbKind::Sqlite).contains("AUTOINCREMENT"));
    }
}
