//! 模板数据库访问（SQLite）。
//!
//! 持有独立 tokio runtime，向 Tauri / GPUI 暴露阻塞方法；
//! Tauri 侧用 `spawn_blocking` 包装，GPUI 侧直接调用。

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::SqlitePool;
use tokio::runtime::Runtime;

const APP_DIR_NAME: &str = "rust-openssl-pki";
const SCHEMA_VERSION: i64 = 1;

const CREATE_TEMPLATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS certificate_template (\
     id INTEGER PRIMARY KEY AUTOINCREMENT, \
     name TEXT NOT NULL UNIQUE, \
     asn1 TEXT NOT NULL, \
     description TEXT, \
     created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, \
     updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)";

/// 按 `PRAGMA user_version` 执行 schema 迁移。
async fn migrate(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(pool)
        .await?;
    if version < SCHEMA_VERSION {
        sqlx::query(CREATE_TEMPLATE_TABLE).execute(pool).await?;
        // 当前只有 v1；新增迁移时在此追加 `if version < N` 分支并更新常量。
        sqlx::query("PRAGMA user_version = 1").execute(pool).await?;
    }
    Ok(())
}

/// 默认数据库路径：用户数据目录下的 `pki.db`。
///
/// Windows: `%APPDATA%\rust-openssl-pki\pki.db`
/// Linux: `$XDG_DATA_HOME/rust-openssl-pki/pki.db`（或 `~/.local/share/...`）
/// macOS: `~/Library/Application Support/rust-openssl-pki/pki.db`
pub fn default_db_path() -> Result<PathBuf, String> {
    let base = dirs::data_dir().ok_or_else(|| "无法确定用户数据目录".to_owned())?;
    let dir = base.join(APP_DIR_NAME);
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建数据目录失败：{e}"))?;
    Ok(dir.join("pki.db"))
}

fn build_options() -> Result<SqliteConnectOptions, String> {
    let options = match std::env::var("DATABASE_URL") {
        Ok(url) => {
            SqliteConnectOptions::from_str(&url).map_err(|e| format!("DATABASE_URL 无效：{e}"))?
        }
        Err(_) => SqliteConnectOptions::new().filename(default_db_path()?),
    };
    Ok(options
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5)))
}

/// 模板数据库（持有 tokio runtime + 连接池）。
pub struct TemplateDb {
    rt: Runtime,
    pool: Option<SqlitePool>,
    /// 连接配置错误（为空表示已配置）。
    pub error: Option<String>,
}

impl TemplateDb {
    /// 读取 `.env` 的 `DATABASE_URL`；未设置时使用用户数据目录下的 `pki.db`。
    pub fn connect() -> Self {
        let _ = dotenvy::dotenv();
        let rt = Runtime::new().expect("创建 tokio runtime 失败");

        let (pool, error) = {
            let _guard = rt.enter();
            match build_options() {
                Ok(options) => {
                    let pool = SqlitePoolOptions::new()
                        .max_connections(2)
                        .connect_lazy_with(options);
                    (Some(pool), None)
                }
                Err(e) => (None, Some(e)),
            }
        };

        Self { rt, pool, error }
    }

    fn pool(&self) -> Result<&SqlitePool, String> {
        self.pool.as_ref().ok_or_else(|| {
            self.error
                .clone()
                .unwrap_or_else(|| "未连接数据库".to_owned())
        })
    }

    /// 确保模板表存在，并按需执行 schema 迁移。
    pub fn ensure_table(&self) -> Result<(), String> {
        let pool = self.pool()?;
        self.rt.block_on(migrate(pool)).map_err(|e| e.to_string())
    }

    /// 列出全部模板（名称, ASN.1）。
    pub fn list(&self) -> Result<Vec<(String, String)>, String> {
        let pool = self.pool()?;
        self.rt
            .block_on(async {
                sqlx::query_as::<_, (String, String)>(
                    "SELECT name, asn1 FROM certificate_template ORDER BY name",
                )
                .fetch_all(pool)
                .await
            })
            .map_err(|e| e.to_string())
    }

    /// 保存（按 name upsert）。
    pub fn save(&self, name: &str, asn1: &str) -> Result<(), String> {
        let pool = self.pool()?;
        self.rt
            .block_on(async {
                sqlx::query(
                    "INSERT INTO certificate_template (name, asn1) VALUES (?, ?) \
                     ON CONFLICT (name) DO UPDATE SET asn1 = excluded.asn1, updated_at = CURRENT_TIMESTAMP",
                )
                .bind(name)
                .bind(asn1)
                .execute(pool)
                .await
            })
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// 读取单个模板的 ASN.1 字符串。
    pub fn get(&self, name: &str) -> Result<Option<String>, String> {
        let pool = self.pool()?;
        self.rt
            .block_on(async {
                sqlx::query_scalar::<_, String>(
                    "SELECT asn1 FROM certificate_template WHERE name = ?",
                )
                .bind(name)
                .fetch_optional(pool)
                .await
            })
            .map_err(|e| e.to_string())
    }

    /// 删除模板。
    pub fn delete(&self, name: &str) -> Result<(), String> {
        let pool = self.pool()?;
        self.rt
            .block_on(async {
                sqlx::query("DELETE FROM certificate_template WHERE name = ?")
                    .bind(name)
                    .execute(pool)
                    .await
            })
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn memory_pool() -> SqlitePool {
        let options = SqliteConnectOptions::new().in_memory(true);
        SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap()
    }

    #[test]
    fn migrate_sets_user_version_and_is_idempotent() {
        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let pool = memory_pool().await;

            migrate(&pool).await.unwrap();
            let version: i64 = sqlx::query_scalar("PRAGMA user_version")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION);

            migrate(&pool).await.unwrap();
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM certificate_template")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(count, 0);
        });
    }

    #[test]
    fn migrate_upgrades_legacy_database_without_losing_rows() {
        let rt = Runtime::new().unwrap();
        rt.block_on(async {
            let pool = memory_pool().await;
            sqlx::query(CREATE_TEMPLATE_TABLE)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("INSERT INTO certificate_template (name, asn1) VALUES (?, ?)")
                .bind("legacy")
                .bind("{}")
                .execute(&pool)
                .await
                .unwrap();

            migrate(&pool).await.unwrap();
            let version: i64 = sqlx::query_scalar("PRAGMA user_version")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION);
            let name: String = sqlx::query_scalar("SELECT name FROM certificate_template LIMIT 1")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(name, "legacy");
        });
    }
}
