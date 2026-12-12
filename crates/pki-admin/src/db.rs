//! 模板数据库访问（pki-admin 直连 PostgreSQL）。
//!
//! 通过 `.env` 的 `DATABASE_URL` 建延迟连接池；模板以 **ASN.1 结构文本**
//! 存入 `certificate_template.asn1`（由 pki-core 的 template 模块编解码）。

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

/// 模板数据库（持有 tokio runtime + 连接池）。
pub struct TemplateDb {
    rt: tokio::runtime::Runtime,
    pool: Option<PgPool>,
    /// 连接配置错误（为空表示已配置）。
    pub error: Option<String>,
}

impl TemplateDb {
    /// 读取 `.env` 的 `DATABASE_URL`，创建延迟连接池（不阻塞启动）。
    pub fn connect() -> Self {
        let _ = dotenvy::dotenv();
        let rt = tokio::runtime::Runtime::new().expect("创建 tokio runtime 失败");

        // `connect_lazy` 内部需要 Tokio 上下文，故在 guard 作用域内创建。
        let (pool, error) = {
            let _guard = rt.enter();
            match std::env::var("DATABASE_URL") {
                Ok(url) => match PgPoolOptions::new().max_connections(2).connect_lazy(&url) {
                    Ok(pool) => (Some(pool), None),
                    Err(e) => (None, Some(format!("DATABASE_URL 无效：{e}"))),
                },
                Err(_) => (None, Some("未设置 DATABASE_URL（.env）".to_owned())),
            }
        };

        Self { rt, pool, error }
    }

    fn pool(&self) -> Result<&PgPool, String> {
        self.pool.as_ref().ok_or_else(|| {
            self.error
                .clone()
                .unwrap_or_else(|| "未连接数据库".to_owned())
        })
    }

    /// 确保模板表存在。
    pub fn ensure_table(&self) -> Result<(), String> {
        let pool = self.pool()?;
        self.rt
            .block_on(async {
                sqlx::query(
                    "CREATE TABLE IF NOT EXISTS certificate_template (\
                     id BIGSERIAL PRIMARY KEY, \
                     name TEXT NOT NULL UNIQUE, \
                     asn1 TEXT NOT NULL, \
                     description TEXT, \
                     created_at TIMESTAMPTZ NOT NULL DEFAULT now(), \
                     updated_at TIMESTAMPTZ NOT NULL DEFAULT now())",
                )
                .execute(pool)
                .await
            })
            .map(|_| ())
            .map_err(|e| e.to_string())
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
                    "INSERT INTO certificate_template (name, asn1) VALUES ($1, $2) \
                     ON CONFLICT (name) DO UPDATE SET asn1 = EXCLUDED.asn1, updated_at = now()",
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
                    "SELECT asn1 FROM certificate_template WHERE name = $1",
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
                sqlx::query("DELETE FROM certificate_template WHERE name = $1")
                    .bind(name)
                    .execute(pool)
                    .await
            })
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}
