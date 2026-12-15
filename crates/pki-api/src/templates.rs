//! 签发模板查询与模板入参预览接口。

use std::fmt::Write as _;

use axum::extract::{Path, State};
use axum::Json;
use pki_core::template::{self, CertTemplate, TemplateInputs};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use crate::error::ApiError;
use crate::AppState;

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

/// 模板变量入参（与 `pki_core::template::TemplateInputs` 对应）。
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct TemplateInputsRequest {
    #[serde(default)]
    pub(crate) dn_values: Vec<String>,
    #[serde(default)]
    pub(crate) validity_days: Option<u64>,
    #[serde(default)]
    pub(crate) san_dns: Vec<String>,
    #[serde(default)]
    pub(crate) custom_oid_values: Vec<String>,
}

impl TemplateInputsRequest {
    pub(crate) fn into_inputs(self) -> TemplateInputs {
        TemplateInputs {
            dn_values: self.dn_values,
            validity_days: self.validity_days,
            san_dns: self.san_dns,
            custom_oid_values: self.custom_oid_values,
        }
    }
}

/// 模板中各变量的取值顺序，供客户端按模板调整入参。
#[derive(Debug, Serialize)]
pub(crate) struct RequiredInputsView {
    /// 需依次提供的 DN 属性名（对应 `inputs.dn_values`）。
    dn_values: Vec<String>,
    /// 是否需要提供 `inputs.validity_days`。
    validity_days: bool,
    /// 是否需要提供 `inputs.san_dns`（与模板固定 SAN 合并）。
    san_dns: bool,
    /// 需依次提供值的自定义 OID（对应 `inputs.custom_oid_values`）。
    custom_oid_values: Vec<String>,
}

/// 模板自定义 OID 视图。
#[derive(Debug, Serialize)]
pub(crate) struct CustomOidView {
    oid: String,
    value: String,
    critical: bool,
    variable: bool,
}

/// 模板完整视图。
#[derive(Debug, Serialize)]
pub(crate) struct TemplateView {
    name: String,
    fixed_dn: String,
    variable_dn: Vec<String>,
    validity_days: u64,
    variable_validity: bool,
    key_usage: Vec<String>,
    eku: Vec<String>,
    san_dns: Vec<String>,
    variable_san: bool,
    custom_oids: Vec<CustomOidView>,
    required_inputs: RequiredInputsView,
}

impl From<CertTemplate> for TemplateView {
    fn from(t: CertTemplate) -> Self {
        let required_inputs = RequiredInputsView {
            dn_values: t.variable_dn.clone(),
            validity_days: t.variable_validity,
            san_dns: t.variable_san,
            custom_oid_values: t
                .custom_oids
                .iter()
                .filter(|oid| oid.variable)
                .map(|oid| oid.oid.clone())
                .collect(),
        };
        let custom_oids = t
            .custom_oids
            .into_iter()
            .map(|oid| CustomOidView {
                oid: oid.oid,
                value: oid.value,
                critical: oid.critical,
                variable: oid.variable,
            })
            .collect();
        Self {
            name: t.name,
            fixed_dn: t.fixed_dn,
            variable_dn: t.variable_dn,
            validity_days: t.validity_days,
            variable_validity: t.variable_validity,
            key_usage: t.key_usage,
            eku: t.eku,
            san_dns: t.san_dns,
            variable_san: t.variable_san,
            custom_oids,
            required_inputs,
        }
    }
}

/// 模板列表响应。
#[derive(Debug, Serialize)]
pub(crate) struct TemplateListResponse {
    templates: Vec<TemplateView>,
}

/// 模板入参预览响应（用于在构造 CSR 前确认主体 DN 与扩展）。
#[derive(Debug, Serialize)]
pub(crate) struct TemplatePreviewResponse {
    template: String,
    subject_dn: String,
    validity_days: u64,
    key_usage: Vec<String>,
    eku: Vec<String>,
    san_dns: Vec<String>,
    san_ips: Vec<String>,
    custom_extensions: Vec<CustomExtensionPreview>,
}

/// 解析后的自定义扩展预览（值为 DER 编码的十六进制）。
#[derive(Debug, Serialize)]
pub(crate) struct CustomExtensionPreview {
    oid: String,
    critical: bool,
    value_hex: String,
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// 确保迁移表与模板表存在（与 `pki-admin` 的 SQLite schema v1 一致）。
pub(crate) async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(MIGRATIONS_TABLE).execute(pool).await?;
    let row = sqlx::query("SELECT COALESCE(MAX(version), 0) AS version FROM pki_schema_migrations")
        .fetch_one(pool)
        .await?;
    let version: i32 = row.try_get("version")?;
    if version < SCHEMA_VERSION {
        sqlx::query(SQLITE_TEMPLATE_TABLE).execute(pool).await?;
        sqlx::query("INSERT OR IGNORE INTO pki_schema_migrations (version) VALUES (1)")
            .execute(pool)
            .await?;
    }
    Ok(())
}

fn parse_template(name: &str, asn1: &str) -> Result<CertTemplate, ApiError> {
    template::from_asn1(asn1).map_err(|error| {
        tracing::error!(template = name, %error, "模板解析失败");
        ApiError::Internal(format!("模板 {name} 解析失败"))
    })
}

/// 读取单个模板；不存在时返回 `Ok(None)`。
pub(crate) async fn fetch_template(
    pool: &SqlitePool,
    name: &str,
) -> Result<Option<CertTemplate>, ApiError> {
    ensure_schema(pool)
        .await
        .map_err(|error| ApiError::database("初始化模板表", error))?;
    let asn1 =
        sqlx::query_scalar::<_, String>("SELECT asn1 FROM certificate_template WHERE name = ?")
            .bind(name)
            .fetch_optional(pool)
            .await
            .map_err(|error| ApiError::database("查询模板", error))?;
    match asn1 {
        Some(asn1) => parse_template(name, &asn1).map(Some),
        None => Ok(None),
    }
}

/// `GET /api/v1/templates`：列出全部签发模板及其入参要求。
pub(crate) async fn list_templates(
    State(state): State<AppState>,
) -> Result<Json<TemplateListResponse>, ApiError> {
    ensure_schema(&state.db)
        .await
        .map_err(|error| ApiError::database("初始化模板表", error))?;
    let rows = sqlx::query("SELECT name, asn1 FROM certificate_template ORDER BY name")
        .fetch_all(&state.db)
        .await
        .map_err(|error| ApiError::database("查询模板列表", error))?;
    let mut templates = Vec::with_capacity(rows.len());
    for row in rows {
        let name: String = row
            .try_get("name")
            .map_err(|error| ApiError::database("读取模板", error))?;
        let asn1: String = row
            .try_get("asn1")
            .map_err(|error| ApiError::database("读取模板", error))?;
        templates.push(TemplateView::from(parse_template(&name, &asn1)?));
    }
    Ok(Json(TemplateListResponse { templates }))
}

/// `GET /api/v1/templates/{name}`：获取单个模板详情与入参要求。
pub(crate) async fn get_template(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<TemplateView>, ApiError> {
    let template = fetch_template(&state.db, &name)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("模板不存在：{name}")))?;
    Ok(Json(TemplateView::from(template)))
}

/// `POST /api/v1/templates/{name}/preview`：按模板合并入参，预览实际 DN 与扩展。
pub(crate) async fn preview_template(
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(request): Json<TemplateInputsRequest>,
) -> Result<Json<TemplatePreviewResponse>, ApiError> {
    let template = fetch_template(&state.db, &name)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("模板不存在：{name}")))?;
    let applied = template::apply(&template, &request.into_inputs())
        .map_err(|error| ApiError::BadRequest(format!("模板入参无效：{error}")))?;
    let options = applied.options;
    let response = TemplatePreviewResponse {
        template: name,
        subject_dn: applied.dn,
        validity_days: applied.validity_days,
        key_usage: options
            .key_usage
            .iter()
            .map(|kind| kind.name().to_owned())
            .collect(),
        eku: options
            .eku
            .iter()
            .map(|kind| kind.name().to_owned())
            .collect(),
        san_dns: options.san_dns,
        san_ips: options.san_ips.iter().map(ToString::to_string).collect(),
        custom_extensions: options
            .custom_extensions
            .iter()
            .map(|ext| CustomExtensionPreview {
                oid: ext.oid.to_string(),
                critical: ext.critical,
                value_hex: to_hex(&ext.value),
            })
            .collect(),
    };
    Ok(Json(response))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use serde_json::json;

    use crate::build_router;
    use crate::test_support::{
        insert_template, memory_pool, sample_template, send_json, state_without_ca,
    };

    #[tokio::test]
    async fn list_and_get_templates_expose_required_inputs() {
        let pool = memory_pool().await;
        insert_template(&pool, &sample_template()).await;
        let app = build_router(state_without_ca(pool));

        let (status, list) = send_json(app.clone(), Method::GET, "/api/v1/templates", None).await;
        assert_eq!(status, StatusCode::OK);
        let templates = list["templates"].as_array().unwrap();
        assert_eq!(templates.len(), 1);
        let entry = &templates[0];
        assert_eq!(entry["name"], "server");
        assert_eq!(entry["fixed_dn"], "O=Demo,C=CN");
        assert_eq!(entry["required_inputs"]["dn_values"], json!(["CN"]));
        assert_eq!(entry["required_inputs"]["validity_days"], true);
        assert_eq!(entry["required_inputs"]["san_dns"], true);
        assert_eq!(
            entry["required_inputs"]["custom_oid_values"],
            json!(["1.2.3.4.5"])
        );

        let (status, one) =
            send_json(app.clone(), Method::GET, "/api/v1/templates/server", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(one["name"], "server");
        assert_eq!(one["variable_dn"], json!(["CN"]));

        let (status, missing) =
            send_json(app, Method::GET, "/api/v1/templates/missing", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(missing["error"].as_str().unwrap().contains("missing"));
    }

    #[tokio::test]
    async fn preview_template_merges_inputs_and_rejects_invalid() {
        let pool = memory_pool().await;
        insert_template(&pool, &sample_template()).await;
        let app = build_router(state_without_ca(pool));

        let body = json!({
            "dn_values": ["leaf.example.com"],
            "validity_days": 30,
            "san_dns": ["alt.example.com"],
            "custom_oid_values": ["hello"]
        });
        let (status, preview) = send_json(
            app.clone(),
            Method::POST,
            "/api/v1/templates/server/preview",
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(preview["subject_dn"], "O=Demo,C=CN,CN=leaf.example.com");
        assert_eq!(preview["validity_days"], 30);
        assert_eq!(
            preview["key_usage"],
            json!(["DigitalSignature", "KeyEncipherment"])
        );
        assert_eq!(preview["eku"], json!(["ServerAuth"]));
        assert_eq!(
            preview["san_dns"],
            json!(["fixed.example.com", "alt.example.com"])
        );
        let ext = &preview["custom_extensions"][0];
        assert_eq!(ext["oid"], "1.2.3.4.5");
        assert_eq!(ext["critical"], false);
        assert_eq!(ext["value_hex"], "0C0568656C6C6F");

        let (status, error) = send_json(
            app,
            Method::POST,
            "/api/v1/templates/server/preview",
            Some(json!({ "validity_days": 30 })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(error["error"].as_str().unwrap().contains("DN 变量"));
    }
}
