//! CSR 签发接口：支持手动扩展参数与签发模板两种模式。

use std::net::IpAddr;

use axum::extract::State;
use axum::Json;
use pki_core::pki::{self, LocalKey};
use pki_core::template;
use pki_core::utils::x509::{self, EkuKind, KeyUsageKind, LeafOptions};
use serde::{Deserialize, Serialize};

use crate::error::ApiError;
use crate::templates::{fetch_template, TemplateInputsRequest};
use crate::AppState;

const ENV_CA_CERT: &str = "PKI_CA_CERT";
const ENV_CA_KEY: &str = "PKI_CA_KEY";
const ENV_CA_CHAIN: &str = "PKI_CA_CHAIN";

const DEFAULT_VALIDITY_DAYS: u64 = 365;

/// 启动时加载的签发 CA（证书 + 私钥 + 可选证书链）。
pub(crate) struct SigningCa {
    pub(crate) key: LocalKey,
    pub(crate) cert_pem: String,
    pub(crate) chain_pem: Vec<String>,
    pub(crate) subject_dn: String,
}

fn optional_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn split_pem_certs(text: &str) -> Vec<String> {
    let mut certs = Vec::new();
    let mut current = String::new();
    let mut inside = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            inside = true;
            current.clear();
        }
        if inside {
            current.push_str(trimmed);
            current.push('\n');
        }
        if inside && trimmed == "-----END CERTIFICATE-----" {
            inside = false;
            certs.push(std::mem::take(&mut current));
        }
    }
    certs
}

fn read_ca_cert(cert_path: &str) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(cert_path)
        .map_err(|error| format!("读取 CA 证书失败（{cert_path}）：{error}"))?;
    let certs = split_pem_certs(&text);
    if certs.is_empty() {
        return Err(format!("CA 证书文件没有有效证书：{cert_path}"));
    }
    Ok(certs)
}

fn read_ca_chain() -> Result<Vec<String>, String> {
    let Some(chain_path) = optional_env(ENV_CA_CHAIN) else {
        return Ok(Vec::new());
    };
    let text = std::fs::read_to_string(&chain_path)
        .map_err(|error| format!("读取 CA 证书链失败（{chain_path}）：{error}"))?;
    let certs = split_pem_certs(&text);
    if certs.is_empty() {
        return Err(format!("CA 证书链文件没有有效证书：{chain_path}"));
    }
    Ok(certs)
}

/// 从环境变量加载并校验签发 CA。
///
/// `PKI_CA_CERT`：CA 证书 PEM 路径（若文件含多张证书，首张为签发证书，其余并入链）；
/// `PKI_CA_KEY`：CA 私钥 PEM 路径（未加密）；
/// `PKI_CA_CHAIN`：可选，附加证书链 PEM 路径。
pub(crate) fn load_signing_ca() -> Result<SigningCa, String> {
    let (cert_path, key_path) = match (optional_env(ENV_CA_CERT), optional_env(ENV_CA_KEY)) {
        (None, None) => {
            return Err(format!(
                "未配置签发 CA（请设置 {ENV_CA_CERT} 与 {ENV_CA_KEY}）"
            ));
        }
        (Some(cert), Some(key)) => (cert, key),
        _ => return Err(format!("{ENV_CA_CERT} 与 {ENV_CA_KEY} 必须同时设置")),
    };
    let mut chain_pem = read_ca_cert(&cert_path)?;
    let cert_pem = chain_pem[0].clone();
    let mut extra_chain = read_ca_chain()?;
    chain_pem.append(&mut extra_chain);

    let key_text = std::fs::read_to_string(&key_path)
        .map_err(|error| format!("读取 CA 私钥失败（{key_path}）：{error}"))?;
    let key = pki::key_from_pem(&key_text).map_err(|error| format!("解析 CA 私钥失败：{error}"))?;
    let meta =
        pki::cert_metadata(&cert_pem).map_err(|error| format!("解析 CA 证书失败：{error}"))?;
    if !meta.is_ca {
        return Err("CA 证书 BasicConstraints 未标记 CA=true".to_owned());
    }
    let matches = pki::key_matches_cert(&key, &cert_pem)
        .map_err(|error| format!("校验 CA 密钥对失败：{error}"))?;
    if !matches {
        return Err("CA 私钥与证书公钥不匹配".to_owned());
    }
    Ok(SigningCa {
        key,
        cert_pem,
        chain_pem,
        subject_dn: meta.subject_dn,
    })
}

/// 签发请求体：`template` 为空时使用手动参数，否则按模板入参合并。
#[derive(Debug, Deserialize)]
pub(crate) struct IssueRequest {
    pub(crate) csr_pem: String,
    /// 模板名；选择后必须通过 `inputs` 传参。
    #[serde(default)]
    pub(crate) template: Option<String>,
    /// 模板变量入参（仅模板模式）。
    #[serde(default)]
    pub(crate) inputs: Option<TemplateInputsRequest>,
    /// 手动模式：有效期（天），默认 365。
    #[serde(default)]
    pub(crate) validity_days: Option<u64>,
    /// 手动模式：KeyUsage 列表，默认 `DigitalSignature`、`KeyEncipherment`。
    #[serde(default)]
    pub(crate) key_usage: Option<Vec<String>>,
    /// 手动模式：EKU 列表，默认 `ServerAuth`。
    #[serde(default)]
    pub(crate) eku: Option<Vec<String>>,
    /// 手动模式：SAN DNS 列表。
    #[serde(default)]
    pub(crate) san_dns: Option<Vec<String>>,
    /// 手动模式：SAN IP 列表。
    #[serde(default)]
    pub(crate) san_ips: Option<Vec<String>>,
}

/// 签发响应。
#[derive(Debug, Serialize)]
pub(crate) struct IssueResponse {
    serial: String,
    subject_dn: String,
    issuer_dn: String,
    not_before_unix: i64,
    not_after_unix: i64,
    certificate_pem: String,
    /// 签发 CA 证书及附加链（顺序：签发 CA、上级 CA…）。
    chain_pem: Vec<String>,
}

fn signing_ca(state: &AppState) -> Result<&SigningCa, ApiError> {
    match &*state.ca {
        Ok(ca) => Ok(ca),
        Err(message) => Err(ApiError::ServiceUnavailable(message.clone())),
    }
}

fn parse_key_usage(values: Option<&Vec<String>>) -> Result<Vec<KeyUsageKind>, ApiError> {
    let Some(values) = values else {
        return Ok(vec![
            KeyUsageKind::DigitalSignature,
            KeyUsageKind::KeyEncipherment,
        ]);
    };
    values
        .iter()
        .map(|value| {
            let value = value.trim();
            KeyUsageKind::from_name(value)
                .ok_or_else(|| ApiError::BadRequest(format!("未知 KeyUsage：{value}")))
        })
        .collect()
}

fn parse_eku(values: Option<&Vec<String>>) -> Result<Vec<EkuKind>, ApiError> {
    let Some(values) = values else {
        return Ok(vec![EkuKind::ServerAuth]);
    };
    values
        .iter()
        .map(|value| {
            let value = value.trim();
            EkuKind::from_name(value)
                .ok_or_else(|| ApiError::BadRequest(format!("未知 EKU：{value}")))
        })
        .collect()
}

fn clean_dns(values: Option<&Vec<String>>) -> Vec<String> {
    values
        .map(|list| {
            list.iter()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_san_ips(values: Option<&Vec<String>>) -> Result<Vec<IpAddr>, ApiError> {
    let mut out = Vec::new();
    let Some(list) = values else {
        return Ok(out);
    };
    for value in list {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        out.push(
            value
                .parse::<IpAddr>()
                .map_err(|_| ApiError::BadRequest(format!("非法 SAN IP：{value}")))?,
        );
    }
    Ok(out)
}

fn manual_params(request: &IssueRequest) -> Result<(u64, LeafOptions), ApiError> {
    if request.inputs.is_some() {
        return Err(ApiError::BadRequest("未选择模板时不要传 inputs".to_owned()));
    }
    let validity_days = request.validity_days.unwrap_or(DEFAULT_VALIDITY_DAYS);
    if validity_days == 0 {
        return Err(ApiError::BadRequest("有效期必须大于 0 天".to_owned()));
    }
    let options = LeafOptions {
        key_usage: parse_key_usage(request.key_usage.as_ref())?,
        eku: parse_eku(request.eku.as_ref())?,
        san_dns: clean_dns(request.san_dns.as_ref()),
        san_ips: parse_san_ips(request.san_ips.as_ref())?,
        custom_extensions: Vec::new(),
    };
    Ok((validity_days, options))
}

fn has_manual_fields(request: &IssueRequest) -> bool {
    request.validity_days.is_some()
        || request.key_usage.is_some()
        || request.eku.is_some()
        || request.san_dns.is_some()
        || request.san_ips.is_some()
}

async fn template_params(
    state: &AppState,
    name: &str,
    request: &IssueRequest,
    csr_pem: &str,
) -> Result<(u64, LeafOptions), ApiError> {
    if has_manual_fields(request) {
        return Err(ApiError::BadRequest(
            "选择模板时请通过 inputs 传参，不要同时传手动扩展字段".to_owned(),
        ));
    }
    let template = fetch_template(&state.db, name)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("模板不存在：{name}")))?;
    let inputs = request.inputs.clone().unwrap_or_default().into_inputs();
    let applied = template::apply(&template, &inputs)
        .map_err(|error| ApiError::BadRequest(format!("模板入参无效：{error}")))?;
    if applied.validity_days == 0 {
        return Err(ApiError::BadRequest("有效期必须大于 0 天".to_owned()));
    }
    let csr_info = x509::parse_csr(csr_pem)
        .map_err(|error| ApiError::BadRequest(format!("CSR 无效：{error}")))?;
    let matches = pki::csr_subject_matches_dn(csr_pem, &applied.dn)
        .map_err(|error| ApiError::BadRequest(format!("CSR 主体 DN 无效：{error}")))?;
    if !matches {
        return Err(ApiError::BadRequest(format!(
            "CSR 主体 DN 与模板不一致：模板期望 {}，CSR 实际 {}",
            applied.dn, csr_info.subject_dn
        )));
    }
    Ok((applied.validity_days, applied.options))
}

async fn resolve_params(
    state: &AppState,
    request: &IssueRequest,
    csr_pem: &str,
) -> Result<(u64, LeafOptions), ApiError> {
    match request.template.as_deref() {
        None => manual_params(request),
        Some(name) => {
            let name = name.trim();
            if name.is_empty() {
                return Err(ApiError::BadRequest("template 不能为空".to_owned()));
            }
            template_params(state, name, request, csr_pem).await
        }
    }
}

/// `POST /api/v1/certificates/issue`：按 CSR 签发叶子证书。
pub(crate) async fn issue_certificate(
    State(state): State<AppState>,
    Json(request): Json<IssueRequest>,
) -> Result<Json<IssueResponse>, ApiError> {
    let csr_pem = request.csr_pem.trim();
    if csr_pem.is_empty() {
        return Err(ApiError::BadRequest("csr_pem 不能为空".to_owned()));
    }
    x509::parse_csr(csr_pem).map_err(|error| ApiError::BadRequest(format!("CSR 无效：{error}")))?;
    let (validity_days, options) = resolve_params(&state, &request, csr_pem).await?;
    let ca = signing_ca(&state)?;
    let cert_pem = pki::issue_with_ca_cert(&ca.key, &ca.cert_pem, csr_pem, validity_days, &options)
        .map_err(|error| ApiError::internal("签发证书", error))?;
    let meta =
        pki::cert_metadata(&cert_pem).map_err(|error| ApiError::internal("解析签发结果", error))?;
    Ok(Json(IssueResponse {
        serial: meta.serial_hex,
        subject_dn: meta.subject_dn,
        issuer_dn: meta.issuer_dn,
        not_before_unix: meta.not_before_unix,
        not_after_unix: meta.not_after_unix,
        certificate_pem: cert_pem,
        chain_pem: ca.chain_pem.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use pki_core::pki::{self, KeyAlgorithm};
    use serde_json::{json, Value};

    use crate::build_router;
    use crate::test_support::{
        insert_template, memory_pool, sample_template, send_json, state_with_ca, state_without_ca,
        test_ca,
    };

    fn leaf_csr(dn: &str) -> String {
        let key = pki::generate_key(KeyAlgorithm::EcP256).unwrap();
        pki::create_csr(&key, dn).unwrap()
    }

    fn custom_ext_value_hex(meta: &pki_core::utils::x509::CertMetadata, oid: &str) -> String {
        meta.custom_extensions
            .iter()
            .find(|ext| ext.oid == oid)
            .map(|ext| ext.value_hex.clone())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn template_issue_builds_certificate_with_template_extensions() {
        let pool = memory_pool().await;
        insert_template(&pool, &sample_template()).await;
        let app = build_router(state_with_ca(pool, test_ca()));
        let body = json!({
            "csr_pem": leaf_csr("O=Demo,C=CN,CN=leaf.example.com"),
            "template": "server",
            "inputs": {
                "dn_values": ["leaf.example.com"],
                "validity_days": 30,
                "san_dns": ["alt.example.com"],
                "custom_oid_values": ["hello"]
            }
        });
        let (status, response) =
            send_json(app, Method::POST, "/api/v1/certificates/issue", Some(body)).await;
        assert_eq!(status, StatusCode::OK);
        let cert_pem = response["certificate_pem"].as_str().unwrap();
        let meta = pki::cert_metadata(cert_pem).unwrap();
        assert_eq!(response["serial"], meta.serial_hex);
        assert!(meta.subject_dn.contains("leaf.example.com"));
        assert!(meta.issuer_dn.contains("API Test CA"));
        assert!(meta.key_usage.contains(&"DigitalSignature".to_owned()));
        assert!(meta.key_usage.contains(&"KeyEncipherment".to_owned()));
        assert_eq!(meta.extended_key_usage, vec!["ServerAuth".to_owned()]);
        assert!(meta
            .subject_alt_names
            .contains(&"DNS:fixed.example.com".to_owned()));
        assert!(meta
            .subject_alt_names
            .contains(&"DNS:alt.example.com".to_owned()));
        let custom_hex = custom_ext_value_hex(&meta, "1.2.3.4.5");
        assert!(custom_hex.contains("68656C6C6F"));
        assert_eq!(
            meta.not_after_unix - meta.not_before_unix,
            30 * 86_400 + 300
        );
        assert_eq!(response["chain_pem"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn manual_issue_applies_explicit_extensions() {
        let pool = memory_pool().await;
        let app = build_router(state_with_ca(pool, test_ca()));
        let body = json!({
            "csr_pem": leaf_csr("CN=manual.example.com,O=Demo,C=CN"),
            "validity_days": 10,
            "key_usage": ["DigitalSignature"],
            "eku": ["ClientAuth", "ServerAuth"],
            "san_dns": ["api.example.com"],
            "san_ips": ["127.0.0.1"]
        });
        let (status, response) =
            send_json(app, Method::POST, "/api/v1/certificates/issue", Some(body)).await;
        assert_eq!(status, StatusCode::OK);
        let meta = pki::cert_metadata(response["certificate_pem"].as_str().unwrap()).unwrap();
        assert_eq!(meta.key_usage, vec!["DigitalSignature".to_owned()]);
        assert_eq!(
            meta.extended_key_usage,
            vec!["ServerAuth".to_owned(), "ClientAuth".to_owned()]
        );
        assert!(meta
            .subject_alt_names
            .contains(&"DNS:api.example.com".to_owned()));
        assert!(meta.subject_alt_names.contains(&"IP:127.0.0.1".to_owned()));
        assert_eq!(
            meta.not_after_unix - meta.not_before_unix,
            10 * 86_400 + 300
        );
    }

    #[tokio::test]
    async fn manual_issue_uses_defaults_when_options_omitted() {
        let pool = memory_pool().await;
        let app = build_router(state_with_ca(pool, test_ca()));
        let body = json!({ "csr_pem": leaf_csr("CN=default.example.com,O=Demo,C=CN") });
        let (status, response) =
            send_json(app, Method::POST, "/api/v1/certificates/issue", Some(body)).await;
        assert_eq!(status, StatusCode::OK);
        let meta = pki::cert_metadata(response["certificate_pem"].as_str().unwrap()).unwrap();
        assert!(meta.key_usage.contains(&"DigitalSignature".to_owned()));
        assert!(meta.key_usage.contains(&"KeyEncipherment".to_owned()));
        assert_eq!(meta.extended_key_usage, vec!["ServerAuth".to_owned()]);
        assert_eq!(
            meta.not_after_unix - meta.not_before_unix,
            365 * 86_400 + 300
        );
    }

    #[tokio::test]
    async fn template_issue_rejects_dn_mismatch() {
        let pool = memory_pool().await;
        insert_template(&pool, &sample_template()).await;
        let app = build_router(state_with_ca(pool, test_ca()));
        let body = json!({
            "csr_pem": leaf_csr("CN=other.example.com,O=Demo,C=CN"),
            "template": "server",
            "inputs": {
                "dn_values": ["leaf.example.com"],
                "validity_days": 30,
                "san_dns": [],
                "custom_oid_values": ["hello"]
            }
        });
        let (status, response) =
            send_json(app, Method::POST, "/api/v1/certificates/issue", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(response["error"].as_str().unwrap().contains("不一致"));
    }

    #[tokio::test]
    async fn issue_requires_configured_ca() {
        let pool = memory_pool().await;
        let app = build_router(state_without_ca(pool));
        let body = json!({ "csr_pem": leaf_csr("CN=no-ca.example.com,O=Demo,C=CN") });
        let (status, response) =
            send_json(app, Method::POST, "/api/v1/certificates/issue", Some(body)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(response["error"].as_str().unwrap().contains("CA"));
    }

    async fn post_issue(app: axum::Router, body: Value) -> (StatusCode, Value) {
        send_json(app, Method::POST, "/api/v1/certificates/issue", Some(body)).await
    }

    #[tokio::test]
    async fn issue_rejects_bad_requests_and_unknown_template() {
        let pool = memory_pool().await;
        insert_template(&pool, &sample_template()).await;
        let app = build_router(state_with_ca(pool, test_ca()));
        let csr = leaf_csr("O=Demo,C=CN,CN=leaf.example.com");

        let (status, error) = post_issue(
            app.clone(),
            json!({ "csr_pem": csr, "template": "missing" }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(error["error"].as_str().unwrap().contains("missing"));

        let (status, _) = post_issue(app.clone(), json!({ "csr_pem": "not a csr" })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, error) = post_issue(
            app.clone(),
            json!({
                "csr_pem": csr,
                "validity_days": 30,
                "template": "server",
                "inputs": { "dn_values": ["leaf.example.com"] }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(error["error"].as_str().unwrap().contains("inputs"));

        let (status, _) = post_issue(
            app,
            json!({
                "csr_pem": leaf_csr("CN=x.example.com,O=Demo,C=CN"),
                "key_usage": ["NotARealUsage"]
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
