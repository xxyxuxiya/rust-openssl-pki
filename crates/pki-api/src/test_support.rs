//! 测试辅助：内存 SQLite、测试 CA、模板写入与请求发送。

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use pki_core::pki::{self, KeyAlgorithm};
use pki_core::template::{CertTemplate, CustomOidDef};
use serde_json::Value;
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::SqlitePool;
use tower::ServiceExt;

use crate::issue::SigningCa;
use crate::templates::ensure_schema;
use crate::AppState;

pub(crate) async fn memory_pool() -> SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("创建内存 SQLite 失败")
}

pub(crate) fn state_without_ca(pool: SqlitePool) -> AppState {
    AppState {
        db: pool,
        ca: Arc::new(Err("未配置签发 CA（测试）".to_owned())),
    }
}

pub(crate) fn state_with_ca(pool: SqlitePool, ca: SigningCa) -> AppState {
    AppState {
        db: pool,
        ca: Arc::new(Ok(ca)),
    }
}

pub(crate) fn test_ca() -> SigningCa {
    let (key, cert_pem) = pki::create_self_signed_ca(
        KeyAlgorithm::EcP256,
        "CN=API Test CA,O=Demo,C=CN",
        365,
        Some(0),
    )
    .expect("创建测试 CA 失败");
    let meta = pki::cert_metadata(&cert_pem).expect("解析测试 CA 失败");
    SigningCa {
        key,
        cert_pem: cert_pem.clone(),
        chain_pem: vec![cert_pem],
        subject_dn: meta.subject_dn,
    }
}

pub(crate) fn sample_template() -> CertTemplate {
    CertTemplate {
        name: "server".to_owned(),
        fixed_dn: "O=Demo,C=CN".to_owned(),
        variable_dn: vec!["CN".to_owned()],
        validity_days: 90,
        variable_validity: true,
        key_usage: vec!["DigitalSignature".to_owned(), "KeyEncipherment".to_owned()],
        eku: vec!["ServerAuth".to_owned()],
        san_dns: vec!["fixed.example.com".to_owned()],
        variable_san: true,
        custom_oids: vec![CustomOidDef {
            oid: "1.2.3.4.5".to_owned(),
            value: String::new(),
            critical: false,
            variable: true,
        }],
    }
}

pub(crate) async fn insert_template(pool: &SqlitePool, template: &CertTemplate) {
    ensure_schema(pool).await.expect("初始化模板表失败");
    sqlx::query("INSERT INTO certificate_template (name, asn1) VALUES (?, ?)")
        .bind(&template.name)
        .bind(pki_core::template::to_asn1(template))
        .execute(pool)
        .await
        .expect("写入模板失败");
}

pub(crate) async fn send_json(
    app: Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let request_body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .oneshot(builder.body(request_body).expect("构造请求失败"))
        .await
        .expect("发送请求失败");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("读取响应体失败")
        .to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}
