//! `pki-api`：rust-openssl-pki 的 REST API web 服务。
//!
//! 基于 axum 提供 REST 接口，并通过 sqlx 连接 SQLite。
//! 管理后台（`pki-admin`）直接使用内置 `state` / `db` 模块与 SQLite，
//! 不调用本服务；本服务面向独立的 HTTP 客户端（CSR-only 签发待实现）。

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use pki_core::{ServiceStatus, APP_NAME};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::SqlitePool;
use tower_http::trace::TraceLayer;
use tracing::{error, info, warn};

mod error;
mod issue;
mod templates;
#[cfg(test)]
mod test_support;

/// 默认监听地址（可由环境变量 `PKI_API_ADDR` 覆盖）。
const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8083";

/// 默认数据库连接池上限（可由环境变量 `PKI_DB_MAX_CONNS` 覆盖）。
const DEFAULT_DB_MAX_CONNS: u32 = 5;

const APP_DIR_NAME: &str = "rust-openssl-pki";

/// 构建 SQLite 连接选项：默认使用用户数据目录下的 `pki.db`。
fn build_db_options() -> SqliteConnectOptions {
    let options = match std::env::var("DATABASE_URL") {
        Ok(url) => SqliteConnectOptions::from_str(&url).expect("DATABASE_URL 格式无效"),
        Err(_) => {
            let base = dirs::data_dir()
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let dir = base.join(APP_DIR_NAME);
            std::fs::create_dir_all(&dir).expect("创建数据目录失败");
            SqliteConnectOptions::new().filename(dir.join("pki.db"))
        }
    };
    options
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5))
}

/// 应用共享状态（通过 axum `State` 注入各 handler）。
#[derive(Clone)]
struct AppState {
    /// SQLite 连接池。
    db: SqlitePool,
    /// 签发 CA：启动时加载；失败时携带原因，签发接口返回 503。
    ca: Arc<Result<issue::SigningCa, String>>,
}

#[tokio::main]
async fn main() {
    // 加载 .env（若不存在则忽略）。请勿将 .env 提交到 Git。
    let _ = dotenvy::dotenv();
    init_tracing();

    let max_connections = std::env::var("PKI_DB_MAX_CONNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_DB_MAX_CONNS);

    let listen_addr =
        std::env::var("PKI_API_ADDR").unwrap_or_else(|_| DEFAULT_LISTEN_ADDR.to_string());

    // 使用延迟连接：数据库暂不可用时服务仍能启动，真正的连接在首次请求时建立。
    let pool = SqlitePoolOptions::new()
        .max_connections(max_connections)
        .connect_lazy_with(build_db_options());

    let ca = match issue::load_signing_ca() {
        Ok(ca) => {
            info!(subject = %ca.subject_dn, "已加载签发 CA");
            Ok(ca)
        }
        Err(error) => {
            warn!(%error, "未加载签发 CA，签发接口将返回 503");
            Err(error)
        }
    };
    let app = build_router(AppState {
        db: pool,
        ca: Arc::new(ca),
    });

    info!(addr = %listen_addr, app = APP_NAME, "REST API 服务启动");
    info!("数据库健康检查：http://{listen_addr}/api/v1/db/health");

    let listener = tokio::net::TcpListener::bind(&listen_addr)
        .await
        .expect("绑定监听地址失败");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("启动服务失败");
}

/// 初始化结构化日志（可按 `RUST_LOG` 覆盖，默认 `info`）。
fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

/// 构建路由（与 `main` 解耦，便于在测试中直接调用）。
fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/status", get(status))
        .route("/api/v1/db/health", get(db_health))
        .route("/api/v1/templates", get(templates::list_templates))
        .route("/api/v1/templates/{name}", get(templates::get_template))
        .route(
            "/api/v1/templates/{name}/preview",
            post(templates::preview_template),
        )
        .route("/api/v1/certificates/issue", post(issue::issue_certificate))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// 健康检查接口：`GET /health`
async fn health() -> Json<ServiceStatus> {
    Json(ServiceStatus::ok())
}

/// 系统状态接口：`GET /api/v1/status`
async fn status() -> Json<ServiceStatus> {
    Json(ServiceStatus::ok())
}

/// 数据库连通性检查：`GET /api/v1/db/health`
///
/// 执行 `SELECT 1` 验证数据库是否可用：
/// - 成功返回 `200 {"database":"ok"}`
/// - 失败返回 `503 {"database":"unavailable"}`（错误详情仅写服务端日志，不外泄给客户端）
async fn db_health(State(state): State<AppState>) -> impl IntoResponse {
    match sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.db)
        .await
    {
        Ok(_) => (
            StatusCode::OK,
            Json(serde_json::json!({ "database": "ok" })),
        ),
        Err(error) => {
            error!(%error, "数据库健康检查失败");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "database": "unavailable" })),
            )
        }
    }
}

/// 等待停机信号（Ctrl+C；Unix 下额外响应 SIGTERM），用于优雅停机。
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.expect("监听 Ctrl+C 失败");
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        signal(SignalKind::terminate())
            .expect("监听 SIGTERM 失败")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    info!("收到停机信号，正在优雅关闭……");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    /// 构造指向**不可用**数据库的状态，用于失败路径测试。
    fn unavailable_state() -> AppState {
        let options = SqliteConnectOptions::from_str("sqlite:///__pki_missing_dir__/pki.db")
            .expect("测试连接串应有效");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect_lazy_with(options);
        AppState {
            db: pool,
            ca: Arc::new(Err("未配置签发 CA".to_owned())),
        }
    }

    #[tokio::test]
    async fn health_returns_ok() {
        let app = build_router(unavailable_state());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let body = res.into_body().collect().await.unwrap().to_bytes();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["app"], APP_NAME);
        assert_eq!(value["status"], "ok");
    }

    #[tokio::test]
    async fn db_health_returns_503_without_leaking_error() {
        let app = build_router(unavailable_state());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/db/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

        let body = res.into_body().collect().await.unwrap().to_bytes();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["database"], "unavailable");
        // 关键：响应体不得包含内部错误详情（防信息泄露）。
        assert!(value.get("error").is_none());
    }
}
