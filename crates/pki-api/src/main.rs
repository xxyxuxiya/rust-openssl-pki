//! `pki-api`：rust-openssl-pki 的 REST API web 服务。
//!
//! 基于 axum 提供 REST 接口，并通过 sqlx 连接 PostgreSQL。
//! 管理后台（`pki-admin`）通过本服务暴露的 HTTP 接口进行交互。

use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use pki_core::{ServiceStatus, APP_NAME};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

/// 服务监听地址。
const LISTEN_ADDR: &str = "127.0.0.1:8083";

/// 应用共享状态（通过 axum `State` 注入各 handler）。
#[derive(Clone)]
struct AppState {
    /// PostgreSQL 连接池。
    db: PgPool,
}

#[tokio::main]
async fn main() {
    // 加载 .env（若不存在则忽略）。请勿将 .env 提交到 Git。
    let _ = dotenvy::dotenv();

    // 数据库连接串由 .env 提供，避免硬编码凭据。
    let database_url =
        std::env::var("DATABASE_URL").expect("未设置 DATABASE_URL（请在 .env 中配置）");

    // 使用 connect_lazy 延迟建立连接：数据库暂不可用时服务仍能启动，
    // 真正的连接在首次使用连接池时发生。
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect_lazy(&database_url)
        .expect("DATABASE_URL 格式无效");

    let state = AppState { db: pool };

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/v1/status", get(status))
        .route("/api/v1/db/health", get(db_health))
        .with_state(state);

    println!("{APP_NAME} REST API 服务启动于 http://{LISTEN_ADDR}");
    println!("数据库健康检查：http://{LISTEN_ADDR}/api/v1/db/health");

    let listener = tokio::net::TcpListener::bind(LISTEN_ADDR)
        .await
        .expect("绑定监听地址失败");
    axum::serve(listener, app).await.expect("启动服务失败");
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
/// - 失败返回 `503 {"database":"unavailable","error":"..."}`
async fn db_health(State(state): State<AppState>) -> impl IntoResponse {
    match sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.db)
        .await
    {
        Ok(_) => (
            StatusCode::OK,
            Json(serde_json::json!({ "database": "ok" })),
        ),
        Err(error) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "database": "unavailable",
                "error": error.to_string(),
            })),
        ),
    }
}
