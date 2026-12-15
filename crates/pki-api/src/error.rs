//! REST API 统一错误响应。

use std::fmt::Display;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

/// API 错误：内部细节只写日志，响应体仅返回安全的提示信息。
#[derive(Debug)]
pub(crate) enum ApiError {
    /// 请求参数无效（400）。
    BadRequest(String),
    /// 资源不存在（404）。
    NotFound(String),
    /// 依赖不可用，如未配置 CA 或数据库不可用（503）。
    ServiceUnavailable(String),
    /// 服务端内部错误（500）。
    Internal(String),
}

impl ApiError {
    /// 数据库操作失败：记录原始错误，对外返回通用不可用提示。
    pub(crate) fn database(context: &'static str, error: impl Display) -> Self {
        tracing::error!(%error, context, "数据库操作失败");
        Self::ServiceUnavailable("数据库不可用".to_owned())
    }

    /// 内部操作失败：记录原始错误，对外返回 `{context}失败`。
    pub(crate) fn internal(context: &'static str, error: impl Display) -> Self {
        tracing::error!(%error, context, "内部操作失败");
        Self::Internal(format!("{context}失败"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::BadRequest(message) => (StatusCode::BAD_REQUEST, message),
            Self::NotFound(message) => (StatusCode::NOT_FOUND, message),
            Self::ServiceUnavailable(message) => (StatusCode::SERVICE_UNAVAILABLE, message),
            Self::Internal(message) => (StatusCode::INTERNAL_SERVER_ERROR, message),
        };
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}
