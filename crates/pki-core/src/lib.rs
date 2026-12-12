//! `pki-core`：rust-openssl-pki 的核心领域逻辑共享库。
//!
//! 这里存放被 REST API 服务（`pki-api`）与管理后台（`pki-admin`）
//! 共同复用的 PKI 相关数据结构与业务逻辑。
//!
//! 当前为骨架占位实现，后续在此逐步落地证书 / 密钥等核心能力
//! （计划基于 OpenSSL）。

use serde::{Deserialize, Serialize};

pub mod pki;
pub mod template;
pub mod utils;

/// 应用名称（对外展示用）。
pub const APP_NAME: &str = "rust-openssl-pki";

/// 服务 / 系统健康状态。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    /// 应用名称。
    pub app: String,
    /// 核心库版本号。
    pub version: String,
    /// 状态描述（如 `ok`）。
    pub status: String,
}

impl ServiceStatus {
    /// 构造一个“正常”的状态对象。
    pub fn ok() -> Self {
        Self {
            app: APP_NAME.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            status: "ok".to_string(),
        }
    }
}

impl Default for ServiceStatus {
    fn default() -> Self {
        Self::ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_status_ok_fields() {
        let s = ServiceStatus::ok();
        assert_eq!(s.app, APP_NAME);
        assert_eq!(s.status, "ok");
        assert_eq!(s.version, env!("CARGO_PKG_VERSION"));
    }
}
