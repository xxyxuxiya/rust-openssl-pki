//! 管理端共享后端。
//!
//! 供 Tauri（`pki-admin`）与 GPUI（`pki-admin-gpui`）共用：
//! CA / 密钥 / CSR / 签发 / P12 的状态与操作，以及模板数据库访问。

pub mod db;
pub mod state;
