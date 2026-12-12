//! `pki-admin`：基于 Tauri 2 的管理后台。
//!
//! 前端为 `ui/` 下的原生 HTML/CSS/JS；Rust 侧通过 Tauri 命令暴露
//! CA 管理、密钥 / CSR、签发、模板 CRUD 与 P12 导出能力。
//! 共享后端位于 `pki-admin-core`；按架构要求**不调用 pki-api**。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::{Arc, Mutex};

use pki_admin_core::db::TemplateDb;
use pki_admin_core::state::{
    parse_alg, AdminState, ApplyResult, CaInfo, IssuedInfo, LeafOptionsDto, P12Export, TemplateDto,
    TemplateInputsDto,
};
use pki_core::template::{self, CertTemplate};
use serde::Serialize;
use tauri::State;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StateDto {
    version: String,
    ca: Option<CaInfo>,
    leaf_key_algorithm: Option<String>,
    issued: Vec<IssuedInfo>,
    db_error: Option<String>,
}

#[tauri::command]
fn get_state(
    state: State<'_, Mutex<AdminState>>,
    db: State<'_, Arc<TemplateDb>>,
) -> Result<StateDto, String> {
    let state = state.lock().map_err(|_| "状态锁失败".to_owned())?;
    Ok(StateDto {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        ca: state.ca_info(),
        leaf_key_algorithm: state.leaf_key_algorithm(),
        issued: state.issued_infos(),
        db_error: db.error.clone(),
    })
}

#[tauri::command]
fn create_ca(
    alg: String,
    dn: String,
    days: u64,
    path_len: Option<u8>,
    state: State<'_, Mutex<AdminState>>,
) -> Result<CaInfo, String> {
    let alg = parse_alg(&alg)?;
    let mut state = state.lock().map_err(|_| "状态锁失败".to_owned())?;
    state.create_ca(alg, &dn, days, path_len)
}

#[tauri::command]
fn generate_key(alg: String, state: State<'_, Mutex<AdminState>>) -> Result<String, String> {
    let alg = parse_alg(&alg)?;
    let mut state = state.lock().map_err(|_| "状态锁失败".to_owned())?;
    state.generate_key(alg)
}

#[tauri::command]
fn generate_csr(dn: String, state: State<'_, Mutex<AdminState>>) -> Result<String, String> {
    let state = state.lock().map_err(|_| "状态锁失败".to_owned())?;
    state.generate_csr(&dn)
}

#[tauri::command]
fn issue(
    csr_pem: String,
    days: u64,
    options: LeafOptionsDto,
    state: State<'_, Mutex<AdminState>>,
) -> Result<IssuedInfo, String> {
    let options = options.into_leaf_options()?;
    let mut state = state.lock().map_err(|_| "状态锁失败".to_owned())?;
    state.issue(&csr_pem, days, &options)
}

#[tauri::command]
fn export_p12(
    serial: String,
    password: String,
    alias: String,
    dir: String,
    state: State<'_, Mutex<AdminState>>,
) -> Result<P12Export, String> {
    let state = state.lock().map_err(|_| "状态锁失败".to_owned())?;
    state.export_p12(&serial, &password, &alias, &dir)
}

#[tauri::command]
fn template_default() -> TemplateDto {
    TemplateDto::from_template(CertTemplate::default())
}

#[tauri::command]
fn template_preview(tpl: TemplateDto) -> String {
    template::to_asn1(&tpl.into_template())
}

#[tauri::command]
fn apply_template(
    tpl: TemplateDto,
    inputs: TemplateInputsDto,
    csr_only: bool,
    state: State<'_, Mutex<AdminState>>,
) -> Result<ApplyResult, String> {
    let template = tpl.into_template();
    let inputs = inputs.into_inputs();
    let mut state = state.lock().map_err(|_| "状态锁失败".to_owned())?;
    state.apply_template(&template, &inputs, csr_only)
}

#[tauri::command]
async fn db_ensure_table(db: State<'_, Arc<TemplateDb>>) -> Result<(), String> {
    let db = Arc::clone(db.inner());
    tauri::async_runtime::spawn_blocking(move || db.ensure_table())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn db_list_templates(db: State<'_, Arc<TemplateDb>>) -> Result<Vec<String>, String> {
    let db = Arc::clone(db.inner());
    tauri::async_runtime::spawn_blocking(move || {
        db.list()
            .map(|rows| rows.into_iter().map(|(name, _)| name).collect())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn db_get_template(
    name: String,
    db: State<'_, Arc<TemplateDb>>,
) -> Result<TemplateDto, String> {
    let db = Arc::clone(db.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let asn1 = db.get(&name)?.ok_or_else(|| "模板不存在".to_owned())?;
        let template = template::from_asn1(&asn1).map_err(|e| e.to_string())?;
        Ok(TemplateDto::from_template(template))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn db_save_template(tpl: TemplateDto, db: State<'_, Arc<TemplateDb>>) -> Result<(), String> {
    let template = tpl.into_template();
    if template.name.trim().is_empty() {
        return Err("模板名不能为空".to_owned());
    }
    let asn1 = template::to_asn1(&template);
    let db = Arc::clone(db.inner());
    tauri::async_runtime::spawn_blocking(move || db.save(&template.name, &asn1))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn db_delete_template(name: String, db: State<'_, Arc<TemplateDb>>) -> Result<(), String> {
    let db = Arc::clone(db.inner());
    tauri::async_runtime::spawn_blocking(move || db.delete(&name))
        .await
        .map_err(|e| e.to_string())?
}

fn main() {
    let db = Arc::new(TemplateDb::connect());

    tauri::Builder::default()
        .manage(Mutex::new(AdminState::default()))
        .manage(db)
        .invoke_handler(tauri::generate_handler![
            get_state,
            create_ca,
            generate_key,
            generate_csr,
            issue,
            export_p12,
            template_default,
            template_preview,
            apply_template,
            db_ensure_table,
            db_list_templates,
            db_get_template,
            db_save_template,
            db_delete_template,
        ])
        .run(tauri::generate_context!())
        .expect("运行 Tauri 应用失败");
}
