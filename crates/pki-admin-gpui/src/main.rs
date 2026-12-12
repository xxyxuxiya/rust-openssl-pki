//! `pki-admin-gpui`：基于 GPUI（gpui-kit）的管理后台。
//!
//! 与 Tauri 版共用 `pki-admin-core` 后端；本文件只负责 GPUI 界面。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputState, Textarea, TextareaState};
use gpui_kit::component::label::Label;
use gpui_kit::component::*;
use gpui_kit::*;

use pki_admin_core::db::TemplateDb;
use pki_admin_core::state::{
    parse_alg, AdminState, ApplyResult, CaInfo, CustomOidDto, IssuedInfo, LeafOptionsDto,
    TemplateDto, TemplateInputsDto,
};
use pki_core::template;
use pki_core::utils::x509::CertMetadata;

#[derive(Clone, Copy)]
struct Palette {
    bg: u32,
    panel: u32,
    panel2: u32,
    border: u32,
    text: u32,
    muted: u32,
    accent: u32,
    code_bg: u32,
}

const LIGHT_PALETTE: Palette = Palette {
    bg: 0xf3f5f8,
    panel: 0xffffff,
    panel2: 0xeef1f5,
    border: 0xd5dae1,
    text: 0x1f2328,
    muted: 0x667085,
    accent: 0x1f6feb,
    code_bg: 0xf6f8fa,
};

const DARK_PALETTE: Palette = Palette {
    bg: 0x1e1f22,
    panel: 0x26282c,
    panel2: 0x2d3035,
    border: 0x3a3d42,
    text: 0xd7d9de,
    muted: 0x8b909a,
    accent: 0x4c9aff,
    code_bg: 0x2d3035,
};

const KU_LIST: [&str; 7] = [
    "DigitalSignature",
    "NonRepudiation",
    "KeyEncipherment",
    "DataEncipherment",
    "KeyAgreement",
    "KeyCertSign",
    "CrlSign",
];

const EKU_LIST: [&str; 6] = [
    "ServerAuth",
    "ClientAuth",
    "CodeSigning",
    "EmailProtection",
    "TimeStamping",
    "OcspSigning",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tab {
    Overview,
    Issue,
    Templates,
    Ca,
    Settings,
}

impl Tab {
    fn title(self) -> &'static str {
        match self {
            Self::Overview => "概览",
            Self::Issue => "签发证书",
            Self::Templates => "模板",
            Self::Ca => "CA 管理",
            Self::Settings => "设置",
        }
    }
    const ALL: [Tab; 5] = [
        Tab::Overview,
        Tab::Issue,
        Tab::Templates,
        Tab::Ca,
        Tab::Settings,
    ];
}

struct TplForm {
    name: Entity<InputState>,
    fixed_dn: Entity<InputState>,
    variable_dn: Entity<InputState>,
    validity_days: Entity<InputState>,
    key_usage: Entity<InputState>,
    eku: Entity<InputState>,
    san_dns: Entity<InputState>,
    custom_oids: Entity<TextareaState>,
    variable_validity: bool,
    variable_san: bool,
}

impl TplForm {
    fn new(window: &mut Window, cx: &mut Context<PkiAdminApp>, name: &str) -> Self {
        Self {
            name: make_input(window, cx, name, false),
            fixed_dn: make_input(window, cx, "O=Demo,C=CN", false),
            variable_dn: make_input(window, cx, "CN", false),
            validity_days: make_input(window, cx, "365", false),
            key_usage: make_input(window, cx, "DigitalSignature", false),
            eku: make_input(window, cx, "ServerAuth", false),
            san_dns: make_input(window, cx, "", false),
            custom_oids: make_textarea(window, cx, ""),
            variable_validity: false,
            variable_san: true,
        }
    }

    fn from_dto(window: &mut Window, cx: &mut Context<PkiAdminApp>, dto: &TemplateDto) -> Self {
        let custom_oids = dto
            .custom_oids
            .iter()
            .map(|oid| {
                format!(
                    "{}|{}|{}|{}",
                    oid.oid,
                    oid.value,
                    if oid.critical { 1 } else { 0 },
                    if oid.variable { 1 } else { 0 }
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        Self {
            name: make_input(window, cx, &dto.name, false),
            fixed_dn: make_input(window, cx, &dto.fixed_dn, false),
            variable_dn: make_input(window, cx, &dto.variable_dn.join(","), false),
            validity_days: make_input(window, cx, &dto.validity_days.to_string(), false),
            key_usage: make_input(window, cx, &dto.key_usage.join(","), false),
            eku: make_input(window, cx, &dto.eku.join(","), false),
            san_dns: make_input(window, cx, &dto.san_dns.join(","), false),
            custom_oids: make_textarea(window, cx, &custom_oids),
            variable_validity: dto.variable_validity,
            variable_san: dto.variable_san,
        }
    }
}

struct PkiAdminApp {
    tab: Tab,
    dark: bool,
    details_open: bool,
    status: String,
    selected: Option<String>,
    busy: bool,
    admin: AdminState,
    db: Arc<TemplateDb>,
    ca: Option<CaInfo>,
    issued: Vec<IssuedInfo>,
    leaf_alg: Option<String>,
    db_error: Option<String>,
    ca_alg: String,
    ca_dn: Entity<InputState>,
    ca_days: Entity<InputState>,
    ca_path_len: Entity<InputState>,
    leaf_alg_choice: String,
    leaf_dn: Entity<InputState>,
    leaf_days: Entity<InputState>,
    csr: Entity<TextareaState>,
    ku: Vec<(String, bool)>,
    eku: Vec<(String, bool)>,
    san_dns: Entity<InputState>,
    san_ips: Entity<InputState>,
    p12_password: Entity<InputState>,
    p12_alias: Entity<InputState>,
    p12_dir: Entity<InputState>,
    tpl_names: Vec<String>,
    tpl_form: TplForm,
    tpl_preview: String,
    tpl_issue: Option<TemplateDto>,
    tpl_dn_inputs: Vec<Entity<InputState>>,
    tpl_oid_inputs: Vec<Entity<InputState>>,
    tpl_validity_input: Entity<InputState>,
    tpl_san_input: Entity<InputState>,
}

impl PkiAdminApp {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let ku = KU_LIST
            .iter()
            .map(|kind| {
                (
                    (*kind).to_owned(),
                    *kind == "DigitalSignature" || *kind == "KeyEncipherment",
                )
            })
            .collect();
        let eku = EKU_LIST
            .iter()
            .map(|kind| ((*kind).to_owned(), *kind == "ServerAuth"))
            .collect();

        let mut app = Self {
            tab: Tab::Overview,
            dark: true,
            details_open: true,
            status: "就绪".to_owned(),
            selected: None,
            busy: false,
            admin: AdminState::default(),
            db: Arc::new(TemplateDb::connect()),
            ca: None,
            issued: Vec::new(),
            leaf_alg: None,
            db_error: None,
            ca_alg: "Rsa2048".to_owned(),
            ca_dn: make_input(window, cx, "CN=Demo Root CA,O=Demo,C=CN", false),
            ca_days: make_input(window, cx, "3650", false),
            ca_path_len: make_input(window, cx, "1", false),
            leaf_alg_choice: "Rsa2048".to_owned(),
            leaf_dn: make_input(window, cx, "CN=server.example.com,O=Demo,C=CN", false),
            leaf_days: make_input(window, cx, "365", false),
            csr: make_textarea(window, cx, ""),
            ku,
            eku,
            san_dns: make_input(window, cx, "server.example.com", false),
            san_ips: make_input(window, cx, "", false),
            p12_password: make_input(window, cx, "", true),
            p12_alias: make_input(window, cx, "cert", false),
            p12_dir: make_input(window, cx, "export", false),
            tpl_names: Vec::new(),
            tpl_form: TplForm::new(window, cx, "template-1"),
            tpl_preview: String::new(),
            tpl_issue: None,
            tpl_dn_inputs: Vec::new(),
            tpl_oid_inputs: Vec::new(),
            tpl_validity_input: make_input(window, cx, "365", false),
            tpl_san_input: make_input(window, cx, "", false),
        };
        app.refresh_state();
        app.refresh_templates();
        app
    }

    fn palette(&self) -> Palette {
        if self.dark {
            DARK_PALETTE
        } else {
            LIGHT_PALETTE
        }
    }

    fn toggle_theme(&mut self, cx: &mut Context<Self>) {
        self.dark = !self.dark;
        Theme::change(
            if self.dark {
                ThemeMode::Dark
            } else {
                ThemeMode::Light
            },
            None,
            cx,
        );
        cx.notify();
    }

    fn refresh_state(&mut self) {
        self.ca = self.admin.ca_info();
        self.issued = self.admin.issued_infos();
        self.leaf_alg = self.admin.leaf_key_algorithm();
        self.db_error = self.db.error.clone();
    }

    fn refresh_templates(&mut self) {
        let rows = self.db.list();
        self.apply_template_list(rows);
    }

    fn apply_template_list(&mut self, rows: Result<Vec<(String, String)>, String>) {
        match rows {
            Ok(rows) => {
                self.tpl_names = rows.into_iter().map(|(name, _)| name).collect();
                self.db_error = None;
            }
            Err(error) => {
                self.tpl_names.clear();
                self.db_error = Some(error);
            }
        }
    }

    fn ensure_idle(&mut self, cx: &mut Context<Self>) -> bool {
        if self.busy {
            self.status = "正在处理上一个操作，请稍候…".to_owned();
            cx.notify();
            false
        } else {
            true
        }
    }

    fn begin_busy(&mut self, cx: &mut Context<Self>, label: &str) -> bool {
        if !self.ensure_idle(cx) {
            return false;
        }
        self.busy = true;
        self.status = format!("正在{label}…");
        cx.notify();
        true
    }

    /// 把 AdminState 移入后台线程执行，完成后回写状态，避免阻塞 UI。
    fn spawn_admin_task<T, F, A>(
        &mut self,
        cx: &mut Context<Self>,
        window: &Window,
        label: &str,
        work: F,
        apply: A,
    ) where
        T: Send + 'static,
        F: FnOnce(&mut AdminState) -> T + Send + 'static,
        A: FnOnce(&mut Self, &mut Window, &mut Context<Self>, T) + 'static,
    {
        if !self.begin_busy(cx, label) {
            return;
        }
        let mut admin = std::mem::take(&mut self.admin);
        let task = cx.background_executor().spawn(async move {
            let result = work(&mut admin);
            (admin, result)
        });
        cx.spawn_in(window, async move |this, cx| {
            let (admin, result) = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.admin = admin;
                this.busy = false;
                apply(this, window, cx, result);
                this.refresh_state();
                cx.notify();
            });
        })
        .detach();
    }

    /// 把模板数据库操作移到后台线程，完成后回写列表/表单。
    fn spawn_db_task<T, F, A>(
        &mut self,
        cx: &mut Context<Self>,
        window: &Window,
        label: &str,
        work: F,
        apply: A,
    ) where
        T: Send + 'static,
        F: FnOnce(Arc<TemplateDb>) -> T + Send + 'static,
        A: FnOnce(&mut Self, &mut Window, &mut Context<Self>, T) + 'static,
    {
        if !self.begin_busy(cx, label) {
            return;
        }
        let db = self.db.clone();
        let task = cx.background_executor().spawn(async move { work(db) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                apply(this, window, cx, result);
                cx.notify();
            });
        })
        .detach();
    }

    fn template_from_form(&self, cx: &App) -> TemplateDto {
        TemplateDto {
            name: input_value(&self.tpl_form.name, cx).trim().to_owned(),
            fixed_dn: input_value(&self.tpl_form.fixed_dn, cx),
            variable_dn: split_csv(&input_value(&self.tpl_form.variable_dn, cx)),
            validity_days: input_value(&self.tpl_form.validity_days, cx)
                .trim()
                .parse()
                .unwrap_or(0),
            variable_validity: self.tpl_form.variable_validity,
            key_usage: split_csv(&input_value(&self.tpl_form.key_usage, cx)),
            eku: split_csv(&input_value(&self.tpl_form.eku, cx)),
            san_dns: split_csv(&input_value(&self.tpl_form.san_dns, cx)),
            variable_san: self.tpl_form.variable_san,
            custom_oids: parse_oid_lines(&textarea_value(&self.tpl_form.custom_oids, cx)),
        }
    }

    fn do_create_ca(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let dn = input_value(&self.ca_dn, cx);
        let days = parse_u64(&input_value(&self.ca_days, cx), 3650);
        let path_len = parse_opt_u8(&input_value(&self.ca_path_len, cx));
        let alg = match parse_alg(&self.ca_alg) {
            Ok(alg) => alg,
            Err(error) => {
                self.status = error;
                cx.notify();
                return;
            }
        };
        self.spawn_admin_task(
            cx,
            window,
            "创建 CA",
            move |admin| admin.create_ca(alg, &dn, days, path_len),
            |this, _, _, result| match result {
                Ok(ca) => {
                    this.selected = Some("ca".to_owned());
                    this.status = format!("已创建 CA：{}", ca.dn);
                }
                Err(error) => this.status = format!("创建 CA 失败：{error}"),
            },
        );
    }

    fn do_generate_key(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let alg = match parse_alg(&self.leaf_alg_choice) {
            Ok(alg) => alg,
            Err(error) => {
                self.status = error;
                cx.notify();
                return;
            }
        };
        self.spawn_admin_task(
            cx,
            window,
            "生成密钥",
            move |admin| admin.generate_key(alg),
            |this, _, _, result| match result {
                Ok(label) => this.status = format!("已生成 {label} 私钥"),
                Err(error) => this.status = format!("生成密钥失败：{error}"),
            },
        );
    }

    fn do_generate_csr(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.ensure_idle(cx) {
            return;
        }
        let dn = input_value(&self.leaf_dn, cx);
        match self.admin.generate_csr(&dn) {
            Ok(csr) => {
                self.csr
                    .update(cx, |state, cx| state.set_value(csr, window, cx));
                self.status = "已生成 CSR".to_owned();
            }
            Err(error) => self.status = format!("生成 CSR 失败：{error}"),
        }
        cx.notify();
    }

    fn do_issue(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let csr = textarea_value(&self.csr, cx);
        let days = parse_u64(&input_value(&self.leaf_days, cx), 365);
        let options = LeafOptionsDto {
            key_usage: self
                .ku
                .iter()
                .filter(|(_, on)| *on)
                .map(|(kind, _)| kind.clone())
                .collect(),
            eku: self
                .eku
                .iter()
                .filter(|(_, on)| *on)
                .map(|(kind, _)| kind.clone())
                .collect(),
            san_dns: split_csv(&input_value(&self.san_dns, cx)),
            san_ips: split_csv(&input_value(&self.san_ips, cx)),
        };
        let options = match options.into_leaf_options() {
            Ok(options) => options,
            Err(error) => {
                self.status = error;
                cx.notify();
                return;
            }
        };
        self.spawn_admin_task(
            cx,
            window,
            "签发证书",
            move |admin| admin.issue(&csr, days, &options),
            |this, _, _, result| match result {
                Ok(issued) => {
                    this.selected = Some(issued.serial.clone());
                    this.status = format!("已签发：{}", issued.subject);
                }
                Err(error) => this.status = format!("签发失败：{error}"),
            },
        );
    }

    fn do_export_p12(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let serial = self
            .selected
            .clone()
            .filter(|value| value != "ca")
            .or_else(|| self.issued.last().map(|cert| cert.serial.clone()));
        let Some(serial) = serial else {
            self.status = "没有可导出的证书".to_owned();
            cx.notify();
            return;
        };
        let password = input_value(&self.p12_password, cx);
        let alias = input_value(&self.p12_alias, cx);
        let dir = input_value(&self.p12_dir, cx);
        self.spawn_admin_task(
            cx,
            window,
            "导出 P12",
            move |admin| admin.export_p12(&serial, &password, &alias, &dir),
            |this, _, _, result| match result {
                Ok(result) => {
                    this.status = format!("已导出：{}（{} 字节）", result.path, result.size)
                }
                Err(error) => this.status = format!("导出 P12 失败：{error}"),
            },
        );
    }

    fn do_template_init(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.spawn_db_task(
            cx,
            window,
            "初始化模板表",
            |db| {
                let init_result = db.ensure_table();
                let rows = db.list();
                (init_result, rows)
            },
            |this, _, _, (init_result, rows)| {
                this.apply_template_list(rows);
                this.status = match init_result {
                    Ok(()) => "模板表已就绪".to_owned(),
                    Err(error) => format!("初始化失败：{error}"),
                };
            },
        );
    }

    fn do_template_refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.spawn_db_task(
            cx,
            window,
            "刷新模板",
            |db| db.list(),
            |this, _, _, rows| {
                this.apply_template_list(rows);
                this.status = format!("共 {} 个模板", this.tpl_names.len());
            },
        );
    }

    fn do_template_new(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = format!("template-{}", self.tpl_names.len() + 1);
        self.tpl_form = TplForm::new(window, cx, &name);
        self.tpl_preview.clear();
        self.status = "已新建空白模板（填写后保存）".to_owned();
        cx.notify();
    }

    fn do_template_load(&mut self, window: &mut Window, cx: &mut Context<Self>, name: &str) {
        let name = name.to_owned();
        let label = name.clone();
        self.spawn_db_task(
            cx,
            window,
            "加载模板",
            move |db| db.get(&name),
            move |this, window, cx, result| match result {
                Ok(Some(asn1)) => match template::from_asn1(&asn1) {
                    Ok(template) => {
                        let dto = TemplateDto::from_template(template);
                        this.tpl_form = TplForm::from_dto(window, cx, &dto);
                        this.tpl_preview = template::to_asn1(&dto.into_template());
                        this.status = format!("已加载 {label}");
                    }
                    Err(error) => this.status = format!("解析失败：{error}"),
                },
                Ok(None) => this.status = "模板不存在".to_owned(),
                Err(error) => this.status = format!("读取失败：{error}"),
            },
        );
    }

    fn do_template_save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let dto = self.template_from_form(cx);
        if dto.name.trim().is_empty() {
            self.status = "模板名不能为空".to_owned();
            cx.notify();
            return;
        }
        let name = dto.name.clone();
        let work_name = name.clone();
        let asn1 = template::to_asn1(&dto.into_template());
        let preview = asn1.clone();
        self.spawn_db_task(
            cx,
            window,
            "保存模板",
            move |db| {
                let saved = db.save(&work_name, &asn1);
                let rows = db.list();
                (saved, rows)
            },
            move |this, _, _, (saved, rows)| {
                this.apply_template_list(rows);
                match saved {
                    Ok(()) => {
                        this.status = format!("已保存模板 {name}");
                        this.tpl_preview = preview;
                    }
                    Err(error) => this.status = format!("保存失败：{error}"),
                }
            },
        );
    }

    fn do_template_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = input_value(&self.tpl_form.name, cx);
        if name.trim().is_empty() {
            self.status = "请先选择模板".to_owned();
            cx.notify();
            return;
        }
        let name_for_work = name.clone();
        self.spawn_db_task(
            cx,
            window,
            "删除模板",
            move |db| {
                let deleted = db.delete(&name_for_work);
                let rows = db.list();
                (deleted, rows)
            },
            move |this, window, cx, (deleted, rows)| {
                this.apply_template_list(rows);
                match deleted {
                    Ok(()) => {
                        this.tpl_form = TplForm::new(
                            window,
                            cx,
                            &format!("template-{}", this.tpl_names.len() + 1),
                        );
                        this.tpl_preview.clear();
                        this.status = format!("已删除 {name}");
                    }
                    Err(error) => this.status = format!("删除失败：{error}"),
                }
            },
        );
    }

    fn do_template_preview(&mut self, cx: &mut Context<Self>) {
        let dto = self.template_from_form(cx);
        self.tpl_preview = template::to_asn1(&dto.into_template());
        cx.notify();
    }

    fn do_select_issue_template(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        name: &str,
    ) {
        let name = name.to_owned();
        let label = name.clone();
        self.spawn_db_task(
            cx,
            window,
            "加载签发模板",
            move |db| db.get(&name),
            move |this, window, cx, result| match result {
                Ok(Some(asn1)) => match template::from_asn1(&asn1) {
                    Ok(template) => {
                        let dto = TemplateDto::from_template(template);
                        this.tpl_dn_inputs = dto
                            .variable_dn
                            .iter()
                            .map(|_| make_input(window, cx, "", false))
                            .collect();
                        this.tpl_oid_inputs = dto
                            .custom_oids
                            .iter()
                            .filter(|oid| oid.variable)
                            .map(|_| make_input(window, cx, "", false))
                            .collect();
                        this.tpl_validity_input =
                            make_input(window, cx, &dto.validity_days.to_string(), false);
                        this.tpl_san_input = make_input(window, cx, "", false);
                        this.tpl_issue = Some(dto);
                        this.status = format!("已加载模板 {label}");
                    }
                    Err(error) => this.status = format!("解析失败：{error}"),
                },
                Ok(None) => this.status = "模板不存在".to_owned(),
                Err(error) => this.status = format!("读取失败：{error}"),
            },
        );
    }

    fn do_apply_template(&mut self, window: &mut Window, cx: &mut Context<Self>, csr_only: bool) {
        let Some(tpl) = self.tpl_issue.clone() else {
            self.status = "请先选择模板".to_owned();
            cx.notify();
            return;
        };
        let dn_values = self
            .tpl_dn_inputs
            .iter()
            .map(|input| input_value(input, cx))
            .collect();
        let oid_values = self
            .tpl_oid_inputs
            .iter()
            .map(|input| input_value(input, cx))
            .collect();
        let validity_days = if tpl.variable_validity {
            input_value(&self.tpl_validity_input, cx)
                .trim()
                .parse()
                .ok()
        } else {
            None
        };
        let san_dns = if tpl.variable_san {
            split_csv(&input_value(&self.tpl_san_input, cx))
        } else {
            Vec::new()
        };
        let inputs = TemplateInputsDto {
            dn_values,
            validity_days,
            san_dns,
            custom_oid_values: oid_values,
        };
        let template = tpl.into_template();
        let inputs = inputs.into_inputs();
        self.spawn_admin_task(
            cx,
            window,
            "按模板签发",
            move |admin| admin.apply_template(&template, &inputs, csr_only),
            |this, window, cx, result| match result {
                Ok(ApplyResult {
                    csr_pem, issued, ..
                }) => {
                    this.csr
                        .update(cx, |state, cx| state.set_value(csr_pem, window, cx));
                    if let Some(issued) = issued {
                        this.selected = Some(issued.serial.clone());
                        this.status = format!("已按模板签发：{}", issued.subject);
                    } else {
                        this.status = "已按模板生成 CSR".to_owned();
                    }
                }
                Err(error) => this.status = format!("模板签发失败：{error}"),
            },
        );
    }

    fn selected_meta(&self) -> Option<&CertMetadata> {
        if self.selected.as_deref() == Some("ca") {
            return self.ca.as_ref().and_then(|ca| ca.meta.as_ref());
        }
        let serial = self.selected.as_deref()?;
        self.issued
            .iter()
            .find(|cert| cert.serial == serial)
            .and_then(|cert| cert.meta.as_ref())
    }
}

fn make_input(
    window: &mut Window,
    cx: &mut Context<PkiAdminApp>,
    value: &str,
    masked: bool,
) -> Entity<InputState> {
    cx.new(|cx| {
        let state = InputState::new(window, cx).default_value(value.to_owned());
        if masked {
            state.masked(true)
        } else {
            state
        }
    })
}

fn make_textarea(
    window: &mut Window,
    cx: &mut Context<PkiAdminApp>,
    value: &str,
) -> Entity<TextareaState> {
    cx.new(|cx| TextareaState::new(window, cx).default_value(value.to_owned()))
}

fn input_value(state: &Entity<InputState>, cx: &App) -> String {
    state.read(cx).value().to_string()
}

fn textarea_value(state: &Entity<TextareaState>, cx: &App) -> String {
    state.read(cx).value().to_string()
}

fn split_csv(text: &str) -> Vec<String> {
    text.split(',')
        .map(|item| item.trim().to_owned())
        .filter(|item| !item.is_empty())
        .collect()
}

fn parse_oid_lines(text: &str) -> Vec<CustomOidDto> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts = line.split('|').map(|part| part.trim()).collect::<Vec<_>>();
        if parts.len() >= 2 && !parts[0].is_empty() {
            let flag = |value: Option<&&str>| {
                value
                    .map(|value| *value == "1" || value.eq_ignore_ascii_case("true"))
                    .unwrap_or(false)
            };
            out.push(CustomOidDto {
                oid: parts[0].to_owned(),
                value: parts
                    .get(1)
                    .map(|value| (*value).to_owned())
                    .unwrap_or_default(),
                critical: flag(parts.get(2)),
                variable: flag(parts.get(3)),
            });
        }
    }
    out
}

fn parse_u64(text: &str, fallback: u64) -> u64 {
    text.trim().parse().unwrap_or(fallback)
}

fn parse_opt_u8(text: &str) -> Option<u8> {
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        text.parse().ok()
    }
}

impl Render for PkiAdminApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let mut main = h_flex()
            .flex_1()
            .min_h(px(0.))
            .child(self.render_sidebar(cx))
            .child(self.render_content(cx));
        if self.details_open {
            main = main.child(self.render_details(cx));
        }
        v_flex()
            .size_full()
            .bg(rgb(p.bg))
            .text_color(rgb(p.text))
            .child(self.render_toolbar(cx))
            .child(self.render_tabs(cx))
            .child(main)
            .child(self.render_status(cx))
    }
}

impl PkiAdminApp {
    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        TitleBar::new()
            .w_full()
            .gap_2()
            .bg(rgb(p.panel))
            .border_color(rgb(p.border))
            .child(
                Label::new("rust-openssl-pki 管理后台（GPUI）")
                    .font_bold()
                    .text_color(rgb(p.accent)),
            )
            .child(
                Button::new("toolbar-new-template")
                    .label("＋ 新建模板")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.tab = Tab::Templates;
                        this.do_template_new(window, cx);
                    })),
            )
            .child(
                Button::new("toolbar-new-ca")
                    .label("＋ 新建 CA")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.tab = Tab::Ca;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("toolbar-new-issue")
                    .label("＋ 签发证书")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.tab = Tab::Issue;
                        cx.notify();
                    })),
            )
            .child(div().flex_1())
            .child(
                Button::new("toolbar-details")
                    .label(if self.details_open {
                        "隐藏详情"
                    } else {
                        "显示详情"
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.details_open = !this.details_open;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("toolbar-theme")
                    .label(if self.dark {
                        "☀ 浅色"
                    } else {
                        "🌙 深色"
                    })
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_theme(cx))),
            )
    }

    fn render_tabs(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut row = h_flex()
            .w_full()
            .gap_1()
            .px_2()
            .py_1()
            .bg(rgb(p.panel2))
            .border_b_1()
            .border_color(rgb(p.border));
        for tab in Tab::ALL {
            let mut button = Button::new(SharedString::from(format!("tab-{tab:?}")))
                .label(tab.title())
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.tab = tab;
                    cx.notify();
                }));
            if self.tab == tab {
                button = button.primary();
            }
            row = row.child(button);
        }
        row
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let ca_selected = self.selected.as_deref() == Some("ca");
        let mut sidebar = v_flex()
            .id("sidebar")
            .w(px(250.))
            .h_full()
            .p_2()
            .gap_1()
            .bg(rgb(p.panel))
            .border_r_1()
            .border_color(rgb(p.border))
            .overflow_y_scroll()
            .child(Label::new("对象").text_xs().text_color(rgb(p.muted)).mb_1());
        let mut ca_button = Button::new("sidebar-ca")
            .label(match &self.ca {
                Some(ca) => format!("🔒 {}", ca.dn),
                None => "🔒 (未创建)".to_owned(),
            })
            .on_click(cx.listener(|this, _, _, cx| {
                this.selected = Some("ca".to_owned());
                this.tab = Tab::Ca;
                cx.notify();
            }));
        if ca_selected {
            ca_button = ca_button.primary();
        }
        sidebar = sidebar.child(ca_button);
        sidebar = sidebar.child(
            Label::new(format!("证书（{}）", self.issued.len()))
                .text_xs()
                .text_color(rgb(p.muted))
                .mt_2(),
        );
        for cert in &self.issued {
            let serial = cert.serial.clone();
            let selected = self.selected.as_deref() == Some(serial.as_str());
            let mut button = Button::new(SharedString::from(format!("sidebar-cert-{serial}")))
                .label(format!("📄 {}", cert.subject))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.selected = Some(serial.clone());
                    this.tab = Tab::Issue;
                    cx.notify();
                }));
            if selected {
                button = button.primary();
            }
            sidebar = sidebar.child(button);
        }
        sidebar
    }

    fn render_content(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let content: AnyElement = match self.tab {
            Tab::Overview => self.render_overview(cx).into_any_element(),
            Tab::Issue => self.render_issue(cx).into_any_element(),
            Tab::Templates => self.render_templates(cx).into_any_element(),
            Tab::Ca => self.render_ca(cx).into_any_element(),
            Tab::Settings => self.render_settings(cx).into_any_element(),
        };
        v_flex()
            .id("content-scroll")
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .p_4()
            .gap_3()
            .overflow_y_scroll()
            .child(content)
    }

    fn render_overview(&self, _cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let ca_text = self
            .ca
            .as_ref()
            .map(|ca| ca.dn.clone())
            .unwrap_or_else(|| "未创建".to_owned());
        let leaf_text = self
            .leaf_alg
            .as_ref()
            .map(|alg| format!("已生成（{alg}）"))
            .unwrap_or_else(|| "未生成".to_owned());
        let db_text = if self.db_error.is_some() {
            "未连接"
        } else {
            "已配置"
        };
        v_flex()
            .gap_3()
            .child(Label::new("概览").text_2xl().font_bold())
            .child(
                Label::new("本工具在本地完成密钥生成、CSR、签发与 P12 导出，不调用 pki-api。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            )
            .child(
                h_flex()
                    .gap_3()
                    .child(stat_card(p, "ca", "CA", ca_text))
                    .child(stat_card(
                        p,
                        "issued",
                        "已签发证书",
                        self.issued.len().to_string(),
                    ))
                    .child(stat_card(p, "leaf", "叶子私钥", leaf_text))
                    .child(stat_card(p, "db", "数据库", db_text.to_owned())),
            )
    }

    fn render_templates(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let db_text = match &self.db_error {
            Some(error) => format!("未连接（{error}）"),
            None => "已配置".to_owned(),
        };
        let mut panel = v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(
                        Label::new(format!("数据库：{db_text}"))
                            .text_sm()
                            .text_color(rgb(p.muted)),
                    )
                    .child(Button::new("tpl-init").label("初始化模板表").on_click(
                        cx.listener(|this, _, window, cx| this.do_template_init(window, cx)),
                    ))
                    .child(Button::new("tpl-refresh").label("刷新列表").on_click(
                        cx.listener(|this, _, window, cx| this.do_template_refresh(window, cx)),
                    ))
                    .child(Button::new("tpl-new").label("＋ 新建模板").on_click(
                        cx.listener(|this, _, window, cx| this.do_template_new(window, cx)),
                    )),
            );
        let mut chips = h_flex().gap_1().flex_wrap();
        if self.tpl_names.is_empty() {
            chips = chips.child(
                Label::new("（暂无模板）")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }
        for name in &self.tpl_names {
            let name_value = name.clone();
            let mut chip = Button::new(SharedString::from(format!("tpl-{name}")))
                .label(name.clone())
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.do_template_load(window, cx, &name_value)
                }));
            if input_value(&self.tpl_form.name, cx) == *name {
                chip = chip.primary();
            }
            chips = chips.child(chip);
        }
        panel = panel.child(chips);

        let form = v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(form_row(
                p,
                "tpl-name",
                "模板名",
                Input::new(&self.tpl_form.name),
            ))
            .child(form_row(
                p,
                "tpl-fixed-dn",
                "固定 DN",
                Input::new(&self.tpl_form.fixed_dn),
            ))
            .child(form_row(
                p,
                "tpl-variable-dn",
                "变量 DN（逗号）",
                Input::new(&self.tpl_form.variable_dn),
            ))
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(
                        Label::new("有效期(天)")
                            .w(px(110.))
                            .text_sm()
                            .text_color(rgb(p.muted)),
                    )
                    .child(Input::new(&self.tpl_form.validity_days).w(px(90.)))
                    .child(
                        Checkbox::new("tpl-variable-validity")
                            .checked(self.tpl_form.variable_validity)
                            .label("有效期外部输入")
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.tpl_form.variable_validity = *checked;
                                cx.notify();
                            })),
                    ),
            )
            .child(form_row(
                p,
                "tpl-key-usage",
                "KeyUsage（逗号）",
                Input::new(&self.tpl_form.key_usage),
            ))
            .child(form_row(
                p,
                "tpl-eku",
                "EKU（逗号）",
                Input::new(&self.tpl_form.eku),
            ))
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(
                        Label::new("固定 SAN DNS（逗号）")
                            .w(px(150.))
                            .text_sm()
                            .text_color(rgb(p.muted)),
                    )
                    .child(Input::new(&self.tpl_form.san_dns).flex_1())
                    .child(
                        Checkbox::new("tpl-variable-san")
                            .checked(self.tpl_form.variable_san)
                            .label("SAN 允许外部输入")
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.tpl_form.variable_san = *checked;
                                cx.notify();
                            })),
                    ),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(
                        Label::new("自定义 OID（每行 oid|value|critical|variable，后两项 1/0）")
                            .text_sm()
                            .text_color(rgb(p.muted)),
                    )
                    .child(
                        Textarea::new(&self.tpl_form.custom_oids)
                            .h(px(80.))
                            .w_full(),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("tpl-save")
                            .primary()
                            .label("保存到数据库")
                            .on_click(
                                cx.listener(|this, _, window, cx| {
                                    this.do_template_save(window, cx)
                                }),
                            ),
                    )
                    .child(Button::new("tpl-delete").label("删除当前模板").on_click(
                        cx.listener(|this, _, window, cx| this.do_template_delete(window, cx)),
                    ))
                    .child(
                        Button::new("tpl-preview")
                            .label("刷新 ASN.1 预览")
                            .on_click(cx.listener(|this, _, _, cx| this.do_template_preview(cx))),
                    ),
            );

        v_flex()
            .gap_3()
            .child(Label::new("签发模板").text_2xl().font_bold())
            .child(panel)
            .child(form)
            .child(Label::new("ASN.1 结构预览").text_lg().font_bold())
            .child(code_block(
                p,
                "tpl-preview",
                if self.tpl_preview.is_empty() {
                    "（点击「刷新 ASN.1 预览」生成）".to_owned()
                } else {
                    self.tpl_preview.clone()
                },
                320.,
            ))
    }

    fn render_ca(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut algs = h_flex().gap_1();
        for (value, label) in [
            ("Rsa2048", "RSA-2048"),
            ("Rsa3072", "RSA-3072"),
            ("EcP256", "EC P-256"),
        ] {
            let mut button = Button::new(SharedString::from(format!("ca-alg-{value}")))
                .label(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ca_alg = value.to_owned();
                    cx.notify();
                }));
            if self.ca_alg == value {
                button = button.primary();
            }
            algs = algs.child(button);
        }
        let mut page = v_flex()
            .gap_3()
            .child(Label::new("CA 管理").text_2xl().font_bold())
            .child(
                v_flex()
                    .p_3()
                    .gap_2()
                    .bg(rgb(p.panel))
                    .border_1()
                    .border_color(rgb(p.border))
                    .rounded_md()
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                Label::new("算法")
                                    .w(px(80.))
                                    .text_sm()
                                    .text_color(rgb(p.muted)),
                            )
                            .child(algs),
                    )
                    .child(form_row(p, "ca-dn", "主体 DN", Input::new(&self.ca_dn)))
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(Label::new("有效期(天)").text_sm().text_color(rgb(p.muted)))
                            .child(Input::new(&self.ca_days).w(px(100.)))
                            .child(Label::new("路径长度").text_sm().text_color(rgb(p.muted)))
                            .child(Input::new(&self.ca_path_len).w(px(70.)))
                            .child(
                                Button::new("ca-create")
                                    .primary()
                                    .label("生成 / 重建 CA")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.do_create_ca(window, cx)
                                    })),
                            ),
                    ),
            );
        if let Some(ca) = &self.ca {
            page = page
                .child(Label::new("当前 CA").text_lg().font_bold())
                .child(
                    v_flex()
                        .p_3()
                        .gap_2()
                        .bg(rgb(p.panel))
                        .border_1()
                        .border_color(rgb(p.border))
                        .rounded_md()
                        .child(Label::new(ca.dn.clone()).text_sm().text_color(rgb(p.muted)))
                        .child(meta_rows(p, "ca", ca.meta.as_ref()))
                        .child(Label::new("证书 PEM").text_lg().font_bold())
                        .child(code_block(p, "ca-pem", ca.cert_pem.clone(), 280.)),
                );
        } else {
            page = page.child(
                Label::new("尚未创建 CA。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }
        page
    }

    fn render_issue(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut algs = h_flex().gap_1();
        for (value, label) in [
            ("Rsa2048", "RSA-2048"),
            ("Rsa3072", "RSA-3072"),
            ("EcP256", "EC P-256"),
        ] {
            let mut button = Button::new(SharedString::from(format!("leaf-alg-{value}")))
                .label(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.leaf_alg_choice = value.to_owned();
                    cx.notify();
                }));
            if self.leaf_alg_choice == value {
                button = button.primary();
            }
            algs = algs.child(button);
        }

        let mut tpl_panel = v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(Label::new("按模板签发").text_lg().font_bold())
            .child(
                Label::new("先在下方生成密钥，再选择模板。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        let mut chips = h_flex().gap_1().flex_wrap();
        if self.tpl_names.is_empty() {
            chips = chips.child(
                Label::new("（先在「模板」页刷新列表）")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }
        for name in &self.tpl_names {
            let name_value = name.clone();
            let mut chip = Button::new(SharedString::from(format!("issue-tpl-{name}")))
                .label(name.clone())
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.do_select_issue_template(window, cx, &name_value)
                }));
            if self
                .tpl_issue
                .as_ref()
                .map(|tpl| tpl.name == *name)
                .unwrap_or(false)
            {
                chip = chip.primary();
            }
            chips = chips.child(chip);
        }
        tpl_panel = tpl_panel.child(chips);
        if let Some(tpl) = &self.tpl_issue {
            tpl_panel = tpl_panel.child(
                Label::new(format!("模板：{}", tpl.name))
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
            if tpl.variable_validity {
                tpl_panel = tpl_panel.child(form_row(
                    p,
                    "tpl-validity",
                    "有效期(天)",
                    Input::new(&self.tpl_validity_input).w(px(120.)),
                ));
            }
            if tpl.variable_san {
                tpl_panel = tpl_panel.child(form_row(
                    p,
                    "tpl-san",
                    "SAN DNS",
                    Input::new(&self.tpl_san_input),
                ));
            }
            for (index, attr) in tpl.variable_dn.iter().enumerate() {
                if let Some(input) = self.tpl_dn_inputs.get(index) {
                    tpl_panel = tpl_panel.child(form_row(
                        p,
                        &format!("tpl-dn-{index}"),
                        attr,
                        Input::new(input),
                    ));
                }
            }
            for (index, oid) in tpl
                .custom_oids
                .iter()
                .filter(|oid| oid.variable)
                .enumerate()
            {
                if let Some(input) = self.tpl_oid_inputs.get(index) {
                    tpl_panel = tpl_panel.child(form_row(
                        p,
                        &format!("tpl-oid-{index}"),
                        &format!("OID {}", oid.oid),
                        Input::new(input),
                    ));
                }
            }
            tpl_panel = tpl_panel.child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("tpl-issue-csr")
                            .label("按模板生成 CSR")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.do_apply_template(window, cx, true)
                            })),
                    )
                    .child(
                        Button::new("tpl-issue-issue")
                            .primary()
                            .label("按模板签发")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.do_apply_template(window, cx, false)
                            })),
                    ),
            );
        } else {
            tpl_panel = tpl_panel.child(
                Label::new("选择模板后填写变量。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }

        let key_text = self
            .leaf_alg
            .as_ref()
            .map(|alg| format!("已有 {alg} 私钥"))
            .unwrap_or_else(|| "尚无私钥".to_owned());
        let mut manual = v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(Label::new("手动签发").text_lg().font_bold())
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(Label::new("密钥算法").text_sm().text_color(rgb(p.muted)))
                    .child(algs)
                    .child(Button::new("leaf-generate-key").label("生成密钥").on_click(
                        cx.listener(|this, _, window, cx| this.do_generate_key(window, cx)),
                    ))
                    .child(Label::new(key_text).text_sm().text_color(rgb(p.muted))),
            )
            .child(form_row(p, "leaf-dn", "主体 DN", Input::new(&self.leaf_dn)))
            .child(
                h_flex()
                    .gap_2()
                    .child(Button::new("leaf-generate-csr").label("生成 CSR").on_click(
                        cx.listener(|this, _, window, cx| this.do_generate_csr(window, cx)),
                    ))
                    .child(
                        Label::new("（也可直接粘贴外部 CSR 到下方）")
                            .text_sm()
                            .text_color(rgb(p.muted)),
                    ),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(Label::new("CSR (PEM)").text_sm().text_color(rgb(p.muted)))
                    .child(Textarea::new(&self.csr).h(px(140.)).w_full()),
            );

        let mut ku_row = h_flex().gap_2().flex_wrap();
        for (index, (kind, checked)) in self.ku.iter().enumerate() {
            let kind_label = kind.clone();
            ku_row = ku_row.child(
                Checkbox::new(SharedString::from(format!("ku-{kind}")))
                    .checked(*checked)
                    .label(kind_label)
                    .on_click(cx.listener(move |this, checked, _, cx| {
                        if let Some(entry) = this.ku.get_mut(index) {
                            entry.1 = *checked;
                        }
                        cx.notify();
                    })),
            );
        }
        let mut eku_row = h_flex().gap_2().flex_wrap();
        for (index, (kind, checked)) in self.eku.iter().enumerate() {
            let kind_label = kind.clone();
            eku_row = eku_row.child(
                Checkbox::new(SharedString::from(format!("eku-{kind}")))
                    .checked(*checked)
                    .label(kind_label)
                    .on_click(cx.listener(move |this, checked, _, cx| {
                        if let Some(entry) = this.eku.get_mut(index) {
                            entry.1 = *checked;
                        }
                        cx.notify();
                    })),
            );
        }
        manual = manual
            .child(Label::new("KeyUsage").text_sm().text_color(rgb(p.muted)))
            .child(ku_row)
            .child(
                Label::new("ExtendedKeyUsage")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            )
            .child(eku_row)
            .child(form_row(
                p,
                "san-dns",
                "SAN DNS（逗号）",
                Input::new(&self.san_dns),
            ))
            .child(form_row(
                p,
                "san-ips",
                "SAN IP（逗号）",
                Input::new(&self.san_ips),
            ))
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(Label::new("有效期(天)").text_sm().text_color(rgb(p.muted)))
                    .child(Input::new(&self.leaf_days).w(px(100.)))
                    .child(
                        Button::new("leaf-issue")
                            .primary()
                            .label("签发证书")
                            .on_click(cx.listener(|this, _, window, cx| this.do_issue(window, cx))),
                    ),
            )
            .child(Label::new("导出 P12（口令外部输入）").text_lg().font_bold())
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(Input::new(&self.p12_password).w(px(160.)))
                    .child(Input::new(&self.p12_alias).w(px(110.)))
                    .child(Input::new(&self.p12_dir).w(px(150.)))
                    .child(Button::new("p12-export").label("导出 P12").on_click(
                        cx.listener(|this, _, window, cx| this.do_export_p12(window, cx)),
                    )),
            );

        v_flex()
            .gap_3()
            .child(Label::new("签发证书").text_2xl().font_bold())
            .child(tpl_panel)
            .child(manual)
    }

    fn render_settings(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let db_text = match &self.db_error {
            Some(error) => format!("未连接（{error}）"),
            None => "已配置（模板表需初始化）".to_owned(),
        };
        v_flex()
            .gap_3()
            .child(Label::new("设置").text_2xl().font_bold())
            .child(
                v_flex()
                    .p_3()
                    .gap_2()
                    .bg(rgb(p.panel))
                    .border_1()
                    .border_color(rgb(p.border))
                    .rounded_md()
                    .child(
                        h_flex().gap_2().items_center().child(
                            Button::new("settings-theme")
                                .label(if self.dark {
                                    "☀ 切换到浅色"
                                } else {
                                    "🌙 切换到深色"
                                })
                                .on_click(cx.listener(|this, _, _, cx| this.toggle_theme(cx))),
                        ),
                    )
                    .child(form_row(
                        p,
                        "settings-dir",
                        "P12 导出目录",
                        Input::new(&self.p12_dir),
                    ))
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(Label::new(db_text).text_sm().text_color(rgb(p.muted)))
                            .child(
                                Button::new("settings-init-db")
                                    .label("初始化模板表")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.do_template_init(window, cx)
                                    })),
                            ),
                    )
                    .child(
                        Label::new(
                            "本工具为本地 PKI 管理端，不调用 pki-api；签发与 P12 导出均在本地完成。",
                        )
                        .text_sm()
                        .text_color(rgb(p.muted)),
                    ),
            )
    }

    fn render_details(&self, _cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let meta = self.selected_meta().cloned();
        let title = if self.selected.as_deref() == Some("ca") {
            "CA".to_owned()
        } else {
            self.selected
                .clone()
                .unwrap_or_else(|| "未选择任何对象".to_owned())
        };
        v_flex()
            .id("details")
            .w(px(340.))
            .h_full()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_l_1()
            .border_color(rgb(p.border))
            .overflow_y_scroll()
            .child(Label::new("详情").text_xs().text_color(rgb(p.muted)))
            .child(Label::new(title).text_sm().text_color(rgb(p.muted)))
            .child(meta_rows(p, "details", meta.as_ref()))
    }

    fn render_status(&self, _cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        h_flex()
            .w_full()
            .gap_3()
            .px_3()
            .py_1()
            .bg(rgb(p.panel2))
            .border_t_1()
            .border_color(rgb(p.border))
            .child(
                Label::new(if self.ca.is_some() {
                    "CA：已就绪"
                } else {
                    "CA：未创建"
                })
                .text_xs()
                .text_color(rgb(p.muted)),
            )
            .child(
                Label::new(format!("已签发 {}", self.issued.len()))
                    .text_xs()
                    .text_color(rgb(p.muted)),
            )
            .child(div().flex_1())
            .child(
                Label::new(format!("状态：{}", self.status))
                    .text_xs()
                    .text_color(rgb(p.muted)),
            )
            .child(
                Label::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                    .text_xs()
                    .text_color(rgb(p.muted)),
            )
    }
}

fn stat_card(p: Palette, id: &str, label: &str, value: String) -> impl IntoElement + 'static {
    v_flex()
        .flex_1()
        .p_3()
        .gap_1()
        .bg(rgb(p.panel))
        .border_1()
        .border_color(rgb(p.border))
        .rounded_md()
        .child(
            Label::new(label.to_owned())
                .id(SharedString::from(format!("stat-{id}-label")))
                .text_xs()
                .text_color(rgb(p.muted)),
        )
        .child(
            Label::new(value)
                .id(SharedString::from(format!("stat-{id}-value")))
                .text_lg()
                .font_bold(),
        )
}

fn form_row(
    p: Palette,
    id: &str,
    label: &str,
    input: impl IntoElement + 'static,
) -> impl IntoElement + 'static {
    h_flex()
        .gap_2()
        .items_center()
        .child(
            Label::new(label.to_owned())
                .id(SharedString::from(format!("form-{id}")))
                .w(px(140.))
                .text_sm()
                .text_color(rgb(p.muted)),
        )
        .child(div().flex_1().child(input))
}

fn meta_rows(p: Palette, prefix: &str, meta: Option<&CertMetadata>) -> impl IntoElement + 'static {
    let rows: Vec<(&str, String)> = match meta {
        Some(meta) => vec![
            ("主体", meta.subject_dn.clone()),
            ("颁发者", meta.issuer_dn.clone()),
            ("序列号", meta.serial_hex.clone()),
            ("CN", meta.subject_cn.clone().unwrap_or_default()),
            ("O", meta.subject_o.clone().unwrap_or_default()),
            ("C", meta.subject_c.clone().unwrap_or_default()),
            (
                "公钥算法",
                meta.public_key_algorithm.clone().unwrap_or_default(),
            ),
            (
                "签名算法",
                meta.signature_algorithm.clone().unwrap_or_default(),
            ),
            ("是否 CA", meta.is_ca.to_string()),
            (
                "路径长度",
                meta.path_len.map(|v| v.to_string()).unwrap_or_default(),
            ),
            ("生效(unix)", meta.not_before_unix.to_string()),
            ("失效(unix)", meta.not_after_unix.to_string()),
            ("指纹 SHA256", meta.fingerprint_sha256.clone()),
        ],
        None => vec![("（无元数据）", String::new())],
    };
    v_flex().gap_1().children(
        rows.into_iter()
            .enumerate()
            .map(move |(index, (key, value))| {
                let prefix = prefix.to_owned();
                h_flex()
                    .gap_2()
                    .child(
                        Label::new(key.to_owned())
                            .id(SharedString::from(format!("{prefix}-key-{index}")))
                            .w(px(86.))
                            .text_xs()
                            .text_color(rgb(p.muted)),
                    )
                    .child(
                        Label::new(value)
                            .id(SharedString::from(format!("{prefix}-value-{index}")))
                            .text_xs()
                            .flex_1(),
                    )
            }),
    )
}

fn code_block(
    p: Palette,
    id: &'static str,
    text: String,
    max_height: f32,
) -> impl IntoElement + 'static {
    v_flex()
        .id(id)
        .p_2()
        .gap_0()
        .bg(rgb(p.code_bg))
        .border_1()
        .border_color(rgb(p.border))
        .rounded_md()
        .max_h(px(max_height))
        .overflow_y_scroll()
        .children(text.lines().enumerate().map(move |(index, line)| {
            Label::new(line.to_owned())
                .id(SharedString::from(format!("{id}-line-{index}")))
                .text_xs()
                .text_color(rgb(p.text))
        }))
}

fn main() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);
            Theme::change(ThemeMode::Dark, None, cx);
            let mut options = TitleBar::window_options();
            options.window_bounds = Some(WindowBounds::Windowed(Bounds::centered(
                None,
                size(px(1280.), px(820.)),
                cx,
            )));
            options.titlebar = Some(TitlebarOptions {
                title: Some("rust-openssl-pki 管理后台（GPUI）".into()),
                ..TitleBar::title_bar_options()
            });
            gpui_kit::open_window(options, cx, |window, cx| {
                cx.new(|cx| PkiAdminApp::new(window, cx))
            })
            .detach_and_log_err(cx);
        });
}
