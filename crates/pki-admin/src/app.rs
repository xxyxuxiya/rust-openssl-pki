//! 应用状态、模板表单与后台操作。

use std::sync::Arc;

use gpui_kit::component::input::{InputState, TextareaState};
use gpui_kit::component::*;
use gpui_kit::*;

use crate::config::{self, DbKind};
use crate::db::TemplateDb;
use crate::state::{
    parse_alg, AdminState, ApplyResult, CaInfo, IssuedInfo, LeafOptionsDto, TemplateDto,
    TemplateInputsDto,
};
use crate::ui::{
    input_value, make_input, make_textarea, parse_oid_lines, parse_opt_u8, parse_u64, split_csv,
    textarea_value, Palette, DARK_PALETTE, EKU_LIST, KU_LIST, LIGHT_PALETTE,
};
use pki_core::template;
use pki_core::utils::x509::CertMetadata;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tab {
    Overview,
    Issue,
    Templates,
    Ca,
    Settings,
}

impl Tab {
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Overview => "概览",
            Self::Issue => "签发证书",
            Self::Templates => "模板",
            Self::Ca => "CA 管理",
            Self::Settings => "设置",
        }
    }
    pub(crate) const ALL: [Tab; 5] = [
        Tab::Overview,
        Tab::Issue,
        Tab::Templates,
        Tab::Ca,
        Tab::Settings,
    ];
}

pub(crate) struct TplForm {
    pub(crate) name: Entity<InputState>,
    pub(crate) fixed_dn: Entity<InputState>,
    pub(crate) variable_dn: Entity<InputState>,
    pub(crate) validity_days: Entity<InputState>,
    pub(crate) key_usage: Entity<InputState>,
    pub(crate) eku: Entity<InputState>,
    pub(crate) san_dns: Entity<InputState>,
    pub(crate) custom_oids: Entity<TextareaState>,
    pub(crate) variable_validity: bool,
    pub(crate) variable_san: bool,
}

impl TplForm {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<PkiAdminApp>, name: &str) -> Self {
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

    pub(crate) fn from_dto(
        window: &mut Window,
        cx: &mut Context<PkiAdminApp>,
        dto: &TemplateDto,
    ) -> Self {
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

pub(crate) struct PkiAdminApp {
    pub(crate) tab: Tab,
    pub(crate) dark: bool,
    pub(crate) details_open: bool,
    pub(crate) status: String,
    pub(crate) selected: Option<String>,
    pub(crate) busy: bool,
    pub(crate) admin: AdminState,
    pub(crate) db: Arc<TemplateDb>,
    pub(crate) ca: Option<CaInfo>,
    pub(crate) issued: Vec<IssuedInfo>,
    pub(crate) leaf_alg: Option<String>,
    pub(crate) db_error: Option<String>,
    pub(crate) db_warning: Option<String>,
    pub(crate) db_kind: DbKind,
    pub(crate) db_url: Entity<InputState>,
    pub(crate) db_password: Entity<InputState>,
    pub(crate) db_has_password: bool,
    pub(crate) ca_alg: String,
    pub(crate) ca_dn: Entity<InputState>,
    pub(crate) ca_days: Entity<InputState>,
    pub(crate) ca_path_len: Entity<InputState>,
    pub(crate) leaf_alg_choice: String,
    pub(crate) leaf_dn: Entity<InputState>,
    pub(crate) leaf_days: Entity<InputState>,
    pub(crate) csr: Entity<TextareaState>,
    pub(crate) ku: Vec<(String, bool)>,
    pub(crate) eku: Vec<(String, bool)>,
    pub(crate) san_dns: Entity<InputState>,
    pub(crate) san_ips: Entity<InputState>,
    pub(crate) p12_password: Entity<InputState>,
    pub(crate) p12_alias: Entity<InputState>,
    pub(crate) p12_dir: Entity<InputState>,
    pub(crate) tpl_names: Vec<String>,
    pub(crate) tpl_form: TplForm,
    pub(crate) tpl_preview: String,
    pub(crate) tpl_issue: Option<TemplateDto>,
    pub(crate) tpl_dn_inputs: Vec<Entity<InputState>>,
    pub(crate) tpl_oid_inputs: Vec<Entity<InputState>>,
    pub(crate) tpl_validity_input: Entity<InputState>,
    pub(crate) tpl_san_input: Entity<InputState>,
}

impl PkiAdminApp {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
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

        let db = TemplateDb::connect();
        let db_config = db.config().clone();
        let db_has_password =
            db_config.kind.is_remote() && config::load_password().ok().flatten().is_some();
        let db_url_value = if db_config.url.is_empty() {
            db_config.kind.default_url().to_owned()
        } else {
            db_config.url.clone()
        };

        let mut app = Self {
            tab: Tab::Overview,
            dark: true,
            details_open: true,
            status: "就绪".to_owned(),
            selected: None,
            busy: false,
            admin: AdminState::default(),
            db: Arc::new(db),
            ca: None,
            issued: Vec::new(),
            leaf_alg: None,
            db_error: None,
            db_warning: None,
            db_kind: db_config.kind,
            db_url: make_input(window, cx, &db_url_value, false),
            db_password: make_input(window, cx, "", true),
            db_has_password,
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
        if let Some(warning) = app.db_warning.clone() {
            app.status = warning;
        }
        app
    }

    pub(crate) fn palette(&self) -> Palette {
        if self.dark {
            DARK_PALETTE
        } else {
            LIGHT_PALETTE
        }
    }

    pub(crate) fn toggle_theme(&mut self, cx: &mut Context<Self>) {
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

    pub(crate) fn refresh_state(&mut self) {
        self.ca = self.admin.ca_info();
        self.issued = self.admin.issued_infos();
        self.leaf_alg = self.admin.leaf_key_algorithm();
        self.db_error = self.db.error.clone();
        self.db_warning = self.db.warning.clone();
    }

    pub(crate) fn refresh_templates(&mut self) {
        let rows = self.db.list();
        self.apply_template_list(rows);
    }

    pub(crate) fn apply_template_list(&mut self, rows: Result<Vec<(String, String)>, String>) {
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

    pub(crate) fn ensure_idle(&mut self, cx: &mut Context<Self>) -> bool {
        if self.busy {
            self.status = "正在处理上一个操作，请稍候…".to_owned();
            cx.notify();
            false
        } else {
            true
        }
    }

    pub(crate) fn begin_busy(&mut self, cx: &mut Context<Self>, label: &str) -> bool {
        if !self.ensure_idle(cx) {
            return false;
        }
        self.busy = true;
        self.status = format!("正在{label}…");
        cx.notify();
        true
    }

    /// 把 AdminState 移入后台线程执行，完成后回写状态，避免阻塞 UI。
    pub(crate) fn spawn_admin_task<T, F, A>(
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
    pub(crate) fn spawn_db_task<T, F, A>(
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

    pub(crate) fn template_from_form(&self, cx: &App) -> TemplateDto {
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

    pub(crate) fn do_create_ca(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

    pub(crate) fn do_generate_key(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

    pub(crate) fn do_generate_csr(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

    pub(crate) fn do_issue(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

    pub(crate) fn do_export_p12(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

    pub(crate) fn do_template_init(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

    pub(crate) fn do_template_refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

    pub(crate) fn do_template_new(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = format!("template-{}", self.tpl_names.len() + 1);
        self.tpl_form = TplForm::new(window, cx, &name);
        self.tpl_preview.clear();
        self.status = "已新建空白模板（填写后保存）".to_owned();
        cx.notify();
    }

    pub(crate) fn do_template_load(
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

    pub(crate) fn do_template_save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

    pub(crate) fn do_template_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

    pub(crate) fn do_template_preview(&mut self, cx: &mut Context<Self>) {
        let dto = self.template_from_form(cx);
        self.tpl_preview = template::to_asn1(&dto.into_template());
        cx.notify();
    }

    pub(crate) fn do_select_issue_template(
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

    pub(crate) fn do_apply_template(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        csr_only: bool,
    ) {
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

    pub(crate) fn selected_meta(&self) -> Option<&CertMetadata> {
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
