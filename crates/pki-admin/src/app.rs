//! 应用状态、模板表单与后台操作。

use std::collections::HashSet;
use std::sync::Arc;

use gpui_kit::component::input::{InputState, TextareaState};
use gpui_kit::component::*;
use gpui_kit::*;

use crate::config::{self, DbKind};
use crate::db::TemplateDb;
use crate::state::{AdminState, CaInfo, CaRole, IssuedInfo, TemplateDto};
use crate::ui::{
    make_input, make_textarea, Palette, DARK_PALETTE, EKU_LIST, KU_LIST, LIGHT_PALETTE,
};
use pki_core::utils::x509::CertMetadata;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tab {
    Overview,
    Tree,
    Issue,
    Templates,
    Ca,
    Settings,
}

impl Tab {
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Overview => "概览",
            Self::Tree => "证书链",
            Self::Issue => "签发证书",
            Self::Templates => "模板",
            Self::Ca => "CA 管理",
            Self::Settings => "设置",
        }
    }
    pub(crate) const ALL: [Tab; 6] = [
        Tab::Overview,
        Tab::Tree,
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
    pub(crate) selected_root: Option<String>,
    pub(crate) chain_unchecked: HashSet<String>,
    pub(crate) creating_root: bool,
    pub(crate) viewport_width: f32,
    pub(crate) viewport_height: f32,
    pub(crate) chain_dir: Entity<InputState>,
    pub(crate) busy: bool,
    pub(crate) admin: AdminState,
    pub(crate) db: Arc<TemplateDb>,
    pub(crate) cas: Vec<CaInfo>,
    pub(crate) issued: Vec<IssuedInfo>,
    pub(crate) ca_role: CaRole,
    pub(crate) ca_parent: Option<String>,
    pub(crate) issue_parent: Option<String>,
    pub(crate) leaf_alg: Option<String>,
    pub(crate) db_error: Option<String>,
    pub(crate) db_warning: Option<String>,
    pub(crate) db_kind: DbKind,
    pub(crate) db_url: Entity<InputState>,
    pub(crate) db_password: Entity<InputState>,
    pub(crate) db_has_password: bool,
    pub(crate) db_startup_started: bool,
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

        let startup_config = config::load().unwrap_or_default();
        let db = if startup_config.kind.is_remote() {
            TemplateDb::connect_sqlite_stub(startup_config)
        } else {
            TemplateDb::connect()
        };
        let db_config = db.config().clone();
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
            selected_root: None,
            chain_unchecked: HashSet::new(),
            creating_root: false,
            viewport_width: 1400.0,
            viewport_height: 900.0,
            chain_dir: make_input(window, cx, "export", false),
            busy: false,
            admin: AdminState::default(),
            db: Arc::new(db),
            cas: Vec::new(),
            issued: Vec::new(),
            ca_role: CaRole::Root,
            ca_parent: None,
            issue_parent: None,
            leaf_alg: None,
            db_error: None,
            db_warning: None,
            db_kind: db_config.kind,
            db_url: make_input(window, cx, &db_url_value, false),
            db_password: make_input(window, cx, "", true),
            db_has_password: false,
            db_startup_started: false,
            ca_alg: "Rsa2048".to_owned(),
            ca_dn: make_input(window, cx, "CN=Demo Root CA,O=Demo,C=CN", false),
            ca_days: make_input(window, cx, "3650", false),
            ca_path_len: make_input(window, cx, "", false),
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

    pub(crate) fn scaled_height(&self, ratio: f32, min: f32, max: f32) -> Pixels {
        px((self.viewport_height * ratio).clamp(min, max))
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
        self.cas = self.admin.ca_infos();
        self.issued = self.admin.issued_infos();
        self.leaf_alg = self.admin.leaf_key_algorithm();
        self.db_error = self.db.error.clone();
        self.db_warning = self.db.warning.clone();
        let root = self
            .cas
            .iter()
            .find(|ca| ca.role == CaRole::Root)
            .map(|ca| ca.serial.clone());
        if root.is_none() {
            self.ca_role = CaRole::Root;
            self.ca_parent = None;
        } else {
            self.creating_root = false;
            if self.ca_role == CaRole::Root {
                self.ca_role = CaRole::Policy;
            }
            if let Some(selected) = self.selected.clone() {
                if let Some(root_serial) = self.root_of(&selected) {
                    self.selected_root = Some(root_serial);
                }
            }
        }
        if let Some(selected) = &self.selected_root {
            if !self.cas.iter().any(|ca| &ca.serial == selected) {
                self.selected_root = None;
            }
        }
        if let Some(parent) = &self.ca_parent {
            let role = self.ca_role;
            if !self
                .cas
                .iter()
                .any(|ca| &ca.serial == parent && ca.online && ca.role.next_roles().contains(&role))
            {
                self.ca_parent = None;
            }
        }
        if self.ca_parent.is_none() {
            let role = self.ca_role;
            self.ca_parent = self
                .cas
                .iter()
                .find(|ca| ca.online && ca.role.next_roles().contains(&role))
                .map(|ca| ca.serial.clone());
        }
        if let Some(parent) = &self.issue_parent {
            if !self
                .cas
                .iter()
                .any(|ca| &ca.serial == parent && ca.role.can_sign_leaf() && ca.online)
            {
                self.issue_parent = None;
            }
        }
        if self.issue_parent.is_none() {
            self.issue_parent = self
                .cas
                .iter()
                .find(|ca| ca.role.can_sign_leaf() && ca.online)
                .map(|ca| ca.serial.clone());
        }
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
    fn root_of(&self, serial: &str) -> Option<String> {
        let mut current = Some(serial.to_owned());
        while let Some(id) = current {
            let ca = self.cas.iter().find(|ca| ca.serial == id)?;
            if ca.role == CaRole::Root {
                return Some(ca.serial.clone());
            }
            current = ca.parent.clone();
        }
        None
    }

    pub(crate) fn select_ca(&mut self, serial: &str) {
        self.selected_root = self.root_of(serial);
        self.select_cert(serial);
    }

    pub(crate) fn selected_meta(&self) -> Option<&CertMetadata> {
        let serial = self.selected.as_deref()?;
        self.cas
            .iter()
            .find(|ca| ca.serial == serial)
            .and_then(|ca| ca.meta.as_ref())
            .or_else(|| {
                self.issued
                    .iter()
                    .find(|cert| cert.serial == serial)
                    .and_then(|cert| cert.meta.as_ref())
            })
    }

    pub(crate) fn selected_title(&self) -> String {
        let Some(serial) = self.selected.as_deref() else {
            return "未选择任何对象".to_owned();
        };
        if let Some(ca) = self.cas.iter().find(|ca| ca.serial == serial) {
            return format!("{} · {}", ca.role.label(), ca.dn);
        }
        self.issued
            .iter()
            .find(|cert| cert.serial == serial)
            .map(|cert| cert.subject.clone())
            .unwrap_or_else(|| serial.to_owned())
    }

    pub(crate) fn begin_create_root(&mut self, cx: &mut Context<Self>) {
        if self.cas.iter().any(|ca| ca.role == CaRole::Root) {
            return;
        }
        self.creating_root = true;
        self.ca_role = CaRole::Root;
        self.ca_parent = None;
        self.tab = Tab::Ca;
        cx.notify();
    }

    pub(crate) fn select_root(&mut self, serial: &str) {
        self.selected_root = Some(serial.to_owned());
        self.select_cert(serial);
    }

    pub(crate) fn select_cert(&mut self, serial: &str) {
        self.selected = Some(serial.to_owned());
        self.chain_unchecked.clear();
    }
}
