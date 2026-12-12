//! `pki-admin`：rust-openssl-pki 管理后台桌面应用。
//!
//! 布局参考 DBX：顶栏 + 标签栏 + 左树 + 中央工作区 + 右侧详情 + 底部状态栏。
//! 本地完成：密钥生成（RSA/EC）、CSR 生成/导入、本地签发、导出 P12（口令外部输入）。
//! 按架构要求：**不调用 pki-api**。

mod db;

use eframe::egui;
use pki_core::pki::{self, KeyAlgorithm, LocalKey};
use pki_core::utils::x509::{CertMetadata, EkuKind, KeyUsageKind, LeafOptions};

const WINDOW_TITLE: &str = "rust-openssl-pki 管理后台";

fn main() -> eframe::Result<()> {
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([1000.0, 640.0])
            .with_title(WINDOW_TITLE),
        ..Default::default()
    };
    eframe::run_native(
        WINDOW_TITLE,
        native_options,
        Box::new(|cc| {
            setup_fonts(&cc.egui_ctx);
            Ok(Box::new(AdminApp::default()))
        }),
    )
}

/// 加载系统中文字体（egui 默认字体不含 CJK）。
fn setup_fonts(ctx: &egui::Context) {
    const CANDIDATES: [&str; 3] = [
        "C:\\Windows\\Fonts\\simhei.ttf",
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\simsun.ttc",
    ];
    for path in CANDIDATES {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let mut fonts = egui::FontDefinitions::default();
        fonts.font_data.insert(
            "cjk".to_owned(),
            std::sync::Arc::new(egui::FontData::from_owned(bytes)),
        );
        if let Some(list) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            list.insert(0, "cjk".to_owned());
        }
        if let Some(list) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            list.push("cjk".to_owned());
        }
        ctx.set_fonts(fonts);
        break;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Issue,
    Templates,
    Cas,
    Settings,
}

impl Tab {
    fn title(self) -> &'static str {
        match self {
            Tab::Overview => "概览",
            Tab::Issue => "签发证书",
            Tab::Templates => "模板",
            Tab::Cas => "CA 管理",
            Tab::Settings => "设置",
        }
    }
    fn all() -> [Tab; 5] {
        [
            Tab::Overview,
            Tab::Issue,
            Tab::Templates,
            Tab::Cas,
            Tab::Settings,
        ]
    }
}

/// 本地 CA。
struct LocalCa {
    dn: String,
    key: LocalKey,
    cert_pem: String,
}

/// 已签发证书。
struct IssuedCert {
    subject: String,
    serial: String,
    cert_pem: String,
    key: LocalKey,
    meta: Option<CertMetadata>,
}

struct AdminApp {
    dark: bool,
    sidebar_open: bool,
    right_open: bool,
    tab: Tab,
    status: String,
    selected: Option<String>,
    // CA
    ca_alg: KeyAlgorithm,
    ca_dn: String,
    ca_days: String,
    ca_path_len: String,
    ca: Option<LocalCa>,
    // 叶子证书
    leaf_alg: KeyAlgorithm,
    leaf_dn: String,
    leaf_days: String,
    leaf_key: Option<LocalKey>,
    csr_pem: String,
    // 扩展
    ku: Vec<(KeyUsageKind, bool)>,
    eku: Vec<(EkuKind, bool)>,
    san_dns: String,
    san_ips: String,
    // P12 导出
    p12_password: String,
    p12_alias: String,
    export_dir: String,
    // 结果
    issued: Vec<IssuedCert>,
    // 生成签发模板编辑器状态
    tpl: pki_core::template::CertTemplate,
    tpl_loaded_names: Vec<String>,
    tpl_list_need_refresh: bool,
    // 模板签发
    tpl_issue: Option<pki_core::template::CertTemplate>,
    tpl_dn_inputs: Vec<String>,
    tpl_san_input: String,
    tpl_validity_input: String,
    tpl_oid_inputs: Vec<String>,
    // 数据库
    db: db::TemplateDb,
}

impl Default for AdminApp {
    fn default() -> Self {
        Self {
            dark: true,
            sidebar_open: true,
            right_open: true,
            tab: Tab::Overview,
            status: "就绪".to_owned(),
            selected: None,
            ca_alg: KeyAlgorithm::Rsa2048,
            ca_dn: "CN=Demo Root CA,O=Demo,C=CN".to_owned(),
            ca_days: "3650".to_owned(),
            ca_path_len: "1".to_owned(),
            ca: None,
            leaf_alg: KeyAlgorithm::Rsa2048,
            leaf_dn: "CN=server.example.com,O=Demo,C=CN".to_owned(),
            leaf_days: "365".to_owned(),
            leaf_key: None,
            csr_pem: String::new(),
            ku: vec![
                (KeyUsageKind::DigitalSignature, true),
                (KeyUsageKind::KeyEncipherment, true),
                (KeyUsageKind::KeyCertSign, false),
                (KeyUsageKind::CrlSign, false),
                (KeyUsageKind::KeyAgreement, false),
            ],
            eku: vec![
                (EkuKind::ServerAuth, true),
                (EkuKind::ClientAuth, false),
                (EkuKind::CodeSigning, false),
                (EkuKind::EmailProtection, false),
            ],
            san_dns: "server.example.com".to_owned(),
            san_ips: String::new(),
            p12_password: String::new(),
            p12_alias: "cert".to_owned(),
            export_dir: "export".to_owned(),
            issued: Vec::new(),
            tpl: pki_core::template::CertTemplate::default(),
            tpl_loaded_names: Vec::new(),
            tpl_list_need_refresh: true,
            tpl_issue: None,
            tpl_dn_inputs: Vec::new(),
            tpl_san_input: String::new(),
            tpl_validity_input: String::new(),
            tpl_oid_inputs: Vec::new(),
            db: db::TemplateDb::connect(),
        }
    }
}

impl AdminApp {
    fn new_blank_template(&mut self) {
        self.tpl = pki_core::template::CertTemplate {
            name: format!("template-{}", self.tpl_loaded_names.len() + 1),
            ..pki_core::template::CertTemplate::default()
        };
        self.status = "已新建空白模板（填写后保存）".to_owned();
    }

    fn load_template_for_edit(&mut self, name: &str) {
        match self.db.get(name) {
            Ok(Some(asn1)) => match pki_core::template::from_asn1(&asn1) {
                Ok(t) => {
                    self.tpl = t;
                    self.status = format!("已加载 {name}");
                }
                Err(e) => self.status = format!("解析失败：{e}"),
            },
            Ok(None) => self.status = "模板不存在".to_owned(),
            Err(e) => self.status = format!("读取失败：{e}"),
        }
    }

    fn parse_u64(value: &str, default: u64) -> u64 {
        value.trim().parse().unwrap_or(default)
    }

    fn build_leaf_options(&self) -> LeafOptions {
        LeafOptions {
            key_usage: self
                .ku
                .iter()
                .filter(|(_, on)| *on)
                .map(|(k, _)| *k)
                .collect(),
            eku: self
                .eku
                .iter()
                .filter(|(_, on)| *on)
                .map(|(e, _)| *e)
                .collect(),
            san_dns: self
                .san_dns
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            san_ips: self
                .san_ips
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .filter_map(|s| s.parse().ok())
                .collect(),
            custom_extensions: Vec::new(),
        }
    }

    fn do_create_ca(&mut self) {
        let days = Self::parse_u64(&self.ca_days, 3650);
        let path_len = self.ca_path_len.trim().parse::<u8>().ok();
        match pki::create_self_signed_ca(self.ca_alg, &self.ca_dn, days, path_len) {
            Ok((key, cert)) => {
                self.status = format!("已创建 CA：{}", self.ca_dn);
                self.selected = Some("ca".to_owned());
                self.ca = Some(LocalCa {
                    dn: self.ca_dn.clone(),
                    key,
                    cert_pem: cert,
                });
            }
            Err(e) => self.status = format!("创建 CA 失败：{e}"),
        }
    }

    fn do_generate_key(&mut self) {
        match pki::generate_key(self.leaf_alg) {
            Ok(key) => {
                self.status = format!("已生成 {} 私钥", key.algorithm());
                self.leaf_key = Some(key);
            }
            Err(e) => self.status = format!("生成密钥失败：{e}"),
        }
    }

    fn do_generate_csr(&mut self) {
        let Some(key) = &self.leaf_key else {
            self.status = "请先生成密钥".to_owned();
            return;
        };
        match pki::create_csr(key, &self.leaf_dn) {
            Ok(csr) => {
                self.status = "已生成 CSR".to_owned();
                self.csr_pem = csr;
            }
            Err(e) => self.status = format!("生成 CSR 失败：{e}"),
        }
    }

    fn do_issue(&mut self) {
        let Some(ca) = &self.ca else {
            self.status = "请先在「CA 管理」创建 CA".to_owned();
            return;
        };
        if self.csr_pem.trim().is_empty() {
            self.status = "请先导入或生成 CSR".to_owned();
            return;
        }
        let days = Self::parse_u64(&self.leaf_days, 365);
        let options = self.build_leaf_options();
        match pki::issue(&ca.key, &ca.dn, &self.csr_pem, days, &options) {
            Ok(cert_pem) => {
                let meta = pki::cert_metadata(&cert_pem).ok();
                let subject = meta
                    .as_ref()
                    .and_then(|m| m.subject_cn.clone())
                    .unwrap_or_else(|| "(unknown)".to_owned());
                let serial = meta
                    .as_ref()
                    .map(|m| m.serial_hex.clone())
                    .unwrap_or_default();
                match self.leaf_key.clone() {
                    Some(key) => {
                        self.issued.push(IssuedCert {
                            subject: subject.clone(),
                            serial: serial.clone(),
                            cert_pem,
                            key,
                            meta,
                        });
                        self.selected = Some(format!("cert:{serial}"));
                        self.status = format!("已签发：{subject}");
                    }
                    None => {
                        self.status = "签发成功，但缺少私钥无法导出 P12；请先生成密钥".to_owned();
                    }
                }
            }
            Err(e) => self.status = format!("签发失败：{e}"),
        }
    }

    fn load_template_for_issue(&mut self, name: &str) {
        match self.db.get(name) {
            Ok(Some(asn1)) => match pki_core::template::from_asn1(&asn1) {
                Ok(t) => {
                    self.tpl_dn_inputs = vec![String::new(); t.variable_dn.len()];
                    self.tpl_oid_inputs =
                        vec![String::new(); t.custom_oids.iter().filter(|c| c.variable).count()];
                    self.tpl_validity_input = t.validity_days.to_string();
                    self.tpl_san_input = String::new();
                    self.tpl_issue = Some(t);
                    self.status = format!("已加载模板 {name}");
                }
                Err(e) => self.status = format!("解析失败：{e}"),
            },
            Ok(None) => self.status = "模板不存在".to_owned(),
            Err(e) => self.status = format!("读取失败：{e}"),
        }
    }

    fn issue_from_template(&mut self, csr_only: bool) {
        let Some(tpl) = self.tpl_issue.clone() else {
            self.status = "请先选择模板".to_owned();
            return;
        };
        let (ca_key, ca_dn) = match &self.ca {
            Some(c) => (c.key.clone(), c.dn.clone()),
            None => {
                self.status = "请先在「CA 管理」创建 CA".to_owned();
                return;
            }
        };
        let Some(key) = self.leaf_key.clone() else {
            self.status = "请先生成密钥（签发页上方）".to_owned();
            return;
        };
        let inputs = pki_core::template::TemplateInputs {
            dn_values: self.tpl_dn_inputs.clone(),
            validity_days: self.tpl_validity_input.trim().parse().ok(),
            san_dns: split_csv(&self.tpl_san_input),
            custom_oid_values: self.tpl_oid_inputs.clone(),
        };
        let applied = match pki_core::template::apply(&tpl, &inputs) {
            Ok(a) => a,
            Err(e) => {
                self.status = format!("模板参数错误：{e}");
                return;
            }
        };
        let csr = match pki::create_csr(&key, &applied.dn) {
            Ok(c) => c,
            Err(e) => {
                self.status = format!("生成 CSR 失败：{e}");
                return;
            }
        };
        self.csr_pem = csr.clone();
        if csr_only {
            self.status = "已按模板生成 CSR".to_owned();
            return;
        }
        match pki::issue(
            &ca_key,
            &ca_dn,
            &csr,
            applied.validity_days,
            &applied.options,
        ) {
            Ok(cert_pem) => {
                let meta = pki::cert_metadata(&cert_pem).ok();
                let subject = meta
                    .as_ref()
                    .and_then(|m| m.subject_cn.clone())
                    .unwrap_or_else(|| "(unknown)".to_owned());
                let serial = meta
                    .as_ref()
                    .map(|m| m.serial_hex.clone())
                    .unwrap_or_default();
                self.issued.push(IssuedCert {
                    subject: subject.clone(),
                    serial: serial.clone(),
                    cert_pem,
                    key,
                    meta,
                });
                self.selected = Some(format!("cert:{serial}"));
                self.status = format!("已按模板签发：{subject}");
            }
            Err(e) => self.status = format!("签发失败：{e}"),
        }
    }

    fn do_export_p12(&mut self) {
        let Some(cert) = self.issued.last() else {
            self.status = "没有可导出的证书".to_owned();
            return;
        };
        if self.p12_password.is_empty() {
            self.status = "请输入 P12 密码".to_owned();
            return;
        }
        let ca_pems: Vec<String> = self.ca.iter().map(|c| c.cert_pem.clone()).collect();
        match pki::export_p12(
            &cert.key,
            &cert.cert_pem,
            &ca_pems,
            &self.p12_password,
            &self.p12_alias,
        ) {
            Ok(der) => {
                let dir = self.export_dir.trim();
                let _ = std::fs::create_dir_all(dir);
                let path = std::path::Path::new(dir).join(format!("{}.p12", self.p12_alias));
                match std::fs::write(&path, &der) {
                    Ok(_) => {
                        self.status = format!("已导出：{}（{} 字节）", path.display(), der.len())
                    }
                    Err(e) => self.status = format!("写文件失败：{e}"),
                }
            }
            Err(e) => self.status = format!("导出 P12 失败：{e}"),
        }
    }
}

/// 渲染证书元数据为属性表。
fn render_meta(ui: &mut egui::Ui, meta: Option<&CertMetadata>) {
    let Some(m) = meta else {
        ui.weak("（无元数据）");
        return;
    };
    egui::Grid::new("meta_grid")
        .num_columns(2)
        .striped(true)
        .show(ui, |ui| {
            let rows: [(&str, String); 13] = [
                ("主体", m.subject_dn.clone()),
                ("颁发者", m.issuer_dn.clone()),
                ("序列号", m.serial_hex.clone()),
                ("CN", m.subject_cn.clone().unwrap_or_default()),
                ("O", m.subject_o.clone().unwrap_or_default()),
                ("C", m.subject_c.clone().unwrap_or_default()),
                (
                    "公钥算法",
                    m.public_key_algorithm.clone().unwrap_or_default(),
                ),
                (
                    "签名算法",
                    m.signature_algorithm.clone().unwrap_or_default(),
                ),
                ("是否 CA", m.is_ca.to_string()),
                (
                    "路径长度",
                    m.path_len.map(|v| v.to_string()).unwrap_or_default(),
                ),
                ("生效(unix)", m.not_before_unix.to_string()),
                ("失效(unix)", m.not_after_unix.to_string()),
                ("指纹 SHA256", m.fingerprint_sha256.clone()),
            ];
            for (key, value) in rows {
                ui.label(key);
                ui.label(value);
                ui.end_row();
            }
        });
}

fn split_csv(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_custom_oids(text: &str) -> Vec<pki_core::template::CustomOidDef> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split('|').map(str::trim).collect();
        if parts.len() >= 2 && !parts[0].is_empty() {
            let flag = |v: Option<&&str>| {
                v.map(|v| *v == "1" || v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false)
            };
            out.push(pki_core::template::CustomOidDef {
                oid: parts[0].to_owned(),
                value: parts.get(1).unwrap_or(&"").to_string(),
                critical: flag(parts.get(2)),
                variable: flag(parts.get(3)),
            });
        }
    }
    out
}

impl eframe::App for AdminApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        ctx.set_visuals(if self.dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        });

        // 模板列表懒加载（首帧或变更后刷新）
        if self.tpl_list_need_refresh && self.db.error.is_none() {
            if let Ok(rows) = self.db.list() {
                self.tpl_loaded_names = rows.into_iter().map(|(n, _)| n).collect();
                self.tpl_list_need_refresh = false;
            }
        }

        // 顶栏
        egui::Panel::top("toolbar").show(ui, |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                ui.strong("rust-openssl-pki 管理后台");
                ui.separator();
                if ui.button("＋ 新建模板").clicked() {
                    self.new_blank_template();
                    self.tab = Tab::Templates;
                }
                if ui.button("＋ 新建 CA").clicked() {
                    self.tab = Tab::Cas;
                }
                if ui.button("＋ 签发证书").clicked() {
                    self.tab = Tab::Issue;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(if self.right_open {
                            "隐藏详情"
                        } else {
                            "显示详情"
                        })
                        .clicked()
                    {
                        self.right_open = !self.right_open;
                    }
                    if ui.button("设置").clicked() {
                        self.tab = Tab::Settings;
                    }
                    if ui
                        .button(if self.dark {
                            "☀ 浅色"
                        } else {
                            "🌙 深色"
                        })
                        .clicked()
                    {
                        self.dark = !self.dark;
                    }
                });
            });
            ui.add_space(2.0);
        });

        // 标签栏
        egui::Panel::top("tabbar").show(ui, |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                for tab in Tab::all() {
                    if ui
                        .selectable_label(self.tab == tab, format!(" {} ", tab.title()))
                        .clicked()
                    {
                        self.tab = tab;
                    }
                }
            });
            ui.add_space(2.0);
        });

        // 状态栏
        egui::Panel::bottom("status").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(format!(
                    "CA：{}",
                    if self.ca.is_some() {
                        "已就绪"
                    } else {
                        "未创建"
                    }
                ));
                ui.separator();
                ui.label(format!("已签发 {}", self.issued.len()));
                ui.separator();
                ui.label(format!("状态：{}", self.status));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(format!("v{}", env!("CARGO_PKG_VERSION")));
                });
            });
        });

        // 左侧对象树
        if self.sidebar_open {
            egui::Panel::left("sidebar")
                .resizable(true)
                .default_size(240.0)
                .show(ui, |ui| {
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.strong("对象");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("收起").clicked() {
                                self.sidebar_open = false;
                            }
                        });
                    });
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.label("CA");
                            let ca_selected = self.selected.as_deref() == Some("ca");
                            let ca_label = self
                                .ca
                                .as_ref()
                                .map(|c| format!("🔒 {}", c.dn))
                                .unwrap_or_else(|| "🔒 (未创建)".to_owned());
                            if ui.selectable_label(ca_selected, ca_label).clicked() {
                                self.selected = Some("ca".to_owned());
                                self.tab = Tab::Cas;
                            }
                            ui.separator();
                            ui.label(format!("证书（{}）", self.issued.len()));
                            for cert in &self.issued {
                                let id = format!("cert:{}", cert.serial);
                                let selected = self.selected.as_deref() == Some(id.as_str());
                                if ui
                                    .selectable_label(selected, format!("📄 {}", cert.subject))
                                    .clicked()
                                {
                                    self.selected = Some(id);
                                    self.tab = Tab::Issue;
                                }
                            }
                        });
                });
        }

        // 右侧详情
        if self.right_open {
            egui::Panel::right("right")
                .resizable(true)
                .default_size(320.0)
                .show(ui, |ui| {
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.strong("详情");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("×").clicked() {
                                self.right_open = false;
                            }
                        });
                    });
                    ui.separator();
                    let mut shown = false;
                    if let Some(cert) = self.issued.iter().find(|c| {
                        self.selected.as_deref() == Some(format!("cert:{}", c.serial).as_str())
                    }) {
                        render_meta(ui, cert.meta.as_ref());
                        shown = true;
                    }
                    if !shown && self.selected.as_deref() == Some("ca") {
                        if let Some(ca) = &self.ca {
                            ui.label(format!("CA：{}", ca.dn));
                            ui.separator();
                            let meta = pki::cert_metadata(&ca.cert_pem).ok();
                            render_meta(ui, meta.as_ref());
                            shown = true;
                        }
                    }
                    if !shown {
                        ui.weak("未选择任何对象");
                    }
                });
        }

        // 中央工作区
        egui::CentralPanel::default().show(ui, |ui| {
            match self.tab {
                Tab::Overview => {
                    ui.heading("概览");
                    ui.separator();
                    ui.label("本工具在本地完成密钥生成、CSR、签发与 P12 导出，不调用 pki-api。");
                    ui.add_space(6.0);
                    egui::Grid::new("overview_grid")
                        .num_columns(2)
                        .striped(true)
                        .show(ui, |ui| {
                            ui.label("CA");
                            ui.label(
                                self.ca
                                    .as_ref()
                                    .map(|c| format!("{}（已创建）", c.dn))
                                    .unwrap_or_else(|| "未创建".to_owned()),
                            );
                            ui.end_row();
                            ui.label("已签发证书");
                            ui.label(self.issued.len().to_string());
                            ui.end_row();
                            ui.label("叶子私钥");
                            ui.label(
                                self.leaf_key
                                    .as_ref()
                                    .map(|k| format!("已生成（{}）", k.algorithm()))
                                    .unwrap_or_else(|| "未生成".to_owned()),
                            );
                            ui.end_row();
                        });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("创建 CA").clicked() {
                            self.tab = Tab::Cas;
                        }
                        if ui.button("签发证书").clicked() {
                            self.tab = Tab::Issue;
                        }
                    });
                }
                Tab::Templates => {
                    ui.heading("签发模板");
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label(match &self.db.error {
                            Some(e) => format!("数据库：未连接（{e}）"),
                            None => "数据库：已配置".to_owned(),
                        });
                        if ui.button("初始化模板表").clicked() {
                            match self.db.ensure_table() {
                                Ok(_) => self.status = "模板表已就绪".to_owned(),
                                Err(e) => self.status = format!("初始化失败：{e}"),
                            }
                        }
                        if ui.button("＋ 新建模板").clicked() {
                            self.new_blank_template();
                        }
                        if ui.button("刷新列表").clicked() {
                            match self.db.list() {
                                Ok(rows) => {
                                    self.tpl_loaded_names =
                                        rows.into_iter().map(|(n, _)| n).collect();
                                    self.status =
                                        format!("共 {} 个模板", self.tpl_loaded_names.len());
                                }
                                Err(e) => self.status = format!("读取失败：{e}"),
                            }
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        let names = self.tpl_loaded_names.clone();
                        if names.is_empty() {
                            ui.weak("（暂无模板，点「＋ 新建模板」创建）");
                        }
                        for name in names {
                            let current = self.tpl.name == name;
                            if ui.selectable_label(current, &name).clicked() {
                                self.load_template_for_edit(&name);
                            }
                        }
                    });
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("模板名：");
                        ui.add(egui::TextEdit::singleline(&mut self.tpl.name).desired_width(180.0));
                        ui.label("固定 DN：");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.tpl.fixed_dn).desired_width(320.0),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label("变量 DN（逗号）：");
                        let mut s = self.tpl.variable_dn.join(",");
                        if ui
                            .add(egui::TextEdit::singleline(&mut s).desired_width(240.0))
                            .changed()
                        {
                            self.tpl.variable_dn = split_csv(&s);
                        }
                        ui.label("有效期(天)：");
                        let mut d = self.tpl.validity_days.to_string();
                        if ui
                            .add(egui::TextEdit::singleline(&mut d).desired_width(70.0))
                            .changed()
                        {
                            if let Ok(v) = d.trim().parse() {
                                self.tpl.validity_days = v;
                            }
                        }
                        ui.checkbox(&mut self.tpl.variable_validity, "有效期外部输入");
                    });
                    ui.horizontal(|ui| {
                        ui.label("KeyUsage（逗号）：");
                        let mut s = self.tpl.key_usage.join(",");
                        if ui
                            .add(egui::TextEdit::singleline(&mut s).desired_width(300.0))
                            .changed()
                        {
                            self.tpl.key_usage = split_csv(&s);
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("EKU（逗号）：");
                        let mut s = self.tpl.eku.join(",");
                        if ui
                            .add(egui::TextEdit::singleline(&mut s).desired_width(260.0))
                            .changed()
                        {
                            self.tpl.eku = split_csv(&s);
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("固定 SAN DNS（逗号）：");
                        let mut s = self.tpl.san_dns.join(",");
                        if ui
                            .add(egui::TextEdit::singleline(&mut s).desired_width(300.0))
                            .changed()
                        {
                            self.tpl.san_dns = split_csv(&s);
                        }
                        ui.checkbox(&mut self.tpl.variable_san, "SAN 允许外部输入");
                    });
                    ui.separator();
                    ui.label("自定义 OID（每行 oid|value|critical|variable，后两项 1/0）：");
                    let mut oid_text = self
                        .tpl
                        .custom_oids
                        .iter()
                        .map(|c| {
                            format!(
                                "{}|{}|{}|{}",
                                c.oid,
                                c.value,
                                if c.critical { 1 } else { 0 },
                                if c.variable { 1 } else { 0 }
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    if ui
                        .add(
                            egui::TextEdit::multiline(&mut oid_text)
                                .desired_rows(4)
                                .desired_width(f32::INFINITY)
                                .code_editor(),
                        )
                        .changed()
                    {
                        self.tpl.custom_oids = parse_custom_oids(&oid_text);
                    }
                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.button("保存到数据库").clicked() {
                            let asn1 = pki_core::template::to_asn1(&self.tpl);
                            match self.db.save(&self.tpl.name, &asn1) {
                                Ok(_) => {
                                    self.tpl_list_need_refresh = true;
                                    self.status = format!("已保存模板 {}", self.tpl.name);
                                }
                                Err(e) => self.status = format!("保存失败：{e}"),
                            }
                        }
                        egui::ComboBox::from_id_salt("tpl_select")
                            .selected_text("加载模板…")
                            .show_ui(ui, |ui| {
                                let names = self.tpl_loaded_names.clone();
                                for name in names {
                                    if ui.selectable_label(false, &name).clicked() {
                                        match self.db.get(&name) {
                                            Ok(Some(asn1)) => {
                                                match pki_core::template::from_asn1(&asn1) {
                                                    Ok(t) => {
                                                        self.tpl = t;
                                                        self.status = format!("已加载 {name}");
                                                    }
                                                    Err(e) => self.status = format!("解析失败：{e}"),
                                                }
                                            }
                                            Ok(None) => self.status = "模板不存在".to_owned(),
                                            Err(e) => self.status = format!("读取失败：{e}"),
                                        }
                                    }
                                }
                            });
                        if ui.button("删除当前模板").clicked() {
                            match self.db.delete(&self.tpl.name) {
                                Ok(_) => {
                                    self.tpl_list_need_refresh = true;
                                    self.status = format!("已删除 {}", self.tpl.name);
                                }
                                Err(e) => self.status = format!("删除失败：{e}"),
                            }
                        }
                    });
                    ui.separator();
                    ui.label("ASN.1 结构预览（文本）：");
                    let asn1_text = pki_core::template::to_asn1(&self.tpl);
                    egui::ScrollArea::vertical()
                        .max_height(300.0)
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new(asn1_text).monospace());
                        });
                }
                Tab::Cas => {
                    ui.heading("CA 管理");
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("算法：");
                        egui::ComboBox::from_id_salt("ca_alg")
                            .selected_text(self.ca_alg.label())
                            .show_ui(ui, |ui| {
                                for alg in KeyAlgorithm::all() {
                                    ui.selectable_value(&mut self.ca_alg, alg, alg.label());
                                }
                            });
                    });
                    ui.horizontal(|ui| {
                        ui.label("主体 DN：");
                        ui.add(egui::TextEdit::singleline(&mut self.ca_dn).desired_width(420.0));
                    });
                    ui.horizontal(|ui| {
                        ui.label("有效期(天)：");
                        ui.add(egui::TextEdit::singleline(&mut self.ca_days).desired_width(80.0));
                        ui.label("路径长度：");
                        ui.add(egui::TextEdit::singleline(&mut self.ca_path_len).desired_width(60.0));
                        if ui.button("生成 / 重建 CA").clicked() {
                            self.do_create_ca();
                        }
                    });
                    if let Some(ca) = &self.ca {
                        ui.separator();
                        ui.label(format!("当前 CA：{}", ca.dn));
                        if let Ok(meta) = pki::cert_metadata(&ca.cert_pem) {
                            ui.label(format!("指纹：{}", meta.fingerprint_sha256));
                        }
                        ui.separator();
                        egui::ScrollArea::vertical()
                            .max_height(300.0)
                            .show(ui, |ui| {
                                ui.label(egui::RichText::new(&ca.cert_pem).monospace());
                            });
                    }
                }
                Tab::Issue => {
                    ui.heading("签发证书");
                    ui.separator();

                    // 0) 按模板签发
                    ui.group(|ui| {
                        ui.label("按模板签发（先在上方生成密钥，再选择模板）：");
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_id_salt("tpl_issue_select")
                                .selected_text(
                                    self.tpl_issue
                                        .as_ref()
                                        .map(|t| t.name.clone())
                                        .unwrap_or_else(|| "选择模板…".to_owned()),
                                )
                                .show_ui(ui, |ui| {
                                    let names = self.tpl_loaded_names.clone();
                                    for name in names {
                                        if ui.selectable_label(false, &name).clicked() {
                                            self.load_template_for_issue(&name);
                                        }
                                    }
                                });
                            ui.label("（先在「模板」页刷新列表）");
                        });
                        if let Some(tpl) = self.tpl_issue.clone() {
                            ui.horizontal(|ui| {
                                ui.label(format!("模板：{}", tpl.name));
                                if tpl.variable_validity {
                                    ui.label("有效期：");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.tpl_validity_input)
                                            .desired_width(70.0),
                                    );
                                }
                                if tpl.variable_san {
                                    ui.label("SAN DNS：");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.tpl_san_input)
                                            .desired_width(240.0),
                                    );
                                }
                            });
                            for (i, attr) in tpl.variable_dn.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    ui.label(format!("{}：", attr));
                                    if let Some(v) = self.tpl_dn_inputs.get_mut(i) {
                                        ui.add(egui::TextEdit::singleline(v).desired_width(260.0));
                                    }
                                });
                            }
                            let var_oids: Vec<pki_core::template::CustomOidDef> = tpl
                                .custom_oids
                                .iter()
                                .filter(|c| c.variable)
                                .cloned()
                                .collect();
                            for (i, def) in var_oids.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    ui.label(format!("OID {}：", def.oid));
                                    if let Some(v) = self.tpl_oid_inputs.get_mut(i) {
                                        ui.add(egui::TextEdit::singleline(v).desired_width(260.0));
                                    }
                                });
                            }
                            ui.horizontal(|ui| {
                                if ui.button("按模板生成 CSR").clicked() {
                                    self.issue_from_template(true);
                                }
                                if ui.button("按模板签发").clicked() {
                                    self.issue_from_template(false);
                                }
                            });
                        }
                    });
                    ui.separator();

                    // 1) 密钥
                    ui.horizontal(|ui| {
                        ui.label("密钥算法：");
                        egui::ComboBox::from_id_salt("leaf_alg")
                            .selected_text(self.leaf_alg.label())
                            .show_ui(ui, |ui| {
                                for alg in KeyAlgorithm::all() {
                                    ui.selectable_value(&mut self.leaf_alg, alg, alg.label());
                                }
                            });
                        if ui.button("生成密钥").clicked() {
                            self.do_generate_key();
                        }
                        ui.label(match &self.leaf_key {
                            Some(k) => format!("已有 {} 私钥", k.algorithm()),
                            None => "尚无私钥".to_owned(),
                        });
                    });

                    // 2) 主体与 CSR
                    ui.horizontal(|ui| {
                        ui.label("主体 DN：");
                        ui.add(egui::TextEdit::singleline(&mut self.leaf_dn).desired_width(420.0));
                    });
                    ui.horizontal(|ui| {
                        if ui.button("生成 CSR").clicked() {
                            self.do_generate_csr();
                        }
                        ui.label("（也可直接粘贴外部 CSR 到下方）");
                    });
                    ui.label("CSR (PEM)：");
                    egui::ScrollArea::vertical()
                        .id_salt("csr_area")
                        .max_height(120.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut self.csr_pem)
                                    .desired_rows(6)
                                    .desired_width(f32::INFINITY)
                                    .code_editor(),
                            );
                        });

                    // 3) 扩展
                    ui.separator();
                    ui.label("KeyUsage：");
                    ui.horizontal_wrapped(|ui| {
                        for (kind, on) in self.ku.iter_mut() {
                            ui.checkbox(on, format!("{kind:?}"));
                        }
                    });
                    ui.label("ExtendedKeyUsage：");
                    ui.horizontal_wrapped(|ui| {
                        for (kind, on) in self.eku.iter_mut() {
                            ui.checkbox(on, format!("{kind:?}"));
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("SAN DNS（逗号分隔）：");
                        ui.add(egui::TextEdit::singleline(&mut self.san_dns).desired_width(360.0));
                    });
                    ui.horizontal(|ui| {
                        ui.label("SAN IP（逗号分隔）：");
                        ui.add(egui::TextEdit::singleline(&mut self.san_ips).desired_width(360.0));
                    });

                    // 4) 签发
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("有效期(天)：");
                        ui.add(egui::TextEdit::singleline(&mut self.leaf_days).desired_width(80.0));
                        if ui.button("签发证书").clicked() {
                            self.do_issue();
                        }
                    });

                    // 5) P12 导出
                    ui.separator();
                    ui.label("导出 P12（口令外部输入）：");
                    ui.horizontal(|ui| {
                        ui.label("密码：");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.p12_password)
                                .password(true)
                                .desired_width(180.0),
                        );
                        ui.label("别名：");
                        ui.add(egui::TextEdit::singleline(&mut self.p12_alias).desired_width(110.0));
                        ui.label("目录：");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.export_dir).desired_width(130.0),
                        );
                        if ui.button("导出 P12").clicked() {
                            self.do_export_p12();
                        }
                    });

                    if let Some(last) = self.issued.last() {
                        ui.separator();
                        ui.label(format!(
                            "最近签发：{}（序列号 {}）",
                            last.subject, last.serial
                        ));
                    }
                }
                Tab::Settings => {
                    ui.heading("设置");
                    ui.separator();
                    ui.checkbox(&mut self.dark, "深色主题");
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label(match &self.db.error {
                            Some(e) => format!("数据库：未连接（{e}）"),
                            None => "数据库：已配置（模板表需初始化）".to_owned(),
                        });
                        if ui.button("初始化模板表").clicked() {
                            match self.db.ensure_table() {
                                Ok(_) => self.status = "模板表已就绪".to_owned(),
                                Err(e) => self.status = format!("初始化失败：{e}"),
                            }
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("P12 导出目录：");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.export_dir).desired_width(240.0),
                        );
                    });
                    ui.separator();
                    ui.label(
                        "说明：本工具为本地 PKI 管理端，不调用 pki-api；签发与 P12 导出均在本地完成。",
                    );
                }
            }
        });
    }
}
