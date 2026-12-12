//! `pki-admin`：rust-openssl-pki 管理后台桌面应用。
//!
//! 基于 egui / eframe 的原生桌面 GUI，布局参照 DBX：
//! 顶栏工具栏 + 标签栏 + 左侧对象树 + 中央工作区 + 右侧详情面板 + 底部状态栏。
//!
//! 当前数据为占位，后续接入 `pki-api` 的 REST 接口。

use eframe::egui;
use pki_core::APP_NAME;

/// 窗口标题。
const WINDOW_TITLE: &str = "rust-openssl-pki 管理后台";
/// 默认 API 地址。
const DEFAULT_API_BASE: &str = "http://127.0.0.1:8083";

fn main() -> eframe::Result<()> {
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([960.0, 600.0])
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

/// 加载系统中文字体（egui 默认字体不含 CJK，否则中文会显示为方块）。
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

/// 主区域标签页。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Certificates,
    Cas,
    Settings,
}

impl Tab {
    fn title(self) -> &'static str {
        match self {
            Tab::Overview => "概览",
            Tab::Certificates => "证书",
            Tab::Cas => "CA 管理",
            Tab::Settings => "设置",
        }
    }

    fn all() -> [Tab; 4] {
        [Tab::Overview, Tab::Certificates, Tab::Cas, Tab::Settings]
    }
}

/// 管理后台应用状态。
struct AdminApp {
    dark: bool,
    sidebar_open: bool,
    right_open: bool,
    tab: Tab,
    filter: String,
    api_base: String,
    status: String,
    selected: Option<String>,
    /// 占位数据（后续由 pki-api 提供）。
    cas: Vec<String>,
    /// (serial_hex, subject_dn, status)
    certs: Vec<(String, String, String)>,
}

impl Default for AdminApp {
    fn default() -> Self {
        Self {
            dark: true,
            sidebar_open: true,
            right_open: true,
            tab: Tab::Overview,
            filter: String::new(),
            api_base: DEFAULT_API_BASE.to_string(),
            status: "就绪".to_string(),
            selected: None,
            cas: vec![
                "Demo Root CA".to_string(),
                "Demo Intermediate CA".to_string(),
            ],
            certs: vec![
                (
                    "01A2B3C4".to_string(),
                    "CN=server.example.com,O=Demo,C=CN".to_string(),
                    "VALID".to_string(),
                ),
                (
                    "01A2B3C5".to_string(),
                    "CN=client-01,O=Demo,C=CN".to_string(),
                    "VALID".to_string(),
                ),
                (
                    "01A2B3C6".to_string(),
                    "CN=old.example.com,O=Demo,C=CN".to_string(),
                    "REVOKED".to_string(),
                ),
            ],
        }
    }
}

/// 应用深色/浅色主题。
///
/// egui 0.38 移除了 `Context::style()`，这里直接设置 visuals
/// （本应用未自定义样式，重复设置无副作用）。
fn apply_theme(ctx: &egui::Context, dark: bool) {
    ctx.set_visuals(if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    });
}

impl eframe::App for AdminApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        apply_theme(ui.ctx(), self.dark);

        // ===== 顶栏工具栏（参照 DBX app-toolbar）=====
        egui::Panel::top("toolbar").show(ui, |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                ui.strong(APP_NAME);
                ui.separator();
                if ui.button("＋ 新建 CA").clicked() {
                    self.status = "新建 CA：待接入 pki-api".to_owned();
                }
                if ui.button("＋ 签发证书").clicked() {
                    self.status = "签发证书：待接入 pki-api".to_owned();
                }
                if ui.button("⟳ 刷新").clicked() {
                    self.status = "已刷新（占位数据）".to_owned();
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

        // ===== 标签栏（参照 DBX AppTabBar）=====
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

        // ===== 底部状态栏（参照 DBX endpoint 条）=====
        egui::Panel::bottom("status").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(format!("API: {}", self.api_base));
                ui.separator();
                ui.label(format!("状态：{}", self.status));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(format!("v{}", env!("CARGO_PKG_VERSION")));
                });
            });
        });

        // ===== 左侧对象树（参照 DBX AppSidebar）=====
        if self.sidebar_open {
            egui::Panel::left("sidebar")
                .resizable(true)
                .default_size(240.0)
                .show(ui, |ui| {
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.strong(format!("对象树（{}）", self.cas.len() + self.certs.len()));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("收起").clicked() {
                                self.sidebar_open = false;
                            }
                        });
                    });
                    ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("搜索…"));
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let needle = self.filter.trim().to_lowercase();
                            let matches =
                                |s: &str| needle.is_empty() || s.to_lowercase().contains(&needle);

                            ui.label("CA");
                            for ca in &self.cas {
                                if !matches(ca) {
                                    continue;
                                }
                                let sel = self.selected.as_deref() == Some(ca.as_str());
                                if ui.selectable_label(sel, format!("🔒 {ca}")).clicked() {
                                    self.selected = Some(ca.clone());
                                    self.tab = Tab::Cas;
                                }
                            }
                            ui.separator();
                            ui.label("证书");
                            for (serial, subject, status) in &self.certs {
                                if !(matches(serial) || matches(subject)) {
                                    continue;
                                }
                                let sel = self.selected.as_deref() == Some(serial.as_str());
                                let icon = if status == "REVOKED" { "⛔" } else { "📄" };
                                if ui
                                    .selectable_label(sel, format!("{icon} {serial}"))
                                    .on_hover_text(subject)
                                    .clicked()
                                {
                                    self.selected = Some(serial.clone());
                                    self.tab = Tab::Certificates;
                                }
                            }
                        });
                });
        }

        // ===== 右侧详情面板（参照 DBX 右侧面板）=====
        if self.right_open {
            egui::Panel::right("right")
                .resizable(true)
                .default_size(300.0)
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
                    match &self.selected {
                        Some(sel) => {
                            ui.label(format!("选中：{sel}"));
                            ui.separator();
                            ui.label("属性（占位）");
                            egui::Grid::new("detail_grid")
                                .num_columns(2)
                                .show(ui, |ui| {
                                    ui.label("来源");
                                    ui.label("占位数据");
                                    ui.end_row();
                                    ui.label("后续");
                                    ui.label("接入 pki-api");
                                    ui.end_row();
                                });
                        }
                        None => {
                            ui.weak("未选择任何对象");
                        }
                    }
                    ui.separator();
                    if ui.button("测试连接").clicked() {
                        self.status = format!("待接入：{}", self.api_base);
                    }
                });
        }

        // ===== 中央工作区（参照 DBX CentralPanel）=====
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Overview => {
                ui.heading("概览");
                ui.separator();
                ui.label(format!("项目：{APP_NAME}"));
                ui.label("说明：本界面为骨架，布局参照 DBX；数据待接入 pki-api。");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("＋ 新建 CA").clicked() {
                        self.status = "新建 CA：待接入 pki-api".to_owned();
                    }
                    if ui.button("＋ 签发证书").clicked() {
                        self.status = "签发证书：待接入 pki-api".to_owned();
                    }
                });
            }
            Tab::Certificates => {
                ui.heading("证书");
                ui.separator();
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Grid::new("cert_table")
                            .striped(true)
                            .num_columns(3)
                            .show(ui, |ui| {
                                ui.strong("序列号");
                                ui.strong("主体 DN");
                                ui.strong("状态");
                                ui.end_row();
                                for (serial, subject, status) in &self.certs {
                                    let sel = self.selected.as_deref() == Some(serial.as_str());
                                    if ui.selectable_label(sel, serial).clicked() {
                                        self.selected = Some(serial.clone());
                                    }
                                    ui.label(subject);
                                    ui.label(status);
                                    ui.end_row();
                                }
                            });
                    });
            }
            Tab::Cas => {
                ui.heading("CA 管理");
                ui.separator();
                for ca in &self.cas {
                    ui.label(format!("🔒 {ca}"));
                }
            }
            Tab::Settings => {
                ui.heading("设置");
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("API 地址：");
                    ui.add(egui::TextEdit::singleline(&mut self.api_base).desired_width(360.0));
                });
                ui.add_space(4.0);
                ui.checkbox(&mut self.dark, "深色主题");
                ui.label("说明：以上为本地界面设置，后续接入 pki-api 的 REST 接口。");
            }
        });
    }
}
