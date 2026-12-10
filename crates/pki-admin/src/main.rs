//! `pki-admin`：rust-openssl-pki 管理后台桌面应用。
//!
//! 基于 egui / eframe 的原生桌面 GUI。当前为骨架实现，后续通过
//! REST 接口与 `pki-api` 服务交互，用于管理证书 / 密钥等资源。

use eframe::egui;
use pki_core::APP_NAME;

fn main() -> eframe::Result<()> {
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([640.0, 480.0])
            .with_title(APP_NAME),
        ..Default::default()
    };

    eframe::run_native(
        APP_NAME,
        native_options,
        Box::new(|_cc| Ok(Box::new(AdminApp::default()))),
    )
}

/// 管理后台应用状态。
struct AdminApp {
    /// REST API 服务基础地址。
    api_base: String,
    /// 最近一次操作的状态提示。
    status_message: String,
}

impl Default for AdminApp {
    fn default() -> Self {
        Self {
            api_base: "http://127.0.0.1:8083".to_string(),
            status_message: "就绪".to_string(),
        }
    }
}

impl eframe::App for AdminApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::Panel::top("top_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(APP_NAME);
                ui.separator();
                ui.label(format!("管理后台 v{}", env!("CARGO_PKG_VERSION")));
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_space(8.0);

            ui.label("REST API 服务地址：");
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.api_base);
                if ui.button("测试连接").clicked() {
                    // TODO: 接入 HTTP 客户端，请求 `{api_base}/health`。
                    self.status_message = format!("待实现：将请求 {}/health", self.api_base);
                }
            });

            ui.separator();
            ui.heading("功能菜单（占位）");
            ui.horizontal(|ui| {
                if ui.button("证书管理").clicked() {
                    self.status_message = "证书管理：待实现".to_string();
                }
                if ui.button("密钥管理").clicked() {
                    self.status_message = "密钥管理：待实现".to_string();
                }
                if ui.button("系统设置").clicked() {
                    self.status_message = "系统设置：待实现".to_string();
                }
            });

            ui.separator();
            ui.label(format!("状态：{}", self.status_message));
        });
    }
}
