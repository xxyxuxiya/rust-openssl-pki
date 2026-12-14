//! `pki-admin`：基于 GPUI（gpui-kit）的管理后台。
//!
//! 启动入口；界面按 `views/` 分页，通用控件在 `ui.rs`，状态与操作在 `app.rs`。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod config;
mod db;
mod db_settings;
mod ops;
mod prelude;
mod state;
mod ui;
mod views;

use app::PkiAdminApp;
use gpui_kit::component::*;
use gpui_kit::*;

fn main() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);
            Theme::change(ThemeMode::Dark, None, cx);
            let mut options = TitleBar::window_options();
            options.window_bounds = Some(WindowBounds::Windowed(Bounds::new(
                point(px(32.), px(4.)),
                size(px(1280.), px(820.)),
            )));
            options.titlebar = Some(TitlebarOptions {
                title: Some("rust-openssl-pki 管理后台".into()),
                ..TitleBar::title_bar_options()
            });
            gpui_kit::open_window(options, cx, |window, cx| {
                // GPUI 的显示器 bounds 是物理像素，窗口尺寸是逻辑像素；
                // 用窗口 scale factor 换算可用区域，避免默认尺寸超出屏幕。
                let scale = window.scale_factor();
                let max_size = cx
                    .primary_display()
                    .map(|display| {
                        let visible = display.visible_bounds().size;
                        size(
                            px(visible.width.as_f32() / scale - 32.),
                            px(visible.height.as_f32() / scale - 8.),
                        )
                    })
                    .unwrap_or_else(|| size(px(1664.), px(1066.)));
                window.resize(size(
                    px(1664.).min(max_size.width),
                    px(1066.).min(max_size.height),
                ));
                cx.new(|cx| PkiAdminApp::new(window, cx))
            })
            .detach_and_log_err(cx);
        });
}
