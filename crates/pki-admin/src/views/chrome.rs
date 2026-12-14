//! 顶栏、标签栏、侧栏、内容壳、详情与状态栏。

use std::sync::Arc;

use crate::prelude::*;

impl Render for PkiAdminApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.db_startup_started {
            self.db_startup_started = true;
            if self.db.config().kind.is_remote() {
                let config = self.db.config().clone();
                let task = cx.background_executor().spawn(async move {
                    let password = crate::config::load_password().ok().flatten();
                    let has_password = password.is_some();
                    let db =
                        crate::db::TemplateDb::connect_with_fallback(config, password.as_deref());
                    let list = db.list();
                    (db, list, has_password)
                });
                cx.spawn_in(window, async move |this, cx| {
                    let (db, list, has_password) = task.await;
                    let _ = this.update_in(cx, |this, _window, cx| {
                        this.db = Arc::new(db);
                        this.db_has_password = has_password;
                        this.apply_template_list(list);
                        this.refresh_state();
                        this.status = this
                            .db_warning
                            .clone()
                            .unwrap_or_else(|| format!("已连接 {}", this.db.active().label()));
                        cx.notify();
                    });
                })
                .detach();
            }
        }
        let p = self.palette();
        self.viewport_width = window.bounds().size.width.as_f32();
        self.viewport_height = window.bounds().size.height.as_f32();
        let width = self.viewport_width;
        let sidebar_w = px((width * 0.13).clamp(220., 340.));
        let details_w = px((width * 0.18).clamp(300., 460.));
        let mut right = h_flex()
            .flex_1()
            .min_h(px(0.))
            .child(self.render_content(cx));
        if self.details_open {
            right = right.child(self.render_details(cx, details_w));
        }
        let body = h_flex()
            .flex_1()
            .min_h(px(0.))
            .child(self.render_sidebar(cx, sidebar_w))
            .child(
                v_flex()
                    .flex_1()
                    .h_full()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .child(self.render_tabs(cx))
                    .child(right),
            );
        v_flex()
            .size_full()
            .bg(rgb(p.bg))
            .text_color(rgb(p.text))
            .child(self.render_toolbar(cx))
            .child(body)
            .child(self.render_status(cx))
    }
}

impl PkiAdminApp {
    pub(crate) fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let has_root = self.cas.iter().any(|ca| ca.role == CaRole::Root);
        let mut bar = TitleBar::new()
            .w_full()
            .gap_2()
            .bg(rgb(p.panel))
            .border_color(rgb(p.border))
            .child(
                Button::new("toolbar-new-template")
                    .ghost()
                    .label("＋ 新建模板")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.tab = Tab::Templates;
                        this.do_template_new(window, cx);
                    })),
            );
        if !has_root {
            bar = bar.child(
                Button::new("toolbar-new-root-ca")
                    .ghost()
                    .label("＋ 新建根 CA")
                    .on_click(cx.listener(|this, _, _, cx| this.begin_create_root(cx))),
            );
        }
        bar.child(
            Button::new("toolbar-new-issue")
                .ghost()
                .label("＋ 签发证书")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.tab = Tab::Issue;
                    cx.notify();
                })),
        )
        .child(div().flex_1())
        .child(
            Button::new("toolbar-details")
                .ghost()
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
                .ghost()
                .label(if self.dark { "☀" } else { "🌙" })
                .on_click(cx.listener(|this, _, _, cx| this.toggle_theme(cx))),
        )
    }

    pub(crate) fn render_tabs(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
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

    pub(crate) fn render_sidebar(
        &self,
        cx: &mut Context<Self>,
        width: Pixels,
    ) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut sidebar = v_flex()
            .id("sidebar")
            .w(width)
            .h_full()
            .p_2()
            .gap_1()
            .bg(rgb(p.panel))
            .border_r_1()
            .border_color(rgb(p.border))
            .overflow_y_scroll()
            .child(
                Label::new("根证书 CA")
                    .text_xs()
                    .text_color(rgb(p.muted))
                    .mb_1(),
            );
        let roots: Vec<&CaInfo> = self
            .cas
            .iter()
            .filter(|ca| ca.role == CaRole::Root)
            .collect();
        if roots.is_empty() {
            sidebar = sidebar.child(
                Label::new("（尚未创建根 CA）")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }
        for ca in roots {
            let serial = ca.serial.clone();
            let selected = self.selected_root.as_deref() == Some(serial.as_str());
            let status = if ca.online { "[在线]" } else { "[离线]" };
            let mut button = Button::new(SharedString::from(format!("sidebar-root-{serial}")))
                .label(format!("🔒 {} {}", status, ca.dn))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.select_root(&serial);
                    this.tab = Tab::Tree;
                    cx.notify();
                }));
            if selected {
                button = button.primary();
            }
            sidebar = sidebar.child(button);
        }
        sidebar
    }

    pub(crate) fn render_content(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let content: AnyElement = match self.tab {
            Tab::Overview => self.render_overview(cx).into_any_element(),
            Tab::Tree => self.render_tree(cx).into_any_element(),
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

    pub(crate) fn render_details(
        &self,
        _cx: &mut Context<Self>,
        width: Pixels,
    ) -> impl IntoElement + 'static {
        let p = self.palette();
        let meta = self.selected_meta().cloned();
        let title = self.selected_title();
        let mut details = v_flex()
            .id("details")
            .w(width)
            .h_full()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_l_1()
            .border_color(rgb(p.border))
            .overflow_y_scroll()
            .child(Label::new("详情").text_xs().text_color(rgb(p.muted)))
            .child(Label::new(title).text_sm().text_color(rgb(p.muted)))
            .child(meta_rows(p, "details", meta.as_ref()));
        if let Some(meta) = &meta {
            details = details
                .child(Label::new("签名值").text_xs().text_color(rgb(p.muted)))
                .child(code_block(
                    p,
                    "details-signature",
                    hex_lines(&meta.signature_hex, 16),
                    self.scaled_height(0.38, 240., 700.).as_f32(),
                ));
            if !meta.custom_extensions.is_empty() {
                let custom = meta
                    .custom_extensions
                    .iter()
                    .map(|ext| {
                        format!(
                            "OID {}{}\n{}",
                            ext.oid,
                            if ext.critical { " [critical]" } else { "" },
                            hex_lines(&ext.value_hex, 16)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n\n");
                details = details
                    .child(
                        Label::new("自定义 OID / 其他扩展")
                            .text_xs()
                            .text_color(rgb(p.muted)),
                    )
                    .child(code_block(
                        p,
                        "details-custom-oids",
                        custom,
                        self.scaled_height(0.20, 140., 360.).as_f32(),
                    ));
            }
        }
        details
    }

    pub(crate) fn render_status(&self, _cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let root_count = self.cas.iter().filter(|ca| ca.role == CaRole::Root).count();
        h_flex()
            .w_full()
            .gap_3()
            .px_3()
            .py_1()
            .bg(rgb(p.panel2))
            .border_t_1()
            .border_color(rgb(p.border))
            .child(
                Label::new(format!(
                    "根 CA：{} · 全部 CA：{}",
                    root_count,
                    self.cas.len()
                ))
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
