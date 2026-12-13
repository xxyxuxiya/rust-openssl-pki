//! 顶栏、标签栏、侧栏、内容壳、详情与状态栏。

use crate::prelude::*;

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
    pub(crate) fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        TitleBar::new()
            .w_full()
            .gap_2()
            .bg(rgb(p.panel))
            .border_color(rgb(p.border))
            .child(
                Label::new("rust-openssl-pki 管理后台")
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

    pub(crate) fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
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

    pub(crate) fn render_content(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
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

    pub(crate) fn render_details(&self, _cx: &mut Context<Self>) -> impl IntoElement + 'static {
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

    pub(crate) fn render_status(&self, _cx: &mut Context<Self>) -> impl IntoElement + 'static {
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
