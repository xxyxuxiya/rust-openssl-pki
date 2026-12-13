use crate::db;
use crate::prelude::*;

impl PkiAdminApp {
    pub(crate) fn render_settings(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        v_flex()
            .gap_3()
            .child(Label::new("设置").text_2xl().font_bold())
            .child(self.render_settings_db_panel(cx))
            .child(self.render_settings_other_panel(cx))
    }

    fn render_settings_kind_row(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let mut row = h_flex().gap_2();
        for kind in [DbKind::Sqlite, DbKind::Postgres, DbKind::Mysql] {
            let mut button = Button::new(SharedString::from(format!("db-kind-{}", kind.label())))
                .label(kind.label())
                .on_click(
                    cx.listener(move |this, _, window, cx| this.set_db_kind(kind, window, cx)),
                );
            if self.db_kind == kind {
                button = button.primary();
            }
            row = row.child(button);
        }
        row
    }

    fn render_settings_remote_fields(&self) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut fields = v_flex()
            .gap_2()
            .child(form_row(
                p,
                "db-url",
                "连接 URL（不含密码）",
                Input::new(&self.db_url),
            ))
            .child(form_row(
                p,
                "db-password",
                "密码",
                Input::new(&self.db_password),
            ));
        if self.db_has_password {
            fields = fields.child(
                Label::new("已保存密码；留空保持不变。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }
        fields
    }

    fn render_settings_db_actions(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        h_flex()
            .gap_2()
            .child(
                Button::new("db-test")
                    .label("测试连接")
                    .on_click(cx.listener(|this, _, window, cx| this.do_db_test(window, cx))),
            )
            .child(
                Button::new("db-save")
                    .primary()
                    .label("保存并重连")
                    .on_click(cx.listener(|this, _, window, cx| this.do_db_save(window, cx))),
            )
            .child(
                Button::new("db-reset")
                    .label("恢复 SQLite")
                    .on_click(cx.listener(|this, _, window, cx| this.do_db_reset(window, cx))),
            )
    }

    fn render_settings_db_panel(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut panel = v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(Label::new("数据库连接").text_lg().font_bold())
            .child(self.render_settings_kind_row(cx))
            .child(
                Label::new("默认 SQLite；可切换到 PostgreSQL / MySQL。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        if self.db_kind.is_remote() {
            panel = panel.child(self.render_settings_remote_fields());
        } else {
            let path = db::default_db_path()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|error| error);
            panel = panel.child(
                Label::new(format!("SQLite 文件：{path}"))
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }
        panel = panel.child(self.render_settings_db_actions(cx)).child(
            Label::new(format!("当前连接：{}", self.db.active().label()))
                .text_sm()
                .text_color(rgb(p.muted)),
        );
        if let Some(error) = &self.db_error {
            panel = panel.child(
                Label::new(error.clone())
                    .text_sm()
                    .text_color(rgb(0xef4444)),
            );
        }
        if let Some(warning) = &self.db_warning {
            panel = panel.child(
                Label::new(warning.clone())
                    .text_sm()
                    .text_color(rgb(0xf59e0b)),
            );
        }
        panel
    }

    fn render_settings_other_panel(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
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
                    .child(
                        Label::new("模板表需初始化后才能使用")
                            .text_sm()
                            .text_color(rgb(p.muted)),
                    )
                    .child(
                        Button::new("settings-init-db")
                            .label("初始化模板表")
                            .on_click(
                                cx.listener(|this, _, window, cx| {
                                    this.do_template_init(window, cx)
                                }),
                            ),
                    ),
            )
            .child(
                Label::new(
                    "本工具为本地 PKI 管理端，不调用 pki-api；签发与 P12 导出均在本地完成。",
                )
                .text_sm()
                .text_color(rgb(p.muted)),
            )
    }
}
