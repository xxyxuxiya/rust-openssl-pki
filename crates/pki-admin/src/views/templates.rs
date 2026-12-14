use crate::prelude::*;

impl PkiAdminApp {
    pub(crate) fn render_templates(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        v_flex()
            .w_full()
            .h_full()
            .min_h(px(0.))
            .gap_3()
            .child(Label::new("签发模板").text_2xl().font_bold())
            .child(self.render_templates_panel(cx))
            .child(self.render_templates_form(cx))
            .child(Label::new("ASN.1 结构预览").text_lg().font_bold())
            .child(code_block_fill(
                p,
                "tpl-preview",
                if self.tpl_preview.is_empty() {
                    "（点击「刷新 ASN.1 预览」生成）".to_owned()
                } else {
                    self.tpl_preview.clone()
                },
                120.,
            ))
    }

    fn render_templates_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let db_text = match &self.db_error {
            Some(error) => format!("未连接（{error}）"),
            None => "已配置".to_owned(),
        };
        h_flex()
            .gap_2()
            .items_center()
            .child(
                Label::new(format!("数据库：{db_text}"))
                    .text_sm()
                    .text_color(rgb(p.muted)),
            )
            .child(
                Button::new("tpl-init")
                    .label("初始化模板表")
                    .on_click(cx.listener(|this, _, window, cx| this.do_template_init(window, cx))),
            )
            .child(
                Button::new("tpl-refresh").label("刷新列表").on_click(
                    cx.listener(|this, _, window, cx| this.do_template_refresh(window, cx)),
                ),
            )
            .child(
                Button::new("tpl-new")
                    .label("＋ 新建模板")
                    .on_click(cx.listener(|this, _, window, cx| this.do_template_new(window, cx))),
            )
    }

    fn render_templates_chips(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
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
        chips
    }

    fn render_templates_panel(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(self.render_templates_toolbar(cx))
            .child(self.render_templates_chips(cx))
    }

    fn render_templates_fields(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        v_flex()
            .gap_2()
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
            .child(self.render_templates_oid_field())
    }

    fn render_templates_oid_field(&self) -> impl IntoElement + 'static {
        let p = self.palette();
        v_flex()
            .gap_1()
            .child(
                Label::new("自定义 OID（每行 oid|value|critical|variable，后两项 1/0）")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            )
            .child(
                Textarea::new(&self.tpl_form.custom_oids)
                    .h(self.scaled_height(0.10, 80., 220.))
                    .w_full(),
            )
    }

    fn render_templates_actions(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        h_flex()
            .gap_2()
            .child(
                Button::new("tpl-save")
                    .primary()
                    .label("保存到数据库")
                    .on_click(cx.listener(|this, _, window, cx| this.do_template_save(window, cx))),
            )
            .child(
                Button::new("tpl-delete").label("删除当前模板").on_click(
                    cx.listener(|this, _, window, cx| this.do_template_delete(window, cx)),
                ),
            )
            .child(
                Button::new("tpl-preview")
                    .label("刷新 ASN.1 预览")
                    .on_click(cx.listener(|this, _, _, cx| this.do_template_preview(cx))),
            )
    }

    fn render_templates_form(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(self.render_templates_fields(cx))
            .child(self.render_templates_actions(cx))
    }
}
