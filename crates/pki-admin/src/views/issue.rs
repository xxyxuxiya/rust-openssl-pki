use crate::prelude::*;

impl PkiAdminApp {
    pub(crate) fn render_issue(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        v_flex()
            .w_full()
            .gap_3()
            .child(Label::new("签发证书").text_2xl().font_bold())
            .child(self.render_issue_parent_row(cx))
            .child(self.render_issue_template_panel(cx))
            .child(self.render_issue_manual_panel(cx))
    }

    fn render_issue_parent_row(&self, cx: &mut Context<Self>) -> AnyElement {
        let p = self.palette();
        let eligible: Vec<&CaInfo> = self
            .cas
            .iter()
            .filter(|ca| ca.role.can_sign_leaf() && ca.online)
            .collect();
        if eligible.is_empty() {
            let has_offline = self
                .cas
                .iter()
                .any(|ca| ca.role.can_sign_leaf() && !ca.online);
            let message = if has_offline {
                "Issuing / Intermediate CA 均处于离线状态，请先在 CA 管理中设为在线。"
            } else {
                "请先在「CA 管理」创建 Issuing CA 或 Intermediate CA。"
            };
            return Label::new(message)
                .text_sm()
                .text_color(rgb(p.muted))
                .into_any_element();
        }
        let mut row = h_flex().gap_1().flex_wrap();
        for ca in eligible {
            let serial = ca.serial.clone();
            let serial_for_click = serial.clone();
            let mut button = Button::new(SharedString::from(format!("issue-parent-{serial}")))
                .ghost()
                .label(format!("{} {}", ca.role.label(), ca.dn))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.issue_parent = Some(serial_for_click.clone());
                    cx.notify();
                }));
            if self.issue_parent.as_deref() == Some(serial.as_str()) {
                button = button.primary();
            }
            row = row.child(button);
        }
        h_flex()
            .gap_2()
            .items_center()
            .child(Label::new("签发 CA").text_sm().text_color(rgb(p.muted)))
            .child(row)
            .into_any_element()
    }

    fn render_issue_alg_selector(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let mut algs = h_flex().gap_1();
        for (value, label) in [
            ("Rsa2048", "RSA-2048"),
            ("Rsa3072", "RSA-3072"),
            ("EcP256", "EC P-256"),
        ] {
            let mut button = Button::new(SharedString::from(format!("leaf-alg-{value}")))
                .label(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.leaf_alg_choice = value.to_owned();
                    cx.notify();
                }));
            if self.leaf_alg_choice == value {
                button = button.primary();
            }
            algs = algs.child(button);
        }
        algs
    }

    fn render_issue_template_chips(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut chips = h_flex().gap_1().flex_wrap();
        if self.tpl_names.is_empty() {
            chips = chips.child(
                Label::new("（先在「模板」页刷新列表）")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }
        for name in &self.tpl_names {
            let name_value = name.clone();
            let mut chip = Button::new(SharedString::from(format!("issue-tpl-{name}")))
                .label(name.clone())
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.do_select_issue_template(window, cx, &name_value)
                }));
            if self
                .tpl_issue
                .as_ref()
                .map(|tpl| tpl.name == *name)
                .unwrap_or(false)
            {
                chip = chip.primary();
            }
            chips = chips.child(chip);
        }
        chips
    }

    fn render_issue_template_fields(
        &self,
        cx: &mut Context<Self>,
        tpl: &TemplateDto,
    ) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut fields = v_flex().gap_2();
        if tpl.variable_validity {
            fields = fields.child(form_row(
                p,
                "tpl-validity",
                "有效期(天)",
                Input::new(&self.tpl_validity_input).w(px(120.)),
            ));
        }
        if tpl.variable_san {
            fields = fields.child(form_row(
                p,
                "tpl-san",
                "SAN DNS",
                Input::new(&self.tpl_san_input),
            ));
        }
        for (index, attr) in tpl.variable_dn.iter().enumerate() {
            if let Some(input) = self.tpl_dn_inputs.get(index) {
                fields = fields.child(form_row(
                    p,
                    &format!("tpl-dn-{index}"),
                    attr,
                    Input::new(input),
                ));
            }
        }
        for (index, oid) in tpl
            .custom_oids
            .iter()
            .filter(|oid| oid.variable)
            .enumerate()
        {
            if let Some(input) = self.tpl_oid_inputs.get(index) {
                fields = fields.child(form_row(
                    p,
                    &format!("tpl-oid-{index}"),
                    &format!("OID {}", oid.oid),
                    Input::new(input),
                ));
            }
        }
        fields.child(
            h_flex()
                .gap_2()
                .child(
                    Button::new("tpl-issue-csr")
                        .label("按模板生成 CSR")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.do_apply_template(window, cx, true)
                        })),
                )
                .child(
                    Button::new("tpl-issue-issue")
                        .primary()
                        .label("按模板签发")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.do_apply_template(window, cx, false)
                        })),
                ),
        )
    }

    fn render_issue_template_panel(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut panel = v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(Label::new("按模板签发").text_lg().font_bold())
            .child(
                Label::new("先在下方生成密钥，再选择模板。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            )
            .child(self.render_issue_template_chips(cx));
        if let Some(tpl) = &self.tpl_issue {
            panel = panel
                .child(
                    Label::new(format!("模板：{}", tpl.name))
                        .text_sm()
                        .text_color(rgb(p.muted)),
                )
                .child(self.render_issue_template_fields(cx, tpl));
        } else {
            panel = panel.child(
                Label::new("选择模板后填写变量。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }
        panel
    }

    fn render_issue_key_row(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let key_text = self
            .leaf_alg
            .as_ref()
            .map(|alg| format!("已有 {alg} 私钥"))
            .unwrap_or_else(|| "尚无私钥".to_owned());
        h_flex()
            .gap_2()
            .items_center()
            .child(Label::new("密钥算法").text_sm().text_color(rgb(p.muted)))
            .child(self.render_issue_alg_selector(cx))
            .child(
                Button::new("leaf-generate-key")
                    .label("生成密钥")
                    .on_click(cx.listener(|this, _, window, cx| this.do_generate_key(window, cx))),
            )
            .child(Label::new(key_text).text_sm().text_color(rgb(p.muted)))
    }

    fn render_issue_ku_eku(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut ku_row = h_flex().gap_2().flex_wrap();
        for (index, (kind, checked)) in self.ku.iter().enumerate() {
            let kind_label = kind.clone();
            ku_row = ku_row.child(
                Checkbox::new(SharedString::from(format!("ku-{kind}")))
                    .checked(*checked)
                    .label(kind_label)
                    .on_click(cx.listener(move |this, checked, _, cx| {
                        if let Some(entry) = this.ku.get_mut(index) {
                            entry.1 = *checked;
                        }
                        cx.notify();
                    })),
            );
        }
        let mut eku_row = h_flex().gap_2().flex_wrap();
        for (index, (kind, checked)) in self.eku.iter().enumerate() {
            let kind_label = kind.clone();
            eku_row = eku_row.child(
                Checkbox::new(SharedString::from(format!("eku-{kind}")))
                    .checked(*checked)
                    .label(kind_label)
                    .on_click(cx.listener(move |this, checked, _, cx| {
                        if let Some(entry) = this.eku.get_mut(index) {
                            entry.1 = *checked;
                        }
                        cx.notify();
                    })),
            );
        }
        v_flex()
            .gap_2()
            .child(Label::new("KeyUsage").text_sm().text_color(rgb(p.muted)))
            .child(ku_row)
            .child(
                Label::new("ExtendedKeyUsage")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            )
            .child(eku_row)
    }

    fn render_issue_p12_row(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        h_flex()
            .gap_2()
            .items_center()
            .child(Input::new(&self.p12_password).w(px(160.)))
            .child(Input::new(&self.p12_alias).w(px(110.)))
            .child(Input::new(&self.p12_dir).flex_1().min_w(px(150.)))
            .child(
                Button::new("p12-export")
                    .label("导出 P12")
                    .on_click(cx.listener(|this, _, window, cx| this.do_export_p12(window, cx))),
            )
    }

    fn render_issue_manual_panel(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(Label::new("手动签发").text_lg().font_bold())
            .child(self.render_issue_key_row(cx))
            .child(form_row(p, "leaf-dn", "主体 DN", Input::new(&self.leaf_dn)))
            .child(
                h_flex()
                    .gap_2()
                    .child(Button::new("leaf-generate-csr").label("生成 CSR").on_click(
                        cx.listener(|this, _, window, cx| this.do_generate_csr(window, cx)),
                    ))
                    .child(
                        Label::new("（也可直接粘贴外部 CSR 到下方）")
                            .text_sm()
                            .text_color(rgb(p.muted)),
                    ),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(Label::new("CSR (PEM)").text_sm().text_color(rgb(p.muted)))
                    .child(
                        Textarea::new(&self.csr)
                            .h(self.scaled_height(0.20, 140., 420.))
                            .w_full(),
                    ),
            )
            .child(self.render_issue_ku_eku(cx))
            .child(form_row(
                p,
                "san-dns",
                "SAN DNS（逗号）",
                Input::new(&self.san_dns),
            ))
            .child(form_row(
                p,
                "san-ips",
                "SAN IP（逗号）",
                Input::new(&self.san_ips),
            ))
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(Label::new("有效期(天)").text_sm().text_color(rgb(p.muted)))
                    .child(Input::new(&self.leaf_days).w(px(100.)))
                    .child(
                        Button::new("leaf-issue")
                            .primary()
                            .label("签发证书")
                            .on_click(cx.listener(|this, _, window, cx| this.do_issue(window, cx))),
                    ),
            )
            .child(Label::new("导出 P12（口令外部输入）").text_lg().font_bold())
            .child(self.render_issue_p12_row(cx))
    }
}
