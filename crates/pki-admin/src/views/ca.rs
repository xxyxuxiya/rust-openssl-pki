use crate::prelude::*;

impl PkiAdminApp {
    pub(crate) fn render_ca(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut algs = h_flex().gap_1();
        for (value, label) in [
            ("Rsa2048", "RSA-2048"),
            ("Rsa3072", "RSA-3072"),
            ("EcP256", "EC P-256"),
        ] {
            let mut button = Button::new(SharedString::from(format!("ca-alg-{value}")))
                .label(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ca_alg = value.to_owned();
                    cx.notify();
                }));
            if self.ca_alg == value {
                button = button.primary();
            }
            algs = algs.child(button);
        }
        let mut page = v_flex()
            .gap_3()
            .child(Label::new("CA 管理").text_2xl().font_bold())
            .child(
                v_flex()
                    .p_3()
                    .gap_2()
                    .bg(rgb(p.panel))
                    .border_1()
                    .border_color(rgb(p.border))
                    .rounded_md()
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                Label::new("算法")
                                    .w(px(80.))
                                    .text_sm()
                                    .text_color(rgb(p.muted)),
                            )
                            .child(algs),
                    )
                    .child(form_row(p, "ca-dn", "主体 DN", Input::new(&self.ca_dn)))
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(Label::new("有效期(天)").text_sm().text_color(rgb(p.muted)))
                            .child(Input::new(&self.ca_days).w(px(100.)))
                            .child(Label::new("路径长度").text_sm().text_color(rgb(p.muted)))
                            .child(Input::new(&self.ca_path_len).w(px(70.)))
                            .child(
                                Button::new("ca-create")
                                    .primary()
                                    .label("生成 / 重建 CA")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.do_create_ca(window, cx)
                                    })),
                            ),
                    ),
            );
        if let Some(ca) = &self.ca {
            page = page
                .child(Label::new("当前 CA").text_lg().font_bold())
                .child(
                    v_flex()
                        .p_3()
                        .gap_2()
                        .bg(rgb(p.panel))
                        .border_1()
                        .border_color(rgb(p.border))
                        .rounded_md()
                        .child(Label::new(ca.dn.clone()).text_sm().text_color(rgb(p.muted)))
                        .child(meta_rows(p, "ca", ca.meta.as_ref()))
                        .child(Label::new("证书 PEM").text_lg().font_bold())
                        .child(code_block(p, "ca-pem", ca.cert_pem.clone(), 280.)),
                );
        } else {
            page = page.child(
                Label::new("尚未创建 CA。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }
        page
    }
}
