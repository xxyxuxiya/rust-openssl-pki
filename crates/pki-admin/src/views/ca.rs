use crate::prelude::*;

const CA_ROLES: [CaRole; 3] = [CaRole::Policy, CaRole::Issuing, CaRole::Intermediate];

impl PkiAdminApp {
    pub(crate) fn render_ca(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let has_root = self.cas.iter().any(|ca| ca.role == CaRole::Root);
        let mut page = v_flex()
            .w_full()
            .gap_3()
            .child(Label::new("CA 管理").text_2xl().font_bold());
        if !has_root {
            if self.creating_root {
                page = page.child(self.render_root_form(cx));
            } else {
                page = page.child(
                    Label::new("请点击顶部「＋ 新建根 CA」创建根 CA。")
                        .text_sm()
                        .text_color(rgb(p.muted)),
                );
            }
        } else {
            page = page
                .child(self.render_ca_form(cx))
                .child(self.render_ca_list(cx));
        }
        page.child(
            Label::new(
                "Root → Policy / Issuing；Policy → Issuing；Issuing → Intermediate / Leaf；Intermediate → Leaf",
            )
            .text_sm()
            .text_color(rgb(p.muted)),
        )
    }

    fn set_ca_role(&mut self, role: CaRole, cx: &mut Context<Self>) {
        self.ca_role = role;
        let current_ok = self.cas.iter().any(|ca| {
            self.ca_parent.as_deref() == Some(ca.serial.as_str())
                && ca.role.next_roles().contains(&role)
        });
        if !current_ok {
            self.ca_parent = self
                .cas
                .iter()
                .find(|ca| ca.role.next_roles().contains(&role))
                .map(|ca| ca.serial.clone());
        }
        cx.notify();
    }

    fn render_ca_role_row(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let mut row = h_flex().gap_1();
        for role in CA_ROLES {
            let mut button = Button::new(SharedString::from(format!("ca-role-{}", role.label())))
                .ghost()
                .label(role.label())
                .on_click(cx.listener(move |this, _, _, cx| this.set_ca_role(role, cx)));
            if self.ca_role == role {
                button = button.primary();
            }
            row = row.child(button);
        }
        row
    }

    fn render_ca_parent_row(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let role = self.ca_role;
        let eligible: Vec<&CaInfo> = self
            .cas
            .iter()
            .filter(|ca| ca.online && ca.role.next_roles().contains(&role))
            .collect();
        let mut row = h_flex().gap_1().flex_wrap();
        if eligible.is_empty() {
            let has_offline = self
                .cas
                .iter()
                .any(|ca| !ca.online && ca.role.next_roles().contains(&role));
            let message = if has_offline {
                format!(
                    "可签发 {} 的父 CA 均处于离线状态，请先在 CA 列表中设为在线",
                    role.label()
                )
            } else {
                format!("没有可签发 {} 的父 CA", role.label())
            };
            return h_flex()
                .gap_2()
                .items_center()
                .child(Label::new("父 CA").text_sm().text_color(rgb(p.muted)))
                .child(Label::new(message).text_sm().text_color(rgb(p.muted)));
        }
        for ca in eligible {
            let serial = ca.serial.clone();
            let serial_for_click = serial.clone();
            let mut button = Button::new(SharedString::from(format!("ca-parent-{serial}")))
                .ghost()
                .label(format!("{} {}", ca.role.label(), ca.dn))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.ca_parent = Some(serial_for_click.clone());
                    cx.notify();
                }));
            if self.ca_parent.as_deref() == Some(serial.as_str()) {
                button = button.primary();
            }
            row = row.child(button);
        }
        h_flex()
            .gap_2()
            .items_center()
            .child(Label::new("父 CA").text_sm().text_color(rgb(p.muted)))
            .child(row)
    }

    fn render_ca_algs(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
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
        algs
    }

    fn render_ca_fields(
        &self,
        cx: &mut Context<Self>,
        submit_label: &'static str,
    ) -> impl IntoElement + 'static {
        let p = self.palette();
        v_flex()
            .gap_2()
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(Label::new("算法").text_sm().text_color(rgb(p.muted)))
                    .child(self.render_ca_algs(cx)),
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
                            .label(submit_label)
                            .on_click(
                                cx.listener(|this, _, window, cx| this.do_create_ca(window, cx)),
                            ),
                    ),
            )
    }

    fn render_root_form(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(Label::new("创建根 CA").text_lg().font_bold())
            .child(self.render_ca_fields(cx, "创建根 CA"))
    }

    fn render_ca_form(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(Label::new("创建下级 CA").text_lg().font_bold())
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(Label::new("角色").text_sm().text_color(rgb(p.muted)))
                    .child(self.render_ca_role_row(cx)),
            )
            .child(self.render_ca_parent_row(cx))
            .child(self.render_ca_fields(cx, "创建下级 CA"))
    }

    fn parent_label(&self, parent: &Option<String>) -> String {
        parent
            .as_deref()
            .and_then(|serial| self.cas.iter().find(|ca| ca.serial == serial))
            .map(|ca| ca.dn.clone())
            .unwrap_or_else(|| "—".to_owned())
    }

    fn toggle_ca_online(&mut self, serial: &str, cx: &mut Context<Self>) {
        let Some(ca) = self.cas.iter().find(|ca| ca.serial == serial) else {
            return;
        };
        let next = !ca.online;
        let role = ca.role.label();
        match self.admin.set_ca_online(serial, next) {
            Ok(()) => {
                self.refresh_state();
                self.status = format!("{} 已设为{}", role, if next { "在线" } else { "离线" });
            }
            Err(error) => self.status = error,
        }
        cx.notify();
    }

    fn render_ca_row(&self, ca: &CaInfo, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let serial = ca.serial.clone();
        let selected = self.selected.as_deref() == Some(serial.as_str());
        let mut button = Button::new(SharedString::from(format!("ca-item-{serial}")))
            .ghost()
            .label(format!(
                "{} {}  ← 父：{}",
                ca.role.label(),
                ca.dn,
                self.parent_label(&ca.parent)
            ))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select_ca(&serial);
                cx.notify();
            }));
        if selected {
            button = button.primary();
        }
        let online = ca.online;
        let toggle_serial = ca.serial.clone();
        let item_serial = ca.serial.clone();
        let status_color = if online { 0x22c55e } else { 0xef4444 };
        h_flex()
            .gap_2()
            .items_center()
            .child(button)
            .child(
                Label::new(if online { "在线" } else { "离线" })
                    .text_xs()
                    .text_color(rgb(status_color)),
            )
            .child(
                Button::new(SharedString::from(format!("ca-online-{item_serial}")))
                    .ghost()
                    .label(if online {
                        "设为离线"
                    } else {
                        "设为在线"
                    })
                    .on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.toggle_ca_online(&toggle_serial, cx)
                        }),
                    ),
            )
    }

    fn render_ca_list(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let root = self.cas.iter().find(|ca| ca.role == CaRole::Root);
        let subordinates: Vec<&CaInfo> = self
            .cas
            .iter()
            .filter(|ca| ca.role != CaRole::Root)
            .collect();
        let mut list = v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(Label::new("CA 列表").text_lg().font_bold());
        if let Some(root) = root {
            list = list
                .child(Label::new("根 CA").text_sm().text_color(rgb(p.muted)))
                .child(self.render_ca_row(root, cx));
        }
        list = list.child(
            Label::new(format!("下级 CA（{}）", subordinates.len()))
                .text_sm()
                .text_color(rgb(p.muted)),
        );
        if subordinates.is_empty() {
            list = list.child(
                Label::new("尚未创建下级 CA。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }
        for ca in subordinates {
            list = list.child(self.render_ca_row(ca, cx));
        }
        if let Some(ca) = self
            .cas
            .iter()
            .find(|ca| self.selected.as_deref() == Some(ca.serial.as_str()))
        {
            list = list
                .child(
                    Label::new(format!("{} 证书 PEM", ca.dn))
                        .text_sm()
                        .text_color(rgb(p.muted)),
                )
                .child(code_block(
                    p,
                    "ca-pem",
                    ca.cert_pem.clone(),
                    self.scaled_height(0.30, 200., 520.).as_f32(),
                ));
        }
        list
    }
}
