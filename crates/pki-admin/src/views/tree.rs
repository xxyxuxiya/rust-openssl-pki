use crate::prelude::*;

struct ChainNode {
    serial: String,
    label: String,
    is_ca: bool,
    online: bool,
    cert_pem: String,
}

impl PkiAdminApp {
    pub(crate) fn render_tree(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut page = v_flex()
            .w_full()
            .gap_3()
            .child(Label::new("证书链").text_2xl().font_bold());
        let Some(root_serial) = self.selected_root.as_deref() else {
            return page.child(
                Label::new("请在左侧选择根证书 CA。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        };
        let Some(root) = self.cas.iter().find(|ca| ca.serial == root_serial) else {
            return page.child(
                Label::new("所选根 CA 不存在。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        };
        page = page
            .child(
                Label::new(format!("根 CA：{}", root.dn))
                    .text_sm()
                    .text_color(rgb(p.muted)),
            )
            .child(
                v_flex()
                    .p_3()
                    .gap_1()
                    .items_start()
                    .bg(rgb(p.panel))
                    .border_1()
                    .border_color(rgb(p.border))
                    .rounded_md()
                    .child(self.render_tree_node(root_serial, 0, cx)),
            )
            .child(self.render_chain_export(cx));
        page
    }

    fn render_tree_node(&self, serial: &str, depth: usize, cx: &mut Context<Self>) -> AnyElement {
        let Some(ca) = self.cas.iter().find(|ca| ca.serial == serial) else {
            return div().into_any_element();
        };
        let selected = self.selected.as_deref() == Some(serial);
        let serial_value = serial.to_owned();
        let status = if ca.online { "在线" } else { "离线" };
        let mut button = Button::new(SharedString::from(format!("tree-ca-{serial}")))
            .ghost()
            .label(format!("{} [{}] {}", ca.role.label(), status, ca.dn))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select_cert(&serial_value);
                cx.notify();
            }));
        if selected {
            button = button.primary();
        }
        let mut column = v_flex()
            .gap_1()
            .items_start()
            .child(div().pl(px(18. * depth as f32)).child(button));
        for child in self
            .cas
            .iter()
            .filter(|child| child.parent.as_deref() == Some(serial))
        {
            column = column.child(self.render_tree_node(&child.serial, depth + 1, cx));
        }
        for leaf in self.issued.iter().filter(|leaf| leaf.parent == serial) {
            column = column.child(self.render_tree_leaf(leaf, depth + 1, cx));
        }
        column.into_any_element()
    }

    fn render_tree_leaf(
        &self,
        leaf: &IssuedInfo,
        depth: usize,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let selected = self.selected.as_deref() == Some(leaf.serial.as_str());
        let serial_value = leaf.serial.clone();
        let mut button = Button::new(SharedString::from(format!("tree-leaf-{}", leaf.serial)))
            .ghost()
            .label(format!("Leaf {}", leaf.subject))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select_cert(&serial_value);
                cx.notify();
            }));
        if selected {
            button = button.primary();
        }
        div()
            .pl(px(18. * depth as f32))
            .child(button)
            .into_any_element()
    }

    fn build_ca_chain(&self, serial: &str) -> Vec<ChainNode> {
        let mut nodes = Vec::new();
        let mut current = Some(serial);
        while let Some(id) = current {
            let Some(ca) = self.cas.iter().find(|ca| ca.serial == id) else {
                break;
            };
            nodes.push(ChainNode {
                serial: ca.serial.clone(),
                label: format!("{} {}", ca.role.label(), ca.dn),
                is_ca: true,
                online: ca.online,
                cert_pem: ca.cert_pem.clone(),
            });
            current = ca.parent.as_deref();
        }
        nodes.reverse();
        nodes
    }

    fn build_chain(&self, target: &str) -> Vec<ChainNode> {
        if self.cas.iter().any(|ca| ca.serial == target) {
            return self.build_ca_chain(target);
        }
        let Some(leaf) = self.issued.iter().find(|leaf| leaf.serial == target) else {
            return Vec::new();
        };
        let mut nodes = self.build_ca_chain(&leaf.parent);
        nodes.push(ChainNode {
            serial: leaf.serial.clone(),
            label: format!("Leaf {}", leaf.subject),
            is_ca: false,
            online: true,
            cert_pem: leaf.cert_pem.clone(),
        });
        nodes
    }

    fn render_chain_export_nodes(
        &self,
        cx: &mut Context<Self>,
        path: &[ChainNode],
        start: usize,
    ) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut list = v_flex().gap_1().items_start();
        for (index, node) in path.iter().enumerate() {
            if index < start {
                list = list.child(
                    Label::new(format!("离线（跳过）：{}", node.label))
                        .text_sm()
                        .text_color(rgb(p.muted)),
                );
                continue;
            }
            if node.is_ca && !node.online {
                list = list.child(
                    Label::new(format!("离线（不可导出）：{}", node.label))
                        .text_sm()
                        .text_color(rgb(0xef4444)),
                );
                continue;
            }
            let serial = node.serial.clone();
            let checked = !self.chain_unchecked.contains(&serial);
            list = list.child(
                Checkbox::new(SharedString::from(format!("chain-export-{serial}")))
                    .checked(checked)
                    .label(node.label.clone())
                    .on_click(cx.listener(move |this, checked, _, cx| {
                        if *checked {
                            this.chain_unchecked.remove(&serial);
                        } else {
                            this.chain_unchecked.insert(serial.clone());
                        }
                        cx.notify();
                    })),
            );
        }
        list
    }

    fn render_chain_export(&self, cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let mut panel = v_flex()
            .p_3()
            .gap_2()
            .bg(rgb(p.panel))
            .border_1()
            .border_color(rgb(p.border))
            .rounded_md()
            .child(Label::new("导出证书链").text_lg().font_bold());
        let Some(target) = self.selected.as_deref() else {
            return panel.child(
                Label::new("在证书链中选择一个证书后可导出。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        };
        let path = self.build_chain(target);
        if path.is_empty() {
            return panel.child(
                Label::new("未找到所选证书的证书链。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            );
        }
        let Some(start) = path.iter().position(|node| node.is_ca && node.online) else {
            return panel.child(
                Label::new("链上没有在线 CA（业务根），无法导出。")
                    .text_sm()
                    .text_color(rgb(0xef4444)),
            );
        };
        panel = panel
            .child(
                Label::new(format!("导出目标：{}", self.selected_title()))
                    .text_sm()
                    .text_color(rgb(p.muted)),
            )
            .child(
                Label::new(format!("业务根（导出起点）：{}", path[start].label))
                    .text_sm()
                    .text_color(rgb(p.muted)),
            )
            .child(self.render_chain_export_nodes(cx, &path, start))
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(Label::new("导出目录").text_sm().text_color(rgb(p.muted)))
                    .child(Input::new(&self.chain_dir).flex_1())
                    .child(
                        Button::new("chain-export")
                            .primary()
                            .label("导出证书链")
                            .on_click(cx.listener(|this, _, _, cx| this.do_export_chain(cx))),
                    ),
            );
        panel
    }

    pub(crate) fn do_export_chain(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self.selected.clone() else {
            self.status = "请先在证书链中选择证书".to_owned();
            cx.notify();
            return;
        };
        let path = self.build_chain(&target);
        let Some(start) = path.iter().position(|node| node.is_ca && node.online) else {
            self.status = "链上没有在线 CA（业务根），无法导出".to_owned();
            cx.notify();
            return;
        };
        let selected: Vec<&ChainNode> = path[start..]
            .iter()
            .filter(|node| !(node.is_ca && !node.online))
            .filter(|node| !self.chain_unchecked.contains(&node.serial))
            .collect();
        if selected.is_empty() {
            self.status = "请至少勾选一个要导出的层级".to_owned();
            cx.notify();
            return;
        }
        let mut pem = String::new();
        for node in &selected {
            pem.push_str(node.cert_pem.trim_end());
            pem.push('\n');
        }
        let dir = input_value(&self.chain_dir, cx);
        let dir = if dir.trim().is_empty() {
            "export".to_owned()
        } else {
            dir
        };
        if let Err(error) = std::fs::create_dir_all(&dir) {
            self.status = format!("创建导出目录失败：{error}");
            cx.notify();
            return;
        }
        let path = std::path::Path::new(&dir).join(format!("chain-{target}.pem"));
        match std::fs::write(&path, pem.as_bytes()) {
            Ok(()) => {
                self.status = format!(
                    "已导出证书链：{}（{} 字节，{} 张证书）",
                    path.display(),
                    pem.len(),
                    selected.len()
                );
            }
            Err(error) => self.status = format!("导出证书链失败：{error}"),
        }
        cx.notify();
    }
}
