use crate::prelude::*;

impl PkiAdminApp {
    pub(crate) fn render_overview(&self, _cx: &mut Context<Self>) -> impl IntoElement + 'static {
        let p = self.palette();
        let ca_text = self
            .ca
            .as_ref()
            .map(|ca| ca.dn.clone())
            .unwrap_or_else(|| "未创建".to_owned());
        let leaf_text = self
            .leaf_alg
            .as_ref()
            .map(|alg| format!("已生成（{alg}）"))
            .unwrap_or_else(|| "未生成".to_owned());
        let db_text = if self.db_error.is_some() {
            "未连接"
        } else {
            "已配置"
        };
        v_flex()
            .gap_3()
            .child(Label::new("概览").text_2xl().font_bold())
            .child(
                Label::new("本工具在本地完成密钥生成、CSR、签发与 P12 导出，不调用 pki-api。")
                    .text_sm()
                    .text_color(rgb(p.muted)),
            )
            .child(
                h_flex()
                    .gap_3()
                    .child(stat_card(p, "ca", "CA", ca_text))
                    .child(stat_card(
                        p,
                        "issued",
                        "已签发证书",
                        self.issued.len().to_string(),
                    ))
                    .child(stat_card(p, "leaf", "叶子私钥", leaf_text))
                    .child(stat_card(p, "db", "数据库", db_text.to_owned())),
            )
    }
}
