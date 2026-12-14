//! 通用控件、调色板与格式化辅助。

use gpui_kit::component::input::{InputState, TextareaState};
use gpui_kit::component::label::Label;
use gpui_kit::component::*;
use gpui_kit::*;

use crate::app::PkiAdminApp;
use crate::state::CustomOidDto;
use pki_core::utils::x509::CertMetadata;

#[derive(Clone, Copy)]
pub(crate) struct Palette {
    pub(crate) bg: u32,
    pub(crate) panel: u32,
    pub(crate) panel2: u32,
    pub(crate) border: u32,
    pub(crate) text: u32,
    pub(crate) muted: u32,
    pub(crate) code_bg: u32,
}

pub(crate) const LIGHT_PALETTE: Palette = Palette {
    bg: 0xf3f5f8,
    panel: 0xffffff,
    panel2: 0xeef1f5,
    border: 0xd5dae1,
    text: 0x1f2328,
    muted: 0x667085,
    code_bg: 0xf6f8fa,
};

pub(crate) const DARK_PALETTE: Palette = Palette {
    bg: 0x1e1f22,
    panel: 0x26282c,
    panel2: 0x2d3035,
    border: 0x3a3d42,
    text: 0xd7d9de,
    muted: 0x8b909a,
    code_bg: 0x2d3035,
};

pub(crate) const KU_LIST: [&str; 7] = [
    "DigitalSignature",
    "NonRepudiation",
    "KeyEncipherment",
    "DataEncipherment",
    "KeyAgreement",
    "KeyCertSign",
    "CrlSign",
];

pub(crate) const EKU_LIST: [&str; 6] = [
    "ServerAuth",
    "ClientAuth",
    "CodeSigning",
    "EmailProtection",
    "TimeStamping",
    "OcspSigning",
];

pub(crate) fn make_input(
    window: &mut Window,
    cx: &mut Context<PkiAdminApp>,
    value: &str,
    masked: bool,
) -> Entity<InputState> {
    cx.new(|cx| {
        let state = InputState::new(window, cx).default_value(value.to_owned());
        if masked {
            state.masked(true)
        } else {
            state
        }
    })
}

pub(crate) fn make_textarea(
    window: &mut Window,
    cx: &mut Context<PkiAdminApp>,
    value: &str,
) -> Entity<TextareaState> {
    cx.new(|cx| TextareaState::new(window, cx).default_value(value.to_owned()))
}

pub(crate) fn input_value(state: &Entity<InputState>, cx: &App) -> String {
    state.read(cx).value().to_string()
}

pub(crate) fn textarea_value(state: &Entity<TextareaState>, cx: &App) -> String {
    state.read(cx).value().to_string()
}

pub(crate) fn split_csv(text: &str) -> Vec<String> {
    text.split(',')
        .map(|item| item.trim().to_owned())
        .filter(|item| !item.is_empty())
        .collect()
}

pub(crate) fn parse_oid_lines(text: &str) -> Vec<CustomOidDto> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts = line.split('|').map(|part| part.trim()).collect::<Vec<_>>();
        if parts.len() >= 2 && !parts[0].is_empty() {
            let flag = |value: Option<&&str>| {
                value
                    .map(|value| *value == "1" || value.eq_ignore_ascii_case("true"))
                    .unwrap_or(false)
            };
            out.push(CustomOidDto {
                oid: parts[0].to_owned(),
                value: parts
                    .get(1)
                    .map(|value| (*value).to_owned())
                    .unwrap_or_default(),
                critical: flag(parts.get(2)),
                variable: flag(parts.get(3)),
            });
        }
    }
    out
}

pub(crate) fn parse_u64(text: &str, fallback: u64) -> u64 {
    text.trim().parse().unwrap_or(fallback)
}

pub(crate) fn parse_opt_u8(text: &str) -> Option<u8> {
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        text.parse().ok()
    }
}

pub(crate) fn stat_card(
    p: Palette,
    id: &str,
    label: &str,
    value: String,
) -> impl IntoElement + 'static {
    v_flex()
        .flex_1()
        .p_3()
        .gap_1()
        .bg(rgb(p.panel))
        .border_1()
        .border_color(rgb(p.border))
        .rounded_md()
        .child(
            Label::new(label.to_owned())
                .id(SharedString::from(format!("stat-{id}-label")))
                .text_xs()
                .text_color(rgb(p.muted)),
        )
        .child(
            Label::new(value)
                .id(SharedString::from(format!("stat-{id}-value")))
                .text_lg()
                .font_bold(),
        )
}

pub(crate) fn form_row(
    p: Palette,
    id: &str,
    label: &str,
    input: impl IntoElement + 'static,
) -> impl IntoElement + 'static {
    h_flex()
        .gap_2()
        .items_center()
        .child(
            Label::new(label.to_owned())
                .id(SharedString::from(format!("form-{id}")))
                .w(px(140.))
                .text_sm()
                .text_color(rgb(p.muted)),
        )
        .child(div().flex_1().child(input))
}

pub(crate) fn hex_lines(hex_text: &str, bytes_per_line: usize) -> String {
    let chars = bytes_per_line * 2;
    hex_text
        .as_bytes()
        .chunks(chars)
        .map(|chunk| {
            chunk
                .chunks(2)
                .map(|pair| String::from_utf8_lossy(pair).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn list_or_none(values: &[String]) -> String {
    if values.is_empty() {
        "（无）".to_owned()
    } else {
        values.join(", ")
    }
}

fn list_or_none_lines(values: &[String]) -> String {
    if values.is_empty() {
        "（无）".to_owned()
    } else {
        values.join("\n")
    }
}

pub(crate) fn meta_rows(
    p: Palette,
    prefix: &str,
    meta: Option<&CertMetadata>,
) -> impl IntoElement + 'static {
    let rows: Vec<(&str, String)> = match meta {
        Some(meta) => vec![
            ("版本", format!("v{}", meta.version)),
            ("主体", meta.subject_dn.clone()),
            ("颁发者", meta.issuer_dn.clone()),
            ("序列号", meta.serial_hex.clone()),
            ("CN", meta.subject_cn.clone().unwrap_or_default()),
            ("O", meta.subject_o.clone().unwrap_or_default()),
            ("OU", meta.subject_ou.clone().unwrap_or_default()),
            ("C", meta.subject_c.clone().unwrap_or_default()),
            ("Email", meta.subject_email.clone().unwrap_or_default()),
            (
                "公钥算法",
                meta.public_key_algorithm.clone().unwrap_or_default(),
            ),
            (
                "签名算法",
                meta.signature_algorithm.clone().unwrap_or_default(),
            ),
            ("是否 CA", meta.is_ca.to_string()),
            (
                "路径长度",
                meta.path_len.map(|v| v.to_string()).unwrap_or_default(),
            ),
            ("生效(unix)", meta.not_before_unix.to_string()),
            ("失效(unix)", meta.not_after_unix.to_string()),
            ("指纹 SHA256", hex_lines(&meta.fingerprint_sha256, 8)),
            (
                "SKI",
                meta.ski
                    .as_deref()
                    .map(|value| hex_lines(value, 8))
                    .unwrap_or_else(|| "（无）".to_owned()),
            ),
            (
                "AKI",
                meta.aki
                    .as_deref()
                    .map(|value| hex_lines(value, 8))
                    .unwrap_or_else(|| "（无）".to_owned()),
            ),
            ("KeyUsage", list_or_none(&meta.key_usage)),
            ("EKU", list_or_none(&meta.extended_key_usage)),
            ("SAN", list_or_none_lines(&meta.subject_alt_names)),
            ("OCSP", list_or_none_lines(&meta.ocsp_urls)),
            ("CA Issuers", list_or_none_lines(&meta.ca_issuer_urls)),
            ("CRL", list_or_none_lines(&meta.crl_urls)),
        ],
        None => vec![("（无元数据）", String::new())],
    };
    v_flex().gap_1().children(
        rows.into_iter()
            .filter(|(_, value)| {
                let trimmed = value.trim();
                !trimmed.is_empty() && trimmed != "（无）"
            })
            .enumerate()
            .map(move |(index, (key, value))| {
                let prefix = prefix.to_owned();
                let value_prefix = prefix.clone();
                h_flex()
                    .gap_2()
                    .items_start()
                    .child(
                        Label::new(key.to_owned())
                            .id(SharedString::from(format!("{prefix}-key-{index}")))
                            .w(px(86.))
                            .text_xs()
                            .text_color(rgb(p.muted)),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .gap_0()
                            .children(value.lines().enumerate().map(move |(line_index, line)| {
                                Label::new(line.to_owned())
                                    .id(SharedString::from(format!(
                                        "{value_prefix}-value-{index}-{line_index}"
                                    )))
                                    .text_xs()
                                    .flex_1()
                            })),
                    )
            }),
    )
}

pub(crate) fn code_block(
    p: Palette,
    id: &'static str,
    text: String,
    height: f32,
) -> impl IntoElement + 'static {
    v_flex()
        .id(id)
        .p_2()
        .gap_0()
        .bg(rgb(p.code_bg))
        .border_1()
        .border_color(rgb(p.border))
        .rounded_md()
        .h(px(height))
        .overflow_y_scroll()
        .children(text.lines().enumerate().map(move |(index, line)| {
            Label::new(line.to_owned())
                .id(SharedString::from(format!("{id}-line-{index}")))
                .text_xs()
                .text_color(rgb(p.text))
        }))
}

/// 弹性代码块：填满剩余高度，随窗口缩放自动变大/缩小。
pub(crate) fn code_block_fill(
    p: Palette,
    id: &'static str,
    text: String,
    min_height: f32,
) -> impl IntoElement + 'static {
    v_flex()
        .id(id)
        .flex_1()
        .min_h(px(min_height))
        .p_2()
        .gap_0()
        .bg(rgb(p.code_bg))
        .border_1()
        .border_color(rgb(p.border))
        .rounded_md()
        .overflow_y_scroll()
        .children(text.lines().enumerate().map(move |(index, line)| {
            Label::new(line.to_owned())
                .id(SharedString::from(format!("{id}-line-{index}")))
                .text_xs()
                .text_color(rgb(p.text))
        }))
}
