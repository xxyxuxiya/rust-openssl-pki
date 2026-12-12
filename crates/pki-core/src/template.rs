//! 签发模板：固定值 / 外部变量 / 自定义 OID，ASN.1 编码持久化（PEM 包装便于入库）。

use x509_cert::der::asn1::ObjectIdentifier;

use crate::utils::pem;
use crate::utils::x509::{CustomExtension, EkuKind, KeyUsageKind, LeafOptions};

/// 模板 PEM 标签。
pub const TEMPLATE_PEM_TAG: &str = "PKI CERTIFICATE TEMPLATE";

/// 模板操作错误。
#[derive(Debug, thiserror::Error)]
pub enum TemplateError {
    #[error("ASN.1 编解码失败：{0}")]
    Asn1(String),
    #[error("PEM 解析失败：{0}")]
    Pem(String),
    #[error("ASN.1 十六进制解析失败：{0}")]
    Hex(String),
    #[error("自定义 OID 非法：{0}")]
    InvalidOid(String),
    #[error("模板变量缺失或无效：{0}")]
    InvalidInput(String),
}

/// 自定义 OID 定义。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomOidDef {
    pub oid: String,
    pub value: String,
    pub critical: bool,
    /// 为 true 时值由外部输入。
    pub variable: bool,
}

/// 签发模板。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertTemplate {
    pub name: String,
    /// 固定 DN 片段（如 `O=Demo,C=CN`）。
    pub fixed_dn: String,
    /// 需外部输入值的 DN 属性（如 `CN`、`OU`）。
    pub variable_dn: Vec<String>,
    /// 固定有效期（天）。
    pub validity_days: u64,
    /// 有效期是否由外部输入。
    pub variable_validity: bool,
    /// 固定 KeyUsage（枚举名）。
    pub key_usage: Vec<String>,
    /// 固定 EKU（枚举名）。
    pub eku: Vec<String>,
    /// 固定 SAN DNS。
    pub san_dns: Vec<String>,
    /// SAN DNS 是否允许外部输入。
    pub variable_san: bool,
    /// 自定义 OID。
    pub custom_oids: Vec<CustomOidDef>,
}

impl Default for CertTemplate {
    fn default() -> Self {
        Self {
            name: "default".to_owned(),
            fixed_dn: "O=Demo,C=CN".to_owned(),
            variable_dn: vec!["CN".to_owned()],
            validity_days: 365,
            variable_validity: false,
            key_usage: vec!["DigitalSignature".to_owned()],
            eku: vec!["ServerAuth".to_owned()],
            san_dns: Vec::new(),
            variable_san: true,
            custom_oids: Vec::new(),
        }
    }
}

/// 外部输入（按模板的变量项顺序提供）。
#[derive(Clone, Debug, Default)]
pub struct TemplateInputs {
    pub dn_values: Vec<String>,
    pub validity_days: Option<u64>,
    pub san_dns: Vec<String>,
    pub custom_oid_values: Vec<String>,
}

/// 应用模板后的签发参数。
#[derive(Clone, Debug)]
pub struct AppliedTemplate {
    pub dn: String,
    pub validity_days: u64,
    pub options: LeafOptions,
}

/// 编码为 ASN.1 DER。
pub fn to_der(t: &CertTemplate) -> Vec<u8> {
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_u64(1);
            w.next().write_utf8_string(&t.name);
            w.next().write_utf8_string(&t.fixed_dn);
            w.next().write_sequence_of(|w| {
                for s in &t.variable_dn {
                    w.next().write_utf8_string(s);
                }
            });
            w.next().write_u64(t.validity_days);
            w.next().write_bool(t.variable_validity);
            w.next().write_sequence_of(|w| {
                for s in &t.key_usage {
                    w.next().write_utf8_string(s);
                }
            });
            w.next().write_sequence_of(|w| {
                for s in &t.eku {
                    w.next().write_utf8_string(s);
                }
            });
            w.next().write_sequence_of(|w| {
                for s in &t.san_dns {
                    w.next().write_utf8_string(s);
                }
            });
            w.next().write_bool(t.variable_san);
            w.next().write_sequence_of(|w| {
                for c in &t.custom_oids {
                    w.next().write_sequence(|w| {
                        w.next().write_utf8_string(&c.oid);
                        w.next().write_utf8_string(&c.value);
                        w.next().write_bool(c.critical);
                        w.next().write_bool(c.variable);
                    });
                }
            });
        });
    })
}

/// 从 ASN.1 DER 解码。
pub fn from_der(der: &[u8]) -> Result<CertTemplate, TemplateError> {
    yasna::parse_der(der, |r| {
        r.read_sequence(|r| {
            let _version = r.next().read_u64()?;
            let name = r.next().read_utf8string()?;
            let fixed_dn = r.next().read_utf8string()?;

            let mut variable_dn = Vec::new();
            r.next().read_sequence_of(|r| {
                variable_dn.push(r.read_utf8string()?);
                Ok(())
            })?;

            let validity_days = r.next().read_u64()?;
            let variable_validity = r.next().read_bool()?;

            let mut key_usage = Vec::new();
            r.next().read_sequence_of(|r| {
                key_usage.push(r.read_utf8string()?);
                Ok(())
            })?;

            let mut eku = Vec::new();
            r.next().read_sequence_of(|r| {
                eku.push(r.read_utf8string()?);
                Ok(())
            })?;

            let mut san_dns = Vec::new();
            r.next().read_sequence_of(|r| {
                san_dns.push(r.read_utf8string()?);
                Ok(())
            })?;

            let variable_san = r.next().read_bool()?;

            let mut custom_oids = Vec::new();
            r.next().read_sequence_of(|r| {
                custom_oids.push(r.read_sequence(|r| {
                    Ok(CustomOidDef {
                        oid: r.next().read_utf8string()?,
                        value: r.next().read_utf8string()?,
                        critical: r.next().read_bool()?,
                        variable: r.next().read_bool()?,
                    })
                })?);
                Ok(())
            })?;

            Ok(CertTemplate {
                name,
                fixed_dn,
                variable_dn,
                validity_days,
                variable_validity,
                key_usage,
                eku,
                san_dns,
                variable_san,
                custom_oids,
            })
        })
    })
    .map_err(|e| TemplateError::Asn1(e.to_string()))
}

/// 编码为 PEM（可直接存入数据库文本列）。
pub fn to_pem(t: &CertTemplate) -> String {
    pem::encode(TEMPLATE_PEM_TAG, &to_der(t))
}

/// 从 PEM 解码。
pub fn from_pem(text: &str) -> Result<CertTemplate, TemplateError> {
    let parsed = pem::decode(text).map_err(|e| TemplateError::Pem(e.to_string()))?;
    from_der(parsed.contents())
}

/// 编码为**纯 ASN.1（DER）十六进制字符串**。
///
/// 这是数据库存储的规范格式（不带 PEM 头/尾）。
pub fn to_hex(t: &CertTemplate) -> String {
    hex::encode_upper(to_der(t))
}

/// 从纯 ASN.1（DER）十六进制字符串解码（忽略空白/换行）。
pub fn from_hex(text: &str) -> Result<CertTemplate, TemplateError> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let der = hex::decode(&clean).map_err(|e| TemplateError::Hex(e.to_string()))?;
    from_der(&der)
}

/// ASN.1 类型定义（静态，仅用于展示/存储文本）。
const ASN1_SCHEMA: &str = "\
CertTemplate ::= SEQUENCE {
    version            INTEGER,
    name               UTF8String,
    fixedDn            UTF8String,
    variableDn         SEQUENCE OF UTF8String,
    validityDays       INTEGER,
    variableValidity   BOOLEAN,
    keyUsage           SEQUENCE OF UTF8String,
    eku                SEQUENCE OF UTF8String,
    sanDns             SEQUENCE OF UTF8String,
    variableSan        BOOLEAN,
    customOids         SEQUENCE OF CustomOid
}

CustomOid ::= SEQUENCE {
    oid       UTF8String,
    value     UTF8String,
    critical  BOOLEAN,
    variable  BOOLEAN
}
";

fn asn1_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn asn1_string_list(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| asn1_string(s)).collect();
    format!("{{ {} }}", parts.join(", "))
}

fn asn1_bool(value: bool) -> &'static str {
    if value {
        "TRUE"
    } else {
        "FALSE"
    }
}

/// 生成 ASN.1 文本（类型定义 + 当前值），用于预览与数据库存储。
pub fn to_asn1(t: &CertTemplate) -> String {
    let oids = if t.custom_oids.is_empty() {
        "{ }".to_owned()
    } else {
        let items: Vec<String> = t
            .custom_oids
            .iter()
            .map(|c| {
                format!(
                    "{{ oid {}, value {}, critical {}, variable {} }}",
                    asn1_string(&c.oid),
                    asn1_string(&c.value),
                    asn1_bool(c.critical),
                    asn1_bool(c.variable)
                )
            })
            .collect();
        format!("\n        {{ {} }}\n    ", items.join(",\n            "))
    };
    format!(
        "{ASN1_SCHEMA}\n-- 当前模板值\nvalue CertTemplate ::= {{\n    version          1,\n    name             {},\n    fixedDn          {},\n    variableDn       {},\n    validityDays     {},\n    variableValidity {},\n    keyUsage         {},\n    eku              {},\n    sanDns           {},\n    variableSan      {},\n    customOids       {}\n}}\n",
        asn1_string(&t.name),
        asn1_string(&t.fixed_dn),
        asn1_string_list(&t.variable_dn),
        t.validity_days,
        asn1_bool(t.variable_validity),
        asn1_string_list(&t.key_usage),
        asn1_string_list(&t.eku),
        asn1_string_list(&t.san_dns),
        asn1_bool(t.variable_san),
        oids,
    )
}

/// 解析 ASN.1 文本（解析 `value CertTemplate ::= { ... }` 部分）。
pub fn from_asn1(text: &str) -> Result<CertTemplate, TemplateError> {
    let marker = text
        .find("value CertTemplate")
        .ok_or_else(|| TemplateError::Asn1("未找到 value CertTemplate".to_owned()))?;
    let brace = text[marker..]
        .find('{')
        .map(|p| p + marker)
        .ok_or_else(|| TemplateError::Asn1("未找到值起始 '{'".to_owned()))?;

    let mut p = TextParser::new(&text[brace..]);
    p.expect(b'{')?;
    let mut t = CertTemplate::default();
    loop {
        p.skip_ws();
        if p.peek()? == b'}' {
            p.bump();
            break;
        }
        let key = p.ident()?;
        match key.as_str() {
            "version" => {
                let _ = p.u64()?;
            }
            "name" => t.name = p.string()?,
            "fixedDn" => t.fixed_dn = p.string()?,
            "variableDn" => t.variable_dn = p.string_list()?,
            "validityDays" => t.validity_days = p.u64()?,
            "variableValidity" => t.variable_validity = p.boolean()?,
            "keyUsage" => t.key_usage = p.string_list()?,
            "eku" => t.eku = p.string_list()?,
            "sanDns" => t.san_dns = p.string_list()?,
            "variableSan" => t.variable_san = p.boolean()?,
            "customOids" => t.custom_oids = p.custom_oids()?,
            other => return Err(TemplateError::Asn1(format!("未知字段：{other}"))),
        }
        p.skip_ws();
        if p.eat(b',') {
            continue;
        }
        p.expect(b'}')?;
        break;
    }
    Ok(t)
}

struct TextParser<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> TextParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            s: text.as_bytes(),
            i: 0,
        }
    }
    fn skip_ws(&mut self) {
        while self.i < self.s.len() && (self.s[self.i] as char).is_whitespace() {
            self.i += 1;
        }
    }
    fn peek(&mut self) -> Result<u8, TemplateError> {
        self.skip_ws();
        self.s
            .get(self.i)
            .copied()
            .ok_or_else(|| TemplateError::Asn1("意外结束".to_owned()))
    }
    fn bump(&mut self) {
        self.i += 1;
    }
    fn eat(&mut self, c: u8) -> bool {
        self.skip_ws();
        if self.s.get(self.i) == Some(&c) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, c: u8) -> Result<(), TemplateError> {
        if self.eat(c) {
            Ok(())
        } else {
            Err(TemplateError::Asn1(format!(
                "期望 '{}'（位置 {}）",
                c as char, self.i
            )))
        }
    }
    fn ident(&mut self) -> Result<String, TemplateError> {
        self.skip_ws();
        let start = self.i;
        while self.i < self.s.len()
            && (self.s[self.i].is_ascii_alphanumeric() || self.s[self.i] == b'_')
        {
            self.i += 1;
        }
        if self.i == start {
            return Err(TemplateError::Asn1("期望标识符".to_owned()));
        }
        Ok(String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
    }
    fn u64(&mut self) -> Result<u64, TemplateError> {
        self.skip_ws();
        let start = self.i;
        while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
            self.i += 1;
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).unwrap_or("");
        text.parse()
            .map_err(|_| TemplateError::Asn1("期望整数".to_owned()))
    }
    fn boolean(&mut self) -> Result<bool, TemplateError> {
        let id = self.ident()?;
        match id.as_str() {
            "TRUE" => Ok(true),
            "FALSE" => Ok(false),
            _ => Err(TemplateError::Asn1(format!("期望 BOOLEAN，得到 {id}"))),
        }
    }
    fn string(&mut self) -> Result<String, TemplateError> {
        self.expect(b'"')?;
        let mut buf: Vec<u8> = Vec::new();
        while self.i < self.s.len() {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'\\' => {
                    if self.i < self.s.len() {
                        buf.push(self.s[self.i]);
                        self.i += 1;
                    }
                }
                b'"' => return Ok(String::from_utf8_lossy(&buf).into_owned()),
                _ => buf.push(c),
            }
        }
        Err(TemplateError::Asn1("字符串未闭合".to_owned()))
    }
    fn string_list(&mut self) -> Result<Vec<String>, TemplateError> {
        self.expect(b'{')?;
        let mut out = Vec::new();
        loop {
            self.skip_ws();
            if self.eat(b'}') {
                break;
            }
            out.push(self.string()?);
            self.skip_ws();
            if self.eat(b',') {
                continue;
            }
            self.expect(b'}')?;
            break;
        }
        Ok(out)
    }

    fn custom_oids(&mut self) -> Result<Vec<CustomOidDef>, TemplateError> {
        self.expect(b'{')?;
        let mut out = Vec::new();
        loop {
            self.skip_ws();
            if self.eat(b'}') {
                break;
            }
            self.expect(b'{')?;
            let mut oid = String::new();
            let mut value = String::new();
            let mut critical = false;
            let mut variable = false;
            loop {
                self.skip_ws();
                if self.eat(b'}') {
                    break;
                }
                let key = self.ident()?;
                match key.as_str() {
                    "oid" => oid = self.string()?,
                    "value" => value = self.string()?,
                    "critical" => critical = self.boolean()?,
                    "variable" => variable = self.boolean()?,
                    other => return Err(TemplateError::Asn1(format!("未知 OID 字段：{other}"))),
                }
                self.skip_ws();
                if self.eat(b',') {
                    continue;
                }
                self.expect(b'}')?;
                break;
            }
            out.push(CustomOidDef {
                oid,
                value,
                critical,
                variable,
            });
            self.skip_ws();
            if self.eat(b',') {
                continue;
            }
            self.expect(b'}')?;
            break;
        }
        Ok(out)
    }
}

/// 将文本编码为 DER 的 UTF8String（自定义扩展值必须是合法 DER）。
fn der_utf8(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let len = bytes.len();
    let mut out = vec![0x0C];
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(bytes);
    out
}

fn parse_key_usage(name: &str) -> Option<KeyUsageKind> {
    Some(match name {
        "DigitalSignature" => KeyUsageKind::DigitalSignature,
        "NonRepudiation" => KeyUsageKind::NonRepudiation,
        "KeyEncipherment" => KeyUsageKind::KeyEncipherment,
        "DataEncipherment" => KeyUsageKind::DataEncipherment,
        "KeyAgreement" => KeyUsageKind::KeyAgreement,
        "KeyCertSign" => KeyUsageKind::KeyCertSign,
        "CrlSign" => KeyUsageKind::CrlSign,
        _ => return None,
    })
}

fn parse_eku(name: &str) -> Option<EkuKind> {
    Some(match name {
        "ServerAuth" => EkuKind::ServerAuth,
        "ClientAuth" => EkuKind::ClientAuth,
        "CodeSigning" => EkuKind::CodeSigning,
        "EmailProtection" => EkuKind::EmailProtection,
        "TimeStamping" => EkuKind::TimeStamping,
        "OcspSigning" => EkuKind::OcspSigning,
        _ => return None,
    })
}

/// 应用模板：合并固定值与外部输入，得到 DN / 有效期 / 签发选项。
pub fn apply(t: &CertTemplate, inputs: &TemplateInputs) -> Result<AppliedTemplate, TemplateError> {
    if inputs.dn_values.len() != t.variable_dn.len() {
        return Err(TemplateError::InvalidInput(format!(
            "需要 {} 个 DN 变量值",
            t.variable_dn.len()
        )));
    }

    let mut parts: Vec<String> = Vec::new();
    if !t.fixed_dn.trim().is_empty() {
        parts.push(t.fixed_dn.trim().to_owned());
    }
    for (key, value) in t.variable_dn.iter().zip(inputs.dn_values.iter()) {
        if value.trim().is_empty() {
            return Err(TemplateError::InvalidInput(format!(
                "DN 变量 {key} 不能为空"
            )));
        }
        if value
            .trim()
            .chars()
            .any(|c| matches!(c, ',' | '=' | '+' | '\\' | '<' | '>' | ';' | '"'))
        {
            return Err(TemplateError::InvalidInput(format!(
                "DN 变量 {key} 含非法字符（, = + \\ < > ; \"）"
            )));
        }
        parts.push(format!("{key}={}", value.trim()));
    }
    let dn = parts.join(",");

    let validity_days = if t.variable_validity {
        inputs
            .validity_days
            .ok_or_else(|| TemplateError::InvalidInput("缺少有效期".to_owned()))?
    } else {
        t.validity_days
    };

    let key_usage = t
        .key_usage
        .iter()
        .filter_map(|s| parse_key_usage(s))
        .collect();
    let eku = t.eku.iter().filter_map(|s| parse_eku(s)).collect();

    let mut san_dns = t.san_dns.clone();
    if t.variable_san {
        san_dns.extend(inputs.san_dns.iter().cloned());
    }

    let mut var_iter = inputs.custom_oid_values.iter();
    let mut custom_extensions = Vec::new();
    for def in &t.custom_oids {
        let value = if def.variable {
            var_iter.next().cloned().ok_or_else(|| {
                TemplateError::InvalidInput(format!("缺少自定义 OID {} 的输入值", def.oid))
            })?
        } else {
            def.value.clone()
        };
        let oid = ObjectIdentifier::new(&def.oid)
            .map_err(|_| TemplateError::InvalidOid(def.oid.clone()))?;
        custom_extensions.push(CustomExtension {
            oid,
            value: der_utf8(&value),
            critical: def.critical,
        });
    }

    Ok(AppliedTemplate {
        dn,
        validity_days,
        options: LeafOptions {
            key_usage,
            eku,
            san_dns,
            san_ips: Vec::new(),
            custom_extensions,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CertTemplate {
        CertTemplate {
            name: "tls-server".to_owned(),
            fixed_dn: "O=Demo,C=CN".to_owned(),
            variable_dn: vec!["CN".to_owned(), "OU".to_owned()],
            validity_days: 90,
            variable_validity: false,
            key_usage: vec!["DigitalSignature".to_owned(), "KeyEncipherment".to_owned()],
            eku: vec!["ServerAuth".to_owned()],
            san_dns: vec!["fixed.example.com".to_owned()],
            variable_san: true,
            custom_oids: vec![
                CustomOidDef {
                    oid: "1.3.6.1.4.1.99999.1".to_owned(),
                    value: "fixed-value".to_owned(),
                    critical: false,
                    variable: false,
                },
                CustomOidDef {
                    oid: "1.3.6.1.4.1.99999.2".to_owned(),
                    value: String::new(),
                    critical: true,
                    variable: true,
                },
            ],
        }
    }

    #[test]
    fn hex_roundtrip() {
        let t = sample();
        let hex_text = to_hex(&t);
        assert!(!hex_text.is_empty());
        assert!(hex_text.chars().all(|c| c.is_ascii_hexdigit()));
        // 允许带空白/换行
        let parsed = from_hex(&format!("{}\n", hex_text)).unwrap();
        assert_eq!(parsed, t);
    }

    #[test]
    fn asn1_text_roundtrip() {
        let t = sample();
        let text = to_asn1(&t);
        assert!(text.contains("CertTemplate ::= SEQUENCE"));
        assert!(text.contains("value CertTemplate ::="));
        let parsed = from_asn1(&text).unwrap();
        assert_eq!(parsed, t);
    }

    #[test]
    fn pem_roundtrip() {
        let t = sample();
        let text = to_pem(&t);
        assert!(text.contains("-----BEGIN PKI CERTIFICATE TEMPLATE-----"));
        let parsed = from_pem(&text).unwrap();
        assert_eq!(parsed, t);
    }

    #[test]
    fn apply_merges_fixed_and_variables() {
        let t = sample();
        let inputs = TemplateInputs {
            dn_values: vec!["srv.example.com".to_owned(), "PKI".to_owned()],
            validity_days: None,
            san_dns: vec!["srv.example.com".to_owned()],
            custom_oid_values: vec!["var-value".to_owned()],
        };
        let applied = apply(&t, &inputs).unwrap();
        assert_eq!(applied.dn, "O=Demo,C=CN,CN=srv.example.com,OU=PKI");
        assert_eq!(applied.validity_days, 90);
        assert!(applied
            .options
            .san_dns
            .contains(&"fixed.example.com".to_owned()));
        assert!(applied
            .options
            .san_dns
            .contains(&"srv.example.com".to_owned()));
        assert_eq!(applied.options.custom_extensions.len(), 2);
        let v0 = &applied.options.custom_extensions[0].value;
        let v1 = &applied.options.custom_extensions[1].value;
        assert_eq!(v0[0], 0x0C, "扩展值应为 DER UTF8String");
        assert_eq!(std::str::from_utf8(&v0[2..]).unwrap(), "fixed-value");
        assert_eq!(std::str::from_utf8(&v1[2..]).unwrap(), "var-value");
    }

    #[test]
    fn apply_rejects_dn_injection() {
        let t = sample();
        let inputs = TemplateInputs {
            dn_values: vec!["x,O=Evil Corp".to_owned(), "PKI".to_owned()],
            ..Default::default()
        };
        assert!(matches!(
            apply(&t, &inputs),
            Err(TemplateError::InvalidInput(_))
        ));
    }

    #[test]
    fn apply_requires_variable_count() {
        let t = sample();
        let inputs = TemplateInputs {
            dn_values: vec!["only-one".to_owned()],
            ..Default::default()
        };
        assert!(matches!(
            apply(&t, &inputs),
            Err(TemplateError::InvalidInput(_))
        ));
    }

    #[test]
    fn issued_cert_contains_custom_oid() {
        let ca_key = crate::utils::keys::generate_rsa(2048).unwrap();
        let leaf_key = crate::utils::keys::generate_rsa(2048).unwrap();
        let csr = crate::utils::x509::generate_csr_rsa(&leaf_key, "CN=srv,O=Demo,C=CN").unwrap();
        let applied = apply(
            &sample(),
            &TemplateInputs {
                dn_values: vec!["srv".to_owned(), "PKI".to_owned()],
                validity_days: None,
                san_dns: vec![],
                custom_oid_values: vec!["var-value".to_owned()],
            },
        )
        .unwrap();
        let cert_pem = crate::utils::x509::issue_from_csr_rsa_with(
            &ca_key,
            "CN=Demo CA,O=Demo,C=CN",
            &csr,
            applied.validity_days,
            &applied.options,
        )
        .unwrap();
        let der = crate::utils::pem::decode(&cert_pem).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(der.contents()).unwrap();
        let has_oid = cert
            .extensions()
            .iter()
            .any(|e| e.oid.to_id_string() == "1.3.6.1.4.1.99999.2");
        assert!(has_oid);
    }
}
