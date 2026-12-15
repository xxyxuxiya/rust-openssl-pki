//! X.509 证书构建与解析。
//!
//! 密钥签名、证书构建、CSR 生成与验签全部基于 OpenSSL；证书元数据仍用
//! `x509-parser` 只读解析，便于与生成侧做交叉验证。

use std::net::IpAddr;

use openssl::asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::{BigNum, MsbOption};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{
    X509Builder, X509Extension, X509Name, X509NameRef, X509Req, X509ReqBuilder, X509,
};
use x509_cert::der::{Decode, Encode};

use crate::utils::digest;

/// 证书 / CSR 操作错误。
#[derive(Debug, thiserror::Error)]
pub enum X509Error {
    /// DN 解析失败。
    #[error("DN 解析失败：{0}")]
    InvalidDn(String),
    /// 有效期计算失败。
    #[error("有效期计算失败：{0}")]
    Validity(String),
    /// 证书构建失败。
    #[error("证书构建失败：{0}")]
    Build(String),
    /// PEM 编码失败。
    #[error("证书 PEM 编码失败：{0}")]
    Encode(String),
    /// 证书/CSR 解析失败。
    #[error("证书解析失败：{0}")]
    Parse(String),
}

/// 关键用途（KeyUsage 扩展项）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUsageKind {
    DigitalSignature,
    NonRepudiation,
    KeyEncipherment,
    DataEncipherment,
    KeyAgreement,
    KeyCertSign,
    CrlSign,
}

impl KeyUsageKind {
    /// 由枚举名解析（与模板存储的字符串一致）。
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "DigitalSignature" => Self::DigitalSignature,
            "NonRepudiation" => Self::NonRepudiation,
            "KeyEncipherment" => Self::KeyEncipherment,
            "DataEncipherment" => Self::DataEncipherment,
            "KeyAgreement" => Self::KeyAgreement,
            "KeyCertSign" => Self::KeyCertSign,
            "CrlSign" => Self::CrlSign,
            _ => return None,
        })
    }

    /// 枚举名。
    pub fn name(self) -> &'static str {
        match self {
            Self::DigitalSignature => "DigitalSignature",
            Self::NonRepudiation => "NonRepudiation",
            Self::KeyEncipherment => "KeyEncipherment",
            Self::DataEncipherment => "DataEncipherment",
            Self::KeyAgreement => "KeyAgreement",
            Self::KeyCertSign => "KeyCertSign",
            Self::CrlSign => "CrlSign",
        }
    }

    fn apply(self, ku: &mut KeyUsage) {
        match self {
            Self::DigitalSignature => ku.digital_signature(),
            Self::NonRepudiation => ku.non_repudiation(),
            Self::KeyEncipherment => ku.key_encipherment(),
            Self::DataEncipherment => ku.data_encipherment(),
            Self::KeyAgreement => ku.key_agreement(),
            Self::KeyCertSign => ku.key_cert_sign(),
            Self::CrlSign => ku.crl_sign(),
        };
    }
}

/// 扩展密钥用途（EKU）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EkuKind {
    ServerAuth,
    ClientAuth,
    CodeSigning,
    EmailProtection,
    TimeStamping,
    OcspSigning,
}

impl EkuKind {
    /// 由枚举名解析（与模板存储的字符串一致）。
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "ServerAuth" => Self::ServerAuth,
            "ClientAuth" => Self::ClientAuth,
            "CodeSigning" => Self::CodeSigning,
            "EmailProtection" => Self::EmailProtection,
            "TimeStamping" => Self::TimeStamping,
            "OcspSigning" => Self::OcspSigning,
            _ => return None,
        })
    }

    /// 枚举名。
    pub fn name(self) -> &'static str {
        match self {
            Self::ServerAuth => "ServerAuth",
            Self::ClientAuth => "ClientAuth",
            Self::CodeSigning => "CodeSigning",
            Self::EmailProtection => "EmailProtection",
            Self::TimeStamping => "TimeStamping",
            Self::OcspSigning => "OcspSigning",
        }
    }

    fn apply(self, eku: &mut ExtendedKeyUsage) {
        match self {
            Self::ServerAuth => eku.server_auth(),
            Self::ClientAuth => eku.client_auth(),
            Self::CodeSigning => eku.code_signing(),
            Self::EmailProtection => eku.email_protection(),
            Self::TimeStamping => eku.time_stamping(),
            Self::OcspSigning => eku.other("OCSPSigning"),
        };
    }
}

/// 自定义扩展（OID + 原始值字节 + 是否关键）。
#[derive(Clone, Debug)]
pub struct CustomExtension {
    pub oid: x509_cert::der::asn1::ObjectIdentifier,
    pub value: Vec<u8>,
    pub critical: bool,
}

/// 叶子证书的可选扩展与参数。
#[derive(Clone, Debug, Default)]
pub struct LeafOptions {
    pub key_usage: Vec<KeyUsageKind>,
    pub eku: Vec<EkuKind>,
    pub san_dns: Vec<String>,
    pub san_ips: Vec<IpAddr>,
    /// 自定义扩展（如自定义 OID）。
    pub custom_extensions: Vec<CustomExtension>,
}

fn build_error(e: ErrorStack) -> X509Error {
    X509Error::Build(e.to_string())
}

fn pem_string(bytes: Vec<u8>) -> Result<String, X509Error> {
    String::from_utf8(bytes).map_err(|e| X509Error::Encode(e.to_string()))
}

/// 解析 DN 字符串为 `X509Name`（如 `CN=Root CA,O=Demo,C=CN`）。
///
/// DN 的 ASN.1 解析复用 `x509-cert`，以保持既有的转义与多值 RDN 语义。
pub fn name_from_dn(dn: &str) -> Result<X509Name, X509Error> {
    let name: x509_cert::name::Name = dn
        .parse()
        .map_err(|e: x509_cert::der::Error| X509Error::InvalidDn(e.to_string()))?;
    let der = name
        .to_der()
        .map_err(|e| X509Error::InvalidDn(e.to_string()))?;
    X509Name::from_der(&der).map_err(|e| X509Error::InvalidDn(e.to_string()))
}

/// 由天数构造有效期（从当前时刻起，notBefore 回拨 5 分钟容忍时钟偏差）。
fn validity_from_days(days: u64) -> Result<(Asn1Time, Asn1Time), X509Error> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| X509Error::Validity(e.to_string()))?
        .as_secs() as i64;
    let days = u32::try_from(days).unwrap_or(u32::MAX);
    let not_before =
        Asn1Time::from_unix(now - 300).map_err(|e| X509Error::Validity(e.to_string()))?;
    let not_after = Asn1Time::from_unix(now + i64::from(days) * 86_400)
        .map_err(|e| X509Error::Validity(e.to_string()))?;
    Ok((not_before, not_after))
}

/// 生成非零、正数、136 位随机序列号。
fn random_serial() -> Result<Asn1Integer, X509Error> {
    let mut bn = BigNum::new().map_err(build_error)?;
    loop {
        bn.rand(136, MsbOption::MAYBE_ZERO, false)
            .map_err(build_error)?;
        if bn.num_bits() > 0 {
            break;
        }
    }
    Asn1Integer::from_bn(&bn).map_err(build_error)
}

/// 计算 RFC 5280 的 key identifier：SHA-1(subjectPublicKey BIT STRING contents)。
///
/// SHA-1 是 RFC 5280 §4.2.1.2 方法 1 的规定做法，仅用于标识、不用于安全用途。
fn key_id<T>(key: &PKeyRef<T>) -> Result<[u8; 20], X509Error>
where
    T: HasPublic,
{
    let spki_der = key.public_key_to_der().map_err(build_error)?;
    let spki = x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(&spki_der)
        .map_err(|e| X509Error::Build(e.to_string()))?;
    Ok(digest::sha1(spki.subject_public_key.raw_bytes()))
}

/// 编码一个 DER TLV（长度支持短格式与 1/2 字节长格式）。
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag);
    let len = content.len();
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
    out.extend_from_slice(content);
    out
}

/// 由 OID 与扩展值（内层 DER）构造扩展。
fn ext_from_der(oid: &str, critical: bool, inner_der: &[u8]) -> Result<X509Extension, X509Error> {
    let obj =
        Asn1Object::from_str(oid).map_err(|e| X509Error::Build(format!("OID {oid} 非法：{e}")))?;
    let octets = Asn1OctetString::new_from_bytes(inner_der).map_err(build_error)?;
    X509Extension::new_from_der(&obj, critical, &octets).map_err(build_error)
}

/// 追加证书扩展。
fn append_extensions(
    builder: &mut X509Builder,
    ca: bool,
    path_len: Option<u8>,
    options: &LeafOptions,
    subject_kid: &[u8; 20],
    issuer_kid: &[u8; 20],
) -> Result<(), X509Error> {
    let mut basic = BasicConstraints::new();
    basic.critical();
    if ca {
        basic.ca();
        if let Some(path_len) = path_len {
            basic.pathlen(path_len as u32);
        }
    }
    builder
        .append_extension(basic.build().map_err(build_error)?)
        .map_err(build_error)?;

    builder
        .append_extension(ext_from_der(
            "2.5.29.14",
            false,
            &der_tlv(0x04, subject_kid),
        )?)
        .map_err(build_error)?;
    builder
        .append_extension(ext_from_der(
            "2.5.29.35",
            false,
            &der_tlv(0x30, &der_tlv(0x80, issuer_kid)),
        )?)
        .map_err(build_error)?;

    if !options.key_usage.is_empty() {
        let mut key_usage = KeyUsage::new();
        key_usage.critical();
        for &kind in &options.key_usage {
            kind.apply(&mut key_usage);
        }
        builder
            .append_extension(key_usage.build().map_err(build_error)?)
            .map_err(build_error)?;
    }

    if !options.eku.is_empty() {
        let mut eku = ExtendedKeyUsage::new();
        for &kind in &options.eku {
            kind.apply(&mut eku);
        }
        builder
            .append_extension(eku.build().map_err(build_error)?)
            .map_err(build_error)?;
    }

    if !options.san_dns.is_empty() || !options.san_ips.is_empty() {
        let san = {
            let ctx = builder.x509v3_context(None, None);
            let mut san = SubjectAlternativeName::new();
            for dns in &options.san_dns {
                san.dns(dns);
            }
            for ip in &options.san_ips {
                san.ip(&ip.to_string());
            }
            san.build(&ctx).map_err(build_error)?
        };
        builder.append_extension(san).map_err(build_error)?;
    }

    const STANDARD_EXT_OIDS: [&str; 6] = [
        "2.5.29.19", // BasicConstraints
        "2.5.29.14", // SubjectKeyIdentifier
        "2.5.29.35", // AuthorityKeyIdentifier
        "2.5.29.15", // KeyUsage
        "2.5.29.37", // ExtendedKeyUsage
        "2.5.29.17", // SubjectAltName
    ];
    for custom in &options.custom_extensions {
        let oid = custom.oid.to_string();
        if STANDARD_EXT_OIDS.contains(&oid.as_str()) {
            continue;
        }
        builder
            .append_extension(ext_from_der(&oid, custom.critical, &custom.value)?)
            .map_err(build_error)?;
    }

    Ok(())
}

/// 证书参数（CA 标志 / 路径长度 / 有效期 / 扩展）。
struct CertParams<'a> {
    ca: bool,
    path_len: Option<u8>,
    days: u64,
    options: &'a LeafOptions,
}

/// 构建并签名一张证书。
fn build_cert<T>(
    subject: &X509NameRef,
    issuer: &X509NameRef,
    pubkey: &PKeyRef<T>,
    signer: &PKey<Private>,
    params: CertParams<'_>,
) -> Result<String, X509Error>
where
    T: HasPublic,
{
    let CertParams {
        ca,
        path_len,
        days,
        options,
    } = params;
    let (not_before, not_after) = validity_from_days(days)?;
    let serial = random_serial()?;
    let subject_kid = key_id(pubkey)?;
    let issuer_kid = key_id(signer)?;

    let mut builder = X509Builder::new().map_err(build_error)?;
    builder.set_version(2).map_err(build_error)?;
    builder.set_serial_number(&serial).map_err(build_error)?;
    builder.set_subject_name(subject).map_err(build_error)?;
    builder.set_issuer_name(issuer).map_err(build_error)?;
    builder.set_pubkey(pubkey).map_err(build_error)?;
    builder.set_not_before(&not_before).map_err(build_error)?;
    builder.set_not_after(&not_after).map_err(build_error)?;
    append_extensions(
        &mut builder,
        ca,
        path_len,
        options,
        &subject_kid,
        &issuer_kid,
    )?;
    builder
        .sign(signer, MessageDigest::sha256())
        .map_err(build_error)?;
    pem_string(builder.build().to_pem().map_err(build_error)?)
}

/// 生成自签 CA 证书（RSA/EC 通用），返回 PEM。
///
/// `path_len` 为 `None` 表示不限路径长度。
pub fn self_signed_ca(
    key: &PKey<Private>,
    dn: &str,
    days: u64,
    path_len: Option<u8>,
) -> Result<String, X509Error> {
    let name = name_from_dn(dn)?;
    build_cert(
        &name,
        &name,
        key,
        key,
        CertParams {
            ca: true,
            path_len,
            days,
            options: &LeafOptions::default(),
        },
    )
}

/// 生成自签 CA 证书（兼容旧接口，RSA/EC 由 OpenSSL 自动识别）。
pub fn self_signed_ca_rsa(
    key: &PKey<Private>,
    dn: &str,
    days: u64,
    path_len: Option<u8>,
) -> Result<String, X509Error> {
    self_signed_ca(key, dn, days, path_len)
}

/// 生成自签 CA 证书（兼容旧接口，RSA/EC 由 OpenSSL 自动识别）。
pub fn self_signed_ca_ec(
    key: &PKey<Private>,
    dn: &str,
    days: u64,
    path_len: Option<u8>,
) -> Result<String, X509Error> {
    self_signed_ca(key, dn, days, path_len)
}

pub use super::x509_meta::{parse_cert_metadata, CertExtensionInfo, CertMetadata};
/// CSR 摘要信息。
#[derive(Debug, Clone)]
pub struct CsrInfo {
    pub subject_dn: String,
    pub public_key_algorithm: String,
    /// SPKI 的 DER 编码（签发时使用）。
    pub spki_der: Vec<u8>,
}

/// 提取 X509Name 的（属性名, 属性值）序列。
fn name_entries(name: &X509NameRef) -> Vec<(String, String)> {
    name.entries()
        .map(|entry| {
            let nid = entry.object().nid();
            let key = nid
                .short_name()
                .ok()
                .or_else(|| nid.long_name().ok())
                .unwrap_or("OID");
            let value = entry
                .data()
                .to_string()
                .unwrap_or_else(|_| String::from_utf8_lossy(entry.data().as_slice()).into_owned());
            (key.to_owned(), value)
        })
        .collect()
}

/// 用 OpenSSL 格式化 X509Name，便于展示。
fn format_name(name: &X509NameRef) -> String {
    let parts: Vec<String> = name_entries(name)
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    parts.join(", ")
}

fn normalized_name(name: &X509NameRef) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = name_entries(name)
        .into_iter()
        .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    entries.sort_unstable();
    entries
}

/// 生成 CSR（RSA/EC 通用），返回 PEM。
pub fn generate_csr(key: &PKey<Private>, dn: &str) -> Result<String, X509Error> {
    let subject = name_from_dn(dn)?;
    let mut builder = X509ReqBuilder::new().map_err(build_error)?;
    builder.set_version(0).map_err(build_error)?;
    builder.set_subject_name(&subject).map_err(build_error)?;
    builder.set_pubkey(key).map_err(build_error)?;
    builder
        .sign(key, MessageDigest::sha256())
        .map_err(build_error)?;
    pem_string(builder.build().to_pem().map_err(build_error)?)
}

/// 生成 CSR（兼容旧接口）。
pub fn generate_csr_rsa(key: &PKey<Private>, dn: &str) -> Result<String, X509Error> {
    generate_csr(key, dn)
}

/// 生成 CSR（兼容旧接口）。
pub fn generate_csr_ec(key: &PKey<Private>, dn: &str) -> Result<String, X509Error> {
    generate_csr(key, dn)
}

/// 解析 CSR PEM，并验证其自签名（RFC 2986）。
pub fn parse_csr(csr_pem: &str) -> Result<CsrInfo, X509Error> {
    let req = X509Req::from_pem(csr_pem.as_bytes()).map_err(|e| X509Error::Parse(e.to_string()))?;
    let public_key = req
        .public_key()
        .map_err(|e| X509Error::Parse(format!("CSR 公钥解析失败：{e}")))?;
    let verified = req
        .verify(&public_key)
        .map_err(|e| X509Error::Parse(format!("CSR 签名验证失败：{e}")))?;
    if !verified {
        return Err(X509Error::Parse("CSR 签名验证失败".to_owned()));
    }
    let spki_der = public_key
        .public_key_to_der()
        .map_err(|e| X509Error::Encode(e.to_string()))?;
    Ok(CsrInfo {
        subject_dn: format_name(req.subject_name()),
        public_key_algorithm: match public_key.id() {
            Id::RSA => "RSA",
            Id::EC => "EC",
            _ => "UNKNOWN",
        }
        .to_owned(),
        spki_der,
    })
}

fn issue_from_csr_params_with_issuer(
    ca_key: &PKey<Private>,
    issuer: &X509NameRef,
    csr_pem: &str,
    days: u64,
    ca: bool,
    path_len: Option<u8>,
    options: &LeafOptions,
) -> Result<String, X509Error> {
    let req = X509Req::from_pem(csr_pem.as_bytes()).map_err(|e| X509Error::Parse(e.to_string()))?;
    let leaf_key = req
        .public_key()
        .map_err(|e| X509Error::Parse(format!("CSR 公钥解析失败：{e}")))?;
    let verified = req
        .verify(&leaf_key)
        .map_err(|e| X509Error::Parse(format!("CSR 签名验证失败：{e}")))?;
    if !verified {
        return Err(X509Error::Parse("CSR 签名验证失败".to_owned()));
    }

    let subject = req.subject_name().to_owned().map_err(build_error)?;
    // 证书公钥来自 CSR；签发者公钥来自 CA 私钥。OpenSSL 的 PKey<Private>
    // 同时实现了 HasPublic，可直接作为 set_pubkey 的输入。
    build_cert(
        &subject,
        issuer,
        &leaf_key,
        ca_key,
        CertParams {
            ca,
            path_len,
            days,
            options,
        },
    )
}

fn issue_from_csr_params(
    ca_key: &PKey<Private>,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
    ca: bool,
    path_len: Option<u8>,
    options: &LeafOptions,
) -> Result<String, X509Error> {
    let issuer = name_from_dn(ca_dn)?;
    issue_from_csr_params_with_issuer(ca_key, &issuer, csr_pem, days, ca, path_len, options)
}

/// 校验私钥与证书公钥是否匹配。
pub fn key_matches_cert(key: &PKey<Private>, cert_pem: &str) -> Result<bool, X509Error> {
    let cert = X509::from_pem(cert_pem.as_bytes())
        .map_err(|e| X509Error::Parse(format!("证书解析失败：{e}")))?;
    let cert_key = cert
        .public_key()
        .map_err(|e| X509Error::Parse(format!("证书公钥解析失败：{e}")))?;
    let cert_der = cert_key.public_key_to_der().map_err(build_error)?;
    let key_der = key.public_key_to_der().map_err(build_error)?;
    Ok(cert_der == key_der)
}

/// 校验 CSR 主体 DN 与给定 DN 是否一致（按属性集合比较，忽略顺序、编码类型与空白差异）。
pub fn csr_subject_matches_dn(csr_pem: &str, dn: &str) -> Result<bool, X509Error> {
    let req = X509Req::from_pem(csr_pem.as_bytes()).map_err(|e| X509Error::Parse(e.to_string()))?;
    let expected = name_from_dn(dn)?;
    Ok(normalized_name(req.subject_name()) == normalized_name(&expected))
}

/// 用 CA 证书与私钥为 CSR 签发叶子证书，issuer 直接取自 CA 证书主体。
pub fn issue_from_csr_with_ca_cert(
    ca_key: &PKey<Private>,
    ca_cert_pem: &str,
    csr_pem: &str,
    days: u64,
    options: &LeafOptions,
) -> Result<String, X509Error> {
    if !key_matches_cert(ca_key, ca_cert_pem)? {
        return Err(X509Error::Parse("CA 私钥与证书公钥不匹配".to_owned()));
    }
    let cert = X509::from_pem(ca_cert_pem.as_bytes())
        .map_err(|e| X509Error::Parse(format!("CA 证书解析失败：{e}")))?;
    issue_from_csr_params_with_issuer(
        ca_key,
        cert.subject_name(),
        csr_pem,
        days,
        false,
        None,
        options,
    )
}

/// 用 CA 私钥为 CSR 签发叶子证书，可指定 KeyUsage/EKU/SAN。
pub fn issue_from_csr_with(
    ca_key: &PKey<Private>,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
    options: &LeafOptions,
) -> Result<String, X509Error> {
    issue_from_csr_params(ca_key, ca_dn, csr_pem, days, false, None, options)
}

/// 用父 CA 私钥为 CSR 签发子 CA 证书（BasicConstraints CA=true）。
pub fn issue_ca_from_csr_with(
    ca_key: &PKey<Private>,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
    path_len: Option<u8>,
    options: &LeafOptions,
) -> Result<String, X509Error> {
    issue_from_csr_params(ca_key, ca_dn, csr_pem, days, true, path_len, options)
}

/// 用 CA（RSA 私钥）为 CSR 签发叶子证书（默认扩展），返回 PEM。
pub fn issue_from_csr_rsa(
    ca_key: &PKey<Private>,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
) -> Result<String, X509Error> {
    issue_from_csr_rsa_with(ca_key, ca_dn, csr_pem, days, &LeafOptions::default())
}

/// 用 CA（RSA 私钥）为 CSR 签发叶子证书，可指定 KeyUsage/EKU/SAN。
pub fn issue_from_csr_rsa_with(
    ca_key: &PKey<Private>,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
    options: &LeafOptions,
) -> Result<String, X509Error> {
    issue_from_csr_with(ca_key, ca_dn, csr_pem, days, options)
}

/// 用 P-256 CA 为 CSR 签发叶子证书（默认扩展），返回 PEM。
pub fn issue_from_csr_ec(
    ca_key: &PKey<Private>,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
) -> Result<String, X509Error> {
    issue_from_csr_ec_with(ca_key, ca_dn, csr_pem, days, &LeafOptions::default())
}

/// 用 P-256 CA 为 CSR 签发叶子证书，可指定 KeyUsage/EKU/SAN。
pub fn issue_from_csr_ec_with(
    ca_key: &PKey<Private>,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
    options: &LeafOptions,
) -> Result<String, X509Error> {
    issue_from_csr_with(ca_key, ca_dn, csr_pem, days, options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_with_extensions() {
        let ca_key = crate::utils::keys::generate_rsa(2048).unwrap();
        let leaf_key = crate::utils::keys::generate_rsa(2048).unwrap();
        let csr = generate_csr_rsa(&leaf_key, "CN=api.example.com,O=Demo,C=CN").unwrap();
        let options = LeafOptions {
            key_usage: vec![
                KeyUsageKind::DigitalSignature,
                KeyUsageKind::KeyEncipherment,
            ],
            eku: vec![EkuKind::ServerAuth, EkuKind::ClientAuth],
            san_dns: vec!["api.example.com".to_string()],
            san_ips: vec!["127.0.0.1".parse().unwrap()],
            ..Default::default()
        };
        let pem =
            issue_from_csr_rsa_with(&ca_key, "CN=Demo CA,O=Demo,C=CN", &csr, 30, &options).unwrap();
        let der = crate::utils::pem::decode(&pem).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(der.contents()).unwrap();
        let meta = parse_cert_metadata(der.contents()).unwrap();
        assert!(!meta.is_ca);
        assert!(cert.key_usage().ok().flatten().is_some());
        assert!(cert.extended_key_usage().ok().flatten().is_some());
        assert!(cert.subject_alternative_name().ok().flatten().is_some());
        assert_eq!(meta.version, 3);
        assert!(meta.key_usage.contains(&"DigitalSignature".to_owned()));
        assert!(meta.key_usage.contains(&"KeyEncipherment".to_owned()));
        assert!(meta.extended_key_usage.contains(&"ServerAuth".to_owned()));
        assert!(meta.extended_key_usage.contains(&"ClientAuth".to_owned()));
        assert!(meta
            .subject_alt_names
            .contains(&"DNS:api.example.com".to_owned()));
        assert!(meta.subject_alt_names.contains(&"IP:127.0.0.1".to_owned()));
        assert!(meta.ski.is_some());
        assert!(meta.aki.is_some());
        assert!(!meta.signature_hex.is_empty());
        assert!(meta.signature_hex.chars().all(|ch| ch.is_ascii_hexdigit()));
    }

    #[test]
    fn ec_csr_and_issue_roundtrip() {
        let ca_key = crate::utils::keys::generate_ec_p256().unwrap();
        let leaf_key = crate::utils::keys::generate_ec_p256().unwrap();

        let ca_pem = self_signed_ca_ec(&ca_key, "CN=EC Root CA,O=Demo,C=CN", 30, Some(0)).unwrap();
        assert!(ca_pem.starts_with("-----BEGIN CERTIFICATE-----"));

        let csr = generate_csr_ec(&leaf_key, "CN=ec.example.com,O=Demo,C=CN").unwrap();
        assert!(csr.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));

        let cert_pem = issue_from_csr_ec_with(
            &ca_key,
            "CN=EC Root CA,O=Demo,C=CN",
            &csr,
            30,
            &LeafOptions {
                key_usage: vec![KeyUsageKind::DigitalSignature],
                eku: vec![EkuKind::ServerAuth],
                san_dns: vec!["ec.example.com".to_string()],
                san_ips: vec![],
                ..Default::default()
            },
        )
        .unwrap();

        let der = crate::utils::pem::decode(&cert_pem).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(der.contents()).unwrap();
        assert!(cert.issuer().to_string().contains("EC Root CA"));
        assert!(cert.subject().to_string().contains("ec.example.com"));
    }

    #[test]
    fn leaf_aki_equals_ca_ski() {
        use x509_parser::extensions::ParsedExtension;
        let ca_key = crate::utils::keys::generate_rsa(2048).unwrap();
        let ca_pem = self_signed_ca_rsa(&ca_key, "CN=Demo CA,O=Demo,C=CN", 30, Some(0)).unwrap();
        let leaf_key = crate::utils::keys::generate_rsa(2048).unwrap();
        let csr = generate_csr_rsa(&leaf_key, "CN=leaf.example.com,O=Demo,C=CN").unwrap();
        let leaf_pem = issue_from_csr_rsa(&ca_key, "CN=Demo CA,O=Demo,C=CN", &csr, 30).unwrap();

        let ca_der = crate::utils::pem::decode(&ca_pem).unwrap();
        let (_, ca) = x509_parser::parse_x509_certificate(ca_der.contents()).unwrap();
        let leaf_der = crate::utils::pem::decode(&leaf_pem).unwrap();
        let (_, leaf) = x509_parser::parse_x509_certificate(leaf_der.contents()).unwrap();

        let ski_of = |cert: &x509_parser::certificate::X509Certificate<'_>| {
            cert.extensions()
                .iter()
                .find_map(|e| match e.parsed_extension() {
                    ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
                    _ => None,
                })
        };
        let aki_of = |cert: &x509_parser::certificate::X509Certificate<'_>| {
            cert.extensions()
                .iter()
                .find_map(|e| match e.parsed_extension() {
                    ParsedExtension::AuthorityKeyIdentifier(a) => {
                        a.key_identifier.as_ref().map(|k| k.0.to_vec())
                    }
                    _ => None,
                })
        };

        let ca_ski = ski_of(&ca).expect("CA 应有 SKI");
        let leaf_ski = ski_of(&leaf).expect("leaf 应有 SKI");
        let leaf_aki = aki_of(&leaf).expect("leaf 应有 AKI");
        assert_eq!(leaf_aki, ca_ski, "叶子 AKI 必须等于 CA 的 SKI");
        assert_ne!(leaf_aki, leaf_ski, "叶子 AKI 不应等于自身 SKI");
    }

    fn openssl_available() -> bool {
        std::process::Command::new("openssl")
            .arg("version")
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false)
    }

    #[test]
    fn leaf_verifies_with_openssl_cli() {
        if !openssl_available() {
            eprintln!("skip: 未找到 openssl CLI");
            return;
        }
        let ca_key = crate::utils::keys::generate_rsa(2048).unwrap();
        let ca_pem = self_signed_ca_rsa(&ca_key, "CN=Demo CA,O=Demo,C=CN", 30, Some(0)).unwrap();
        let leaf_key = crate::utils::keys::generate_rsa(2048).unwrap();
        let csr = generate_csr_rsa(&leaf_key, "CN=leaf.example.com,O=Demo,C=CN").unwrap();
        let leaf_pem = issue_from_csr_rsa(&ca_key, "CN=Demo CA,O=Demo,C=CN", &csr, 30).unwrap();

        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let ca_path = dir.join(format!("pki-ca-{pid}.pem"));
        let leaf_path = dir.join(format!("pki-leaf-{pid}.pem"));
        std::fs::write(&ca_path, ca_pem).unwrap();
        std::fs::write(&leaf_path, leaf_pem).unwrap();

        let out = std::process::Command::new("openssl")
            .arg("verify")
            .arg("-CAfile")
            .arg(&ca_path)
            .arg(&leaf_path)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&ca_path);
        let _ = std::fs::remove_file(&leaf_path);
        assert!(
            out.status.success(),
            "openssl verify 应通过：{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn tampered_csr_rejected() {
        let key = crate::utils::keys::generate_rsa(2048).unwrap();
        let csr = generate_csr_rsa(&key, "CN=tamper.example.com,O=Demo,C=CN").unwrap();
        let pem = crate::utils::pem::decode(&csr).unwrap();
        let mut der = pem.contents().to_vec();
        let n = der.len();
        der[n - 5] ^= 0x01; // 翻转签名尾部一个字节
        let bad = crate::utils::pem::encode("CERTIFICATE REQUEST", &der);
        assert!(parse_csr(&bad).is_err(), "篡改后的 CSR 应被拒绝");
    }

    #[test]
    fn csr_issue_roundtrip() {
        let ca_key = crate::utils::keys::generate_rsa(2048).unwrap();
        let leaf_key = crate::utils::keys::generate_rsa(2048).unwrap();

        let csr = generate_csr_rsa(&leaf_key, "CN=server.example.com,O=Demo,C=CN").unwrap();
        assert!(csr.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));

        let info = parse_csr(&csr).unwrap();
        assert!(info.subject_dn.contains("server.example.com"));

        let cert_pem = issue_from_csr_rsa(&ca_key, "CN=Demo CA,O=Demo,C=CN", &csr, 30).unwrap();
        let der = crate::utils::pem::decode(&cert_pem).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(der.contents()).unwrap();
        assert!(cert.issuer().to_string().contains("Demo CA"));
        assert!(cert.subject().to_string().contains("server.example.com"));
        assert_ne!(cert.issuer().to_string(), cert.subject().to_string());
    }

    #[test]
    fn parse_metadata_of_self_signed() {
        let key = crate::utils::keys::generate_rsa(2048).unwrap();
        let pem = self_signed_ca_rsa(&key, "CN=Meta CA,O=Demo,OU=PKI,C=CN", 30, Some(1)).unwrap();
        let der = crate::utils::pem::decode(&pem).unwrap();
        let meta = parse_cert_metadata(der.contents()).unwrap();
        assert_eq!(meta.subject_cn.as_deref(), Some("Meta CA"));
        assert_eq!(meta.subject_o.as_deref(), Some("Demo"));
        assert_eq!(meta.subject_c.as_deref(), Some("CN"));
        assert!(meta.is_ca);
        assert_eq!(meta.path_len, Some(1));
        assert_eq!(meta.fingerprint_sha256.len(), 64);
        assert_eq!(meta.subject_dn, meta.issuer_dn);
    }

    #[test]
    fn self_signed_ca_roundtrip() {
        let key = crate::utils::keys::generate_rsa(2048).unwrap();
        let pem = self_signed_ca_rsa(&key, "CN=Test Root CA,O=Demo,C=CN", 365, Some(0)).unwrap();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(pem.contains("-----END CERTIFICATE-----"));

        // 用 x509-parser 解析验证
        let parsed = crate::utils::pem::decode(&pem).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(parsed.contents()).unwrap();
        assert_eq!(cert.subject().to_string(), cert.issuer().to_string());
        assert!(cert.subject().to_string().contains("Test Root CA"));
    }

    #[test]
    fn invalid_dn_rejected() {
        assert!(matches!(
            name_from_dn("not a dn"),
            Err(X509Error::InvalidDn(_))
        ));
    }

    #[test]
    fn csr_subject_comparison_ignores_order_and_string_type() {
        use openssl::x509::X509NameBuilder;

        let key = crate::utils::keys::generate_ec_p256().unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("O", "Demo").unwrap();
        name.append_entry_by_text("C", "CN").unwrap();
        name.append_entry_by_text("CN", "perf.example.com").unwrap();
        let mut req = X509ReqBuilder::new().unwrap();
        req.set_version(0).unwrap();
        req.set_subject_name(&name.build()).unwrap();
        req.set_pubkey(&key).unwrap();
        req.sign(&key, MessageDigest::sha256()).unwrap();
        let csr_pem = String::from_utf8(req.build().to_pem().unwrap()).unwrap();

        assert!(csr_subject_matches_dn(&csr_pem, "O=Demo,C=CN,CN=perf.example.com").unwrap());
        assert!(!csr_subject_matches_dn(&csr_pem, "O=Demo,C=CN,CN=other.example.com").unwrap());
    }
}
