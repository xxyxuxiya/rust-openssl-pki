//! X.509 证书构建与解析（纯 Rust：`x509-cert` + `x509-parser`）。
//!
//! 当前提供最小可用闭环：自签 CA 证书生成与证书解析。
//! 后续在此扩展：签发叶子证书、CSR 生成/解析、更多扩展（KeyUsage/EKU/SAN 等）。

use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use flagset::FlagSet;
use x509_cert::builder::{
    profile::BuilderProfile, Builder, CertificateBuilder, Result as BuilderResult,
};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{Ia5String, ObjectIdentifier, OctetString};
use x509_cert::der::pem::LineEnding;
use x509_cert::der::EncodePem;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
    SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::Validity;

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
    fn to_x509(self) -> KeyUsages {
        match self {
            Self::DigitalSignature => KeyUsages::DigitalSignature,
            Self::NonRepudiation => KeyUsages::NonRepudiation,
            Self::KeyEncipherment => KeyUsages::KeyEncipherment,
            Self::DataEncipherment => KeyUsages::DataEncipherment,
            Self::KeyAgreement => KeyUsages::KeyAgreement,
            Self::KeyCertSign => KeyUsages::KeyCertSign,
            Self::CrlSign => KeyUsages::CRLSign,
        }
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
    fn oid(self) -> ObjectIdentifier {
        ObjectIdentifier::new_unwrap(match self {
            Self::ServerAuth => "1.3.6.1.5.5.7.3.1",
            Self::ClientAuth => "1.3.6.1.5.5.7.3.2",
            Self::CodeSigning => "1.3.6.1.5.5.7.3.3",
            Self::EmailProtection => "1.3.6.1.5.5.7.3.4",
            Self::TimeStamping => "1.3.6.1.5.5.7.3.8",
            Self::OcspSigning => "1.3.6.1.5.5.7.3.9",
        })
    }
}

/// 自定义扩展（OID + 原始值字节 + 是否关键）。
#[derive(Clone, Debug)]
pub struct CustomExtension {
    pub oid: ObjectIdentifier,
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

/// 自定义 profile：支持“颁发者 ≠ 主体”（签发）与“颁发者 = 主体”（自签）。
struct SimpleProfile {
    subject: Name,
    issuer: Name,
    ca: bool,
    path_len: Option<u8>,
    options: LeafOptions,
}

impl BuilderProfile for SimpleProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> BuilderResult<Vec<Extension>> {
        let mut exts: Vec<Extension> = Vec::new();
        let subject = &self.subject;

        exts.push(
            BasicConstraints {
                ca: self.ca,
                path_len_constraint: self.path_len,
            }
            .to_extension(subject, &exts)?,
        );

        let ski = SubjectKeyIdentifier::try_from(spk)?;
        exts.push(ski.to_extension(subject, &exts)?);

        let aki = AuthorityKeyIdentifier {
            key_identifier: Some(SubjectKeyIdentifier::try_from(issuer_spk)?.0),
            ..Default::default()
        };
        exts.push(aki.to_extension(subject, &exts)?);

        if !self.options.key_usage.is_empty() {
            let mut flags: FlagSet<KeyUsages> = FlagSet::default();
            for kind in &self.options.key_usage {
                flags |= kind.to_x509();
            }
            exts.push(KeyUsage(flags).to_extension(subject, &exts)?);
        }

        if !self.options.eku.is_empty() {
            let oids: Vec<ObjectIdentifier> = self.options.eku.iter().map(|e| e.oid()).collect();
            exts.push(ExtendedKeyUsage(oids).to_extension(subject, &exts)?);
        }

        if !self.options.san_dns.is_empty() || !self.options.san_ips.is_empty() {
            let mut names: Vec<GeneralName> = Vec::new();
            for dns in &self.options.san_dns {
                names.push(GeneralName::DnsName(Ia5String::new(dns.as_str())?));
            }
            for ip in &self.options.san_ips {
                let octets = match ip {
                    IpAddr::V4(v4) => v4.octets().to_vec(),
                    IpAddr::V6(v6) => v6.octets().to_vec(),
                };
                names.push(GeneralName::IpAddress(OctetString::new(octets)?));
            }
            exts.push(SubjectAltName(names).to_extension(subject, &exts)?);
        }

        const STANDARD_EXT_OIDS: [&str; 6] = [
            "2.5.29.19", // BasicConstraints
            "2.5.29.14", // SubjectKeyIdentifier
            "2.5.29.35", // AuthorityKeyIdentifier
            "2.5.29.15", // KeyUsage
            "2.5.29.37", // ExtendedKeyUsage
            "2.5.29.17", // SubjectAltName
        ];
        for custom in &self.options.custom_extensions {
            if STANDARD_EXT_OIDS.contains(&custom.oid.to_string().as_str()) {
                continue;
            }
            exts.push(Extension {
                extn_id: custom.oid,
                critical: custom.critical,
                extn_value: OctetString::new(custom.value.clone())?,
            });
        }

        Ok(exts)
    }
}

/// 解析 DN 字符串为 `Name`（如 `CN=Root CA,O=Demo,C=CN`）。
pub fn name_from_dn(dn: &str) -> Result<Name, X509Error> {
    Name::from_str(dn).map_err(|e| X509Error::InvalidDn(e.to_string()))
}

/// 由天数构造有效期（从当前时刻起）。
pub fn validity_from_days(days: u64) -> Result<Validity, X509Error> {
    let secs = days.saturating_mul(86_400);
    Validity::from_now(Duration::from_secs(secs)).map_err(|e| X509Error::Validity(e.to_string()))
}

/// 生成一个非零随机序列号。
fn random_serial() -> SerialNumber {
    // 17 字节（136 位）随机序列号，满足 PKI 对高熵、低碰撞的要求
    let mut rng = rand::rng();
    SerialNumber::generate(&mut rng)
}

/// 生成自签 CA 证书（RSA + PKCS#1 v1.5 + SHA-256），返回 PEM。
///
/// `path_len` 为 `None` 表示不限路径长度。
pub fn self_signed_ca_rsa(
    key: &rsa::PrivateKey,
    dn: &str,
    days: u64,
    path_len: Option<u8>,
) -> Result<String, X509Error> {
    use rsa::pkcs1v15::SigningKey;
    use sha2::Sha256;

    let subject = name_from_dn(dn)?;
    let validity = validity_from_days(days)?;
    let signer = SigningKey::<Sha256>::new(key.clone());
    let public_key = key.to_public_key();
    let spki = SubjectPublicKeyInfoOwned::from_key(&public_key)
        .map_err(|e| X509Error::Build(e.to_string()))?;

    let profile = SimpleProfile {
        subject: subject.clone(),
        issuer: subject,
        ca: true,
        path_len,
        options: LeafOptions::default(),
    };

    let builder = CertificateBuilder::new(profile, random_serial(), validity, spki)
        .map_err(|e| X509Error::Build(e.to_string()))?;
    let cert = builder
        .build(&signer)
        .map_err(|e| X509Error::Build(e.to_string()))?;
    cert.to_pem(LineEnding::LF)
        .map_err(|e| X509Error::Encode(e.to_string()))
}

/// 证书元数据（对齐 `certificate` 表字段，便于入库与展示）。
#[derive(Debug, Clone)]
pub struct CertMetadata {
    pub serial_hex: String,
    pub subject_dn: String,
    pub issuer_dn: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub subject_cn: Option<String>,
    pub subject_o: Option<String>,
    pub subject_ou: Option<String>,
    pub subject_c: Option<String>,
    pub subject_email: Option<String>,
    pub public_key_algorithm: Option<String>,
    pub signature_algorithm: Option<String>,
    pub is_ca: bool,
    pub path_len: Option<u32>,
    pub fingerprint_sha256: String,
}

/// 解析证书 DER，提取元数据。
pub fn parse_cert_metadata(der: &[u8]) -> Result<CertMetadata, X509Error> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|e| X509Error::Parse(e.to_string()))?;

    let subject = cert.subject();
    let bc = cert.basic_constraints().ok().flatten();
    let is_ca = bc.as_ref().map(|b| b.value.ca).unwrap_or(false);
    let path_len = bc.as_ref().and_then(|b| b.value.path_len_constraint);

    let meta = CertMetadata {
        serial_hex: crate::utils::serial::to_hex(cert.raw_serial()),
        subject_dn: subject.to_string(),
        issuer_dn: cert.issuer().to_string(),
        not_before_unix: cert.validity().not_before.to_datetime().unix_timestamp(),
        not_after_unix: cert.validity().not_after.to_datetime().unix_timestamp(),
        subject_cn: subject
            .iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(str::to_owned),
        subject_o: subject
            .iter_organization()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(str::to_owned),
        subject_ou: subject
            .iter_organizational_unit()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(str::to_owned),
        subject_c: subject
            .iter_country()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(str::to_owned),
        subject_email: subject
            .iter_email()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(str::to_owned),
        public_key_algorithm: Some(cert.public_key().algorithm.algorithm.to_id_string()),
        signature_algorithm: Some(cert.signature_algorithm.algorithm.to_id_string()),
        is_ca,
        path_len,
        fingerprint_sha256: crate::utils::digest::sha256_hex_upper(der),
    };

    Ok(meta)
}

/// CSR 摘要信息。
#[derive(Debug, Clone)]
pub struct CsrInfo {
    pub subject_dn: String,
    pub public_key_algorithm: String,
    /// SPKI 的 DER 编码（签发时使用）。
    pub spki_der: Vec<u8>,
}

/// 生成 CSR（RSA + SHA-256），返回 PEM。
pub fn generate_csr_rsa(key: &rsa::PrivateKey, dn: &str) -> Result<String, X509Error> {
    use rsa::pkcs1v15::SigningKey;
    use sha2::Sha256;
    use x509_cert::request::RequestBuilder;

    let subject = name_from_dn(dn)?;
    let signer = SigningKey::<Sha256>::new(key.clone());
    let builder = RequestBuilder::new(subject).map_err(|e| X509Error::Build(e.to_string()))?;
    let req = builder
        .build(&signer)
        .map_err(|e| X509Error::Build(e.to_string()))?;
    req.to_pem(LineEnding::LF)
        .map_err(|e| X509Error::Encode(e.to_string()))
}

/// 验证 CSR 自签名（RFC 2986）。
///
/// 支持 RSA PKCS#1 v1.5（SHA-256/384/512）与 ECDSA（SHA-256）；其他算法拒绝。
fn verify_csr_signature(req: &x509_cert::request::CertReq) -> Result<(), X509Error> {
    use x509_cert::der::Encode;

    let info_der = req
        .info
        .to_der()
        .map_err(|e| X509Error::Parse(format!("CSR 信息编码失败：{e}")))?;
    let sig_bytes = req
        .signature
        .as_bytes()
        .ok_or_else(|| X509Error::Parse("CSR 签名不是整字节".to_owned()))?;
    let spki_der = req
        .info
        .public_key
        .to_der()
        .map_err(|e| X509Error::Parse(format!("CSR 公钥编码失败：{e}")))?;
    let oid = req.algorithm.oid.to_string();

    match oid.as_str() {
        // RSA PKCS#1 v1.5（SHA-256 / SHA-384 / SHA-512）
        "1.2.840.113549.1.1.11" | "1.2.840.113549.1.1.12" | "1.2.840.113549.1.1.13" => {
            use rsa::pkcs8::DecodePublicKey;
            use rsa::signature::Verifier;
            let pub_key = rsa::PublicKey::from_public_key_der(&spki_der)
                .map_err(|e| X509Error::Parse(format!("CSR 公钥解析失败：{e}")))?;
            let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes)
                .map_err(|_| X509Error::Parse("CSR 签名格式非法".to_owned()))?;
            let ok = match oid.as_str() {
                "1.2.840.113549.1.1.11" => {
                    rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(pub_key)
                        .verify(&info_der, &sig)
                        .is_ok()
                }
                "1.2.840.113549.1.1.12" => {
                    rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(pub_key)
                        .verify(&info_der, &sig)
                        .is_ok()
                }
                _ => rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(pub_key)
                    .verify(&info_der, &sig)
                    .is_ok(),
            };
            if ok {
                Ok(())
            } else {
                Err(X509Error::Parse("CSR 签名验证失败".to_owned()))
            }
        }
        // ECDSA SHA-256（P-256）
        "1.2.840.10045.4.3.2" => {
            use p256::ecdsa::signature::Verifier;
            use p256::pkcs8::DecodePublicKey;
            let pub_key = p256::PublicKey::from_public_key_der(&spki_der)
                .map_err(|e| X509Error::Parse(format!("CSR 公钥解析失败：{e}")))?;
            let vk = p256::ecdsa::VerifyingKey::from(pub_key);
            let sig = ecdsa::der::Signature::<p256::NistP256>::try_from(sig_bytes)
                .map_err(|_| X509Error::Parse("CSR 签名格式非法".to_owned()))?;
            if vk.verify(&info_der, &sig).is_ok() {
                Ok(())
            } else {
                Err(X509Error::Parse("CSR 签名验证失败".to_owned()))
            }
        }
        other => Err(X509Error::Parse(format!("不支持的 CSR 签名算法：{other}"))),
    }
}

/// 解析 CSR PEM。
pub fn parse_csr(csr_pem: &str) -> Result<CsrInfo, X509Error> {
    use x509_cert::der::{DecodePem, Encode};
    use x509_cert::request::CertReq;

    let req = CertReq::from_pem(csr_pem.as_bytes()).map_err(|e| X509Error::Parse(e.to_string()))?;
    verify_csr_signature(&req)?;
    let spki_der = req
        .info
        .public_key
        .to_der()
        .map_err(|e| X509Error::Encode(e.to_string()))?;
    Ok(CsrInfo {
        subject_dn: req.info.subject.to_string(),
        public_key_algorithm: req.info.public_key.algorithm.oid.to_string(),
        spki_der,
    })
}

/// 用 CA（RSA 私钥）为 CSR 签发叶子证书（默认扩展），返回 PEM。
pub fn issue_from_csr_rsa(
    ca_key: &rsa::PrivateKey,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
) -> Result<String, X509Error> {
    issue_from_csr_rsa_with(ca_key, ca_dn, csr_pem, days, &LeafOptions::default())
}

/// 用 CA（RSA 私钥）为 CSR 签发叶子证书，可指定 KeyUsage/EKU/SAN。
pub fn issue_from_csr_rsa_with(
    ca_key: &rsa::PrivateKey,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
    options: &LeafOptions,
) -> Result<String, X509Error> {
    use rsa::pkcs1v15::SigningKey;
    use sha2::Sha256;

    let csr = parse_csr(csr_pem)?;
    let subject = name_from_dn(&csr.subject_dn)?;
    let issuer = name_from_dn(ca_dn)?;
    let validity = validity_from_days(days)?;
    let spki = SubjectPublicKeyInfoOwned::try_from(csr.spki_der.as_slice())
        .map_err(|e| X509Error::Build(e.to_string()))?;

    let signer = SigningKey::<Sha256>::new(ca_key.clone());
    let profile = SimpleProfile {
        subject,
        issuer,
        ca: false,
        path_len: None,
        options: options.clone(),
    };
    let builder = CertificateBuilder::new(profile, random_serial(), validity, spki)
        .map_err(|e| X509Error::Build(e.to_string()))?;
    let cert = builder
        .build(&signer)
        .map_err(|e| X509Error::Build(e.to_string()))?;
    cert.to_pem(LineEnding::LF)
        .map_err(|e| X509Error::Encode(e.to_string()))
}

/// 生成 P-256 自签 CA 证书（ECDSA + SHA-256），返回 PEM。
pub fn self_signed_ca_ec(
    key: &p256::SecretKey,
    dn: &str,
    days: u64,
    path_len: Option<u8>,
) -> Result<String, X509Error> {
    use p256::ecdsa::SigningKey;

    let subject = name_from_dn(dn)?;
    let validity = validity_from_days(days)?;
    let signer = SigningKey::from(key.clone());
    let spki = SubjectPublicKeyInfoOwned::from_key(signer.verifying_key())
        .map_err(|e| X509Error::Build(e.to_string()))?;

    let profile = SimpleProfile {
        subject: subject.clone(),
        issuer: subject,
        ca: true,
        path_len,
        options: LeafOptions::default(),
    };
    let builder = CertificateBuilder::new(profile, random_serial(), validity, spki)
        .map_err(|e| X509Error::Build(e.to_string()))?;
    let cert = builder
        .build::<_, ecdsa::der::Signature<p256::NistP256>>(&signer)
        .map_err(|e| X509Error::Build(e.to_string()))?;
    cert.to_pem(LineEnding::LF)
        .map_err(|e| X509Error::Encode(e.to_string()))
}

/// 生成 P-256 CSR，返回 PEM。
pub fn generate_csr_ec(key: &p256::SecretKey, dn: &str) -> Result<String, X509Error> {
    use p256::ecdsa::SigningKey;
    use x509_cert::request::RequestBuilder;

    let subject = name_from_dn(dn)?;
    let signer = SigningKey::from(key.clone());
    let builder = RequestBuilder::new(subject).map_err(|e| X509Error::Build(e.to_string()))?;
    let req = builder
        .build::<_, ecdsa::der::Signature<p256::NistP256>>(&signer)
        .map_err(|e| X509Error::Build(e.to_string()))?;
    req.to_pem(LineEnding::LF)
        .map_err(|e| X509Error::Encode(e.to_string()))
}

/// 用 P-256 CA 为 CSR 签发叶子证书（默认扩展），返回 PEM。
pub fn issue_from_csr_ec(
    ca_key: &p256::SecretKey,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
) -> Result<String, X509Error> {
    issue_from_csr_ec_with(ca_key, ca_dn, csr_pem, days, &LeafOptions::default())
}

/// 用 P-256 CA 为 CSR 签发叶子证书，可指定 KeyUsage/EKU/SAN。
pub fn issue_from_csr_ec_with(
    ca_key: &p256::SecretKey,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
    options: &LeafOptions,
) -> Result<String, X509Error> {
    use p256::ecdsa::SigningKey;

    let csr = parse_csr(csr_pem)?;
    let subject = name_from_dn(&csr.subject_dn)?;
    let issuer = name_from_dn(ca_dn)?;
    let validity = validity_from_days(days)?;
    let spki = SubjectPublicKeyInfoOwned::try_from(csr.spki_der.as_slice())
        .map_err(|e| X509Error::Build(e.to_string()))?;

    let signer = SigningKey::from(ca_key.clone());
    let profile = SimpleProfile {
        subject,
        issuer,
        ca: false,
        path_len: None,
        options: options.clone(),
    };
    let builder = CertificateBuilder::new(profile, random_serial(), validity, spki)
        .map_err(|e| X509Error::Build(e.to_string()))?;
    let cert = builder
        .build::<_, ecdsa::der::Signature<p256::NistP256>>(&signer)
        .map_err(|e| X509Error::Build(e.to_string()))?;
    cert.to_pem(LineEnding::LF)
        .map_err(|e| X509Error::Encode(e.to_string()))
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
}
