//! 高层 PKI 操作封装：供 `pki-admin` 使用，**不暴露**底层 OpenSSL 类型。

use openssl::pkey::{Id, PKey, Private};

use crate::utils::x509::{self, LeafOptions};
use crate::utils::{keys, p12, pem};

/// 密钥算法。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Rsa2048,
    Rsa3072,
    EcP256,
}

impl KeyAlgorithm {
    /// 界面显示名称。
    pub fn label(self) -> &'static str {
        match self {
            Self::Rsa2048 => "RSA-2048",
            Self::Rsa3072 => "RSA-3072",
            Self::EcP256 => "EC P-256",
        }
    }

    /// 全部算法（供界面遍历）。
    pub fn all() -> [Self; 3] {
        [Self::Rsa2048, Self::Rsa3072, Self::EcP256]
    }

    fn rsa_bits(self) -> usize {
        match self {
            Self::Rsa2048 => 2048,
            Self::Rsa3072 => 3072,
            Self::EcP256 => 0,
        }
    }
}

/// 本地持有的私钥（OpenSSL `PKey<Private>`）。
///
/// 释放由 OpenSSL 负责；其 RSA/EC 释放路径会清理私有分量。
/// 显式 zeroize / 内存锁定与 CA 持久化方案一并处理。
#[derive(Clone)]
pub enum LocalKey {
    Rsa(PKey<Private>),
    Ec(PKey<Private>),
}

impl LocalKey {
    /// 算法标识。
    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Rsa(_) => "RSA",
            Self::Ec(_) => "EC",
        }
    }

    fn pkey(&self) -> &PKey<Private> {
        match self {
            Self::Rsa(key) | Self::Ec(key) => key,
        }
    }
}

/// 生成密钥。
pub fn generate_key(alg: KeyAlgorithm) -> Result<LocalKey, String> {
    match alg {
        KeyAlgorithm::EcP256 => keys::generate_ec_p256()
            .map(LocalKey::Ec)
            .map_err(|e| e.to_string()),
        other => keys::generate_rsa(other.rsa_bits())
            .map(LocalKey::Rsa)
            .map_err(|e| e.to_string()),
    }
}

/// 私钥导出为 PKCS#8 PEM。
pub fn key_to_pem(key: &LocalKey) -> Result<String, String> {
    key.pkey()
        .private_key_to_pem_pkcs8()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .map_err(|e| e.to_string())
}

/// 私钥对应公钥的 DER（SPKI），用于与 CSR 公钥比对。
pub fn public_key_der(key: &LocalKey) -> Result<Vec<u8>, String> {
    key.pkey().public_key_to_der().map_err(|e| e.to_string())
}

/// 私钥从 PKCS#8 PEM 导入（自动识别 RSA / EC）。
pub fn key_from_pem(pem_text: &str) -> Result<LocalKey, String> {
    let key = PKey::private_key_from_pem(pem_text.as_bytes()).map_err(|e| e.to_string())?;
    match key.id() {
        Id::RSA => Ok(LocalKey::Rsa(key)),
        Id::EC => Ok(LocalKey::Ec(key)),
        other => Err(format!("不支持的密钥算法：{other:?}")),
    }
}

/// 用给定私钥生成自签 CA 证书。
pub fn self_signed(
    key: &LocalKey,
    dn: &str,
    days: u64,
    path_len: Option<u8>,
) -> Result<String, String> {
    x509::self_signed_ca(key.pkey(), dn, days, path_len).map_err(|e| e.to_string())
}

/// 创建自签 CA，返回（私钥, 证书 PEM）。
pub fn create_self_signed_ca(
    alg: KeyAlgorithm,
    dn: &str,
    days: u64,
    path_len: Option<u8>,
) -> Result<(LocalKey, String), String> {
    let key = generate_key(alg)?;
    let cert = self_signed(&key, dn, days, path_len)?;
    Ok((key, cert))
}

/// 生成 CSR。
pub fn create_csr(key: &LocalKey, dn: &str) -> Result<String, String> {
    x509::generate_csr(key.pkey(), dn).map_err(|e| e.to_string())
}

/// 用 CA 私钥为 CSR 签发叶子证书。
pub fn issue(
    ca_key: &LocalKey,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
    options: &LeafOptions,
) -> Result<String, String> {
    x509::issue_from_csr_with(ca_key.pkey(), ca_dn, csr_pem, days, options)
        .map_err(|e| e.to_string())
}

/// 用 CA 证书与私钥为 CSR 签发叶子证书（issuer 取自 CA 证书主体）。
pub fn issue_with_ca_cert(
    ca_key: &LocalKey,
    ca_cert_pem: &str,
    csr_pem: &str,
    days: u64,
    options: &LeafOptions,
) -> Result<String, String> {
    x509::issue_from_csr_with_ca_cert(ca_key.pkey(), ca_cert_pem, csr_pem, days, options)
        .map_err(|e| e.to_string())
}

/// 校验私钥与证书公钥是否匹配。
pub fn key_matches_cert(key: &LocalKey, cert_pem: &str) -> Result<bool, String> {
    x509::key_matches_cert(key.pkey(), cert_pem).map_err(|e| e.to_string())
}

/// 校验 CSR 主体 DN 与给定 DN 是否一致。
pub fn csr_subject_matches_dn(csr_pem: &str, dn: &str) -> Result<bool, String> {
    x509::csr_subject_matches_dn(csr_pem, dn).map_err(|e| e.to_string())
}

/// 用父 CA 私钥为 CSR 签发子 CA 证书（BasicConstraints CA=true）。
pub fn issue_ca(
    ca_key: &LocalKey,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
    path_len: Option<u8>,
    options: &LeafOptions,
) -> Result<String, String> {
    x509::issue_ca_from_csr_with(ca_key.pkey(), ca_dn, csr_pem, days, path_len, options)
        .map_err(|e| e.to_string())
}

/// 导出 PKCS#12（DER 字节），口令由调用方外部传入。
pub fn export_p12(
    key: &LocalKey,
    cert_pem: &str,
    ca_pems: &[String],
    password: &str,
    alias: &str,
) -> Result<Vec<u8>, String> {
    p12::build_p12(key.pkey(), cert_pem, ca_pems, password, alias).map_err(|e| e.to_string())
}

/// 解析证书元数据。
pub fn cert_metadata(cert_pem: &str) -> Result<x509::CertMetadata, String> {
    let parsed = pem::decode(cert_pem).map_err(|e| e.to_string())?;
    x509::parse_cert_metadata(parsed.contents()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_flow_rsa() {
        let (ca_key, ca_pem) = create_self_signed_ca(
            KeyAlgorithm::Rsa2048,
            "CN=Demo CA,O=Demo,C=CN",
            365,
            Some(0),
        )
        .unwrap();
        assert!(ca_pem.starts_with("-----BEGIN CERTIFICATE-----"));

        let leaf_key = generate_key(KeyAlgorithm::Rsa2048).unwrap();
        let csr = create_csr(&leaf_key, "CN=leaf.example.com,O=Demo,C=CN").unwrap();
        let options = LeafOptions {
            key_usage: vec![x509::KeyUsageKind::DigitalSignature],
            eku: vec![x509::EkuKind::ServerAuth],
            san_dns: vec!["leaf.example.com".to_string()],
            san_ips: vec![],
            ..Default::default()
        };
        let leaf_pem = issue(&ca_key, "CN=Demo CA,O=Demo,C=CN", &csr, 30, &options).unwrap();
        let meta = cert_metadata(&leaf_pem).unwrap();
        assert_eq!(meta.subject_cn.as_deref(), Some("leaf.example.com"));

        let p12 = export_p12(&leaf_key, &leaf_pem, &[ca_pem], "changeit", "leaf").unwrap();
        assert!(!p12.is_empty());
    }

    #[test]
    fn full_flow_ec() {
        let (ca_key, ca_pem) =
            create_self_signed_ca(KeyAlgorithm::EcP256, "CN=EC CA,O=Demo,C=CN", 365, None).unwrap();
        let leaf_key = generate_key(KeyAlgorithm::EcP256).unwrap();
        let csr = create_csr(&leaf_key, "CN=ec.example.com,O=Demo,C=CN").unwrap();
        let leaf_pem = issue(
            &ca_key,
            "CN=EC CA,O=Demo,C=CN",
            &csr,
            30,
            &LeafOptions::default(),
        )
        .unwrap();
        let meta = cert_metadata(&leaf_pem).unwrap();
        assert_eq!(meta.subject_cn.as_deref(), Some("ec.example.com"));

        let p12 = export_p12(&leaf_key, &leaf_pem, &[ca_pem], "changeit", "leaf").unwrap();
        assert!(!p12.is_empty());
    }

    #[test]
    fn issue_with_ca_cert_uses_cert_subject_and_validates_pair() {
        let (ca_key, ca_pem) =
            create_self_signed_ca(KeyAlgorithm::EcP256, "CN=API CA,O=Demo,C=CN", 365, Some(0))
                .unwrap();
        let leaf_key = generate_key(KeyAlgorithm::EcP256).unwrap();
        let csr = create_csr(&leaf_key, "CN=leaf.example.com,O=Demo,C=CN").unwrap();
        let cert = issue_with_ca_cert(&ca_key, &ca_pem, &csr, 30, &LeafOptions::default()).unwrap();
        let meta = cert_metadata(&cert).unwrap();
        assert!(meta.issuer_dn.contains("API CA"));
        assert!(key_matches_cert(&ca_key, &ca_pem).unwrap());

        let other_key = generate_key(KeyAlgorithm::EcP256).unwrap();
        assert!(!key_matches_cert(&other_key, &ca_pem).unwrap());
        assert!(
            issue_with_ca_cert(&other_key, &ca_pem, &csr, 30, &LeafOptions::default()).is_err()
        );

        assert!(csr_subject_matches_dn(&csr, "CN=leaf.example.com,O=Demo,C=CN").unwrap());
        assert!(!csr_subject_matches_dn(&csr, "CN=other.example.com,O=Demo,C=CN").unwrap());
    }

    #[test]
    fn key_usage_and_eku_names_roundtrip() {
        for kind in [
            x509::KeyUsageKind::DigitalSignature,
            x509::KeyUsageKind::KeyCertSign,
            x509::KeyUsageKind::CrlSign,
        ] {
            assert_eq!(x509::KeyUsageKind::from_name(kind.name()), Some(kind));
        }
        for kind in [x509::EkuKind::ServerAuth, x509::EkuKind::ClientAuth] {
            assert_eq!(x509::EkuKind::from_name(kind.name()), Some(kind));
        }
        assert!(x509::KeyUsageKind::from_name("Unknown").is_none());
        assert!(x509::EkuKind::from_name("Unknown").is_none());
    }

    #[test]
    fn key_pem_roundtrip_both_algorithms() {
        for alg in KeyAlgorithm::all() {
            let key = generate_key(alg).unwrap();
            let pem_text = key_to_pem(&key).unwrap();
            let imported = key_from_pem(&pem_text).unwrap();
            assert_eq!(imported.algorithm(), key.algorithm());
        }
    }
}
