//! 高层 PKI 操作封装：供 `pki-admin` 使用，**不暴露**底层 `rsa`/`p256` 类型。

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

/// 本地持有的私钥（封装 RSA / EC）。
// RSA 私钥较大，但 LocalKey 实例极少、生命周期短，Box 化收益有限。
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum LocalKey {
    Rsa(rsa::PrivateKey),
    Ec(p256::SecretKey),
}

impl LocalKey {
    /// 算法标识。
    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Rsa(_) => "RSA",
            Self::Ec(_) => "EC",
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
    match key {
        LocalKey::Rsa(k) => keys::rsa_private_to_pem(k).map_err(|e| e.to_string()),
        LocalKey::Ec(k) => keys::ec_p256_to_pem(k).map_err(|e| e.to_string()),
    }
}

/// 私钥从 PKCS#8 PEM 导入（自动识别 RSA / EC）。
pub fn key_from_pem(pem_text: &str) -> Result<LocalKey, String> {
    if let Ok(k) = keys::rsa_private_from_pem(pem_text) {
        return Ok(LocalKey::Rsa(k));
    }
    keys::ec_p256_from_pem(pem_text)
        .map(LocalKey::Ec)
        .map_err(|e| e.to_string())
}

/// 用给定私钥生成自签 CA 证书。
pub fn self_signed(
    key: &LocalKey,
    dn: &str,
    days: u64,
    path_len: Option<u8>,
) -> Result<String, String> {
    match key {
        LocalKey::Rsa(k) => {
            x509::self_signed_ca_rsa(k, dn, days, path_len).map_err(|e| e.to_string())
        }
        LocalKey::Ec(k) => {
            x509::self_signed_ca_ec(k, dn, days, path_len).map_err(|e| e.to_string())
        }
    }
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
    match key {
        LocalKey::Rsa(k) => x509::generate_csr_rsa(k, dn).map_err(|e| e.to_string()),
        LocalKey::Ec(k) => x509::generate_csr_ec(k, dn).map_err(|e| e.to_string()),
    }
}

/// 用 CA 私钥为 CSR 签发叶子证书。
pub fn issue(
    ca_key: &LocalKey,
    ca_dn: &str,
    csr_pem: &str,
    days: u64,
    options: &LeafOptions,
) -> Result<String, String> {
    match ca_key {
        LocalKey::Rsa(k) => x509::issue_from_csr_rsa_with(k, ca_dn, csr_pem, days, options)
            .map_err(|e| e.to_string()),
        LocalKey::Ec(k) => x509::issue_from_csr_ec_with(k, ca_dn, csr_pem, days, options)
            .map_err(|e| e.to_string()),
    }
}

/// 导出 PKCS#12（DER 字节），口令由调用方外部传入。
pub fn export_p12(
    key: &LocalKey,
    cert_pem: &str,
    ca_pems: &[String],
    password: &str,
    alias: &str,
) -> Result<Vec<u8>, String> {
    use rsa::pkcs8::EncodePrivateKey;

    let key_der = match key {
        LocalKey::Rsa(k) => k.to_pkcs8_der().map_err(|e| e.to_string())?,
        LocalKey::Ec(k) => k.to_pkcs8_der().map_err(|e| e.to_string())?,
    };
    p12::build_p12_from_pkcs8(key_der.as_bytes(), cert_pem, ca_pems, password, alias)
        .map_err(|e| e.to_string())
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
    fn key_pem_roundtrip_both_algorithms() {
        for alg in KeyAlgorithm::all() {
            let key = generate_key(alg).unwrap();
            let pem_text = key_to_pem(&key).unwrap();
            let imported = key_from_pem(&pem_text).unwrap();
            assert_eq!(imported.algorithm(), key.algorithm());
        }
    }
}
