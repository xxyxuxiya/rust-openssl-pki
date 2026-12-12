//! PKCS#12（P12）打包（纯 Rust，基于 `p12` crate）。
//!
//! 口令由调用方（管理端界面）外部输入，不在此持久化。

use crate::utils::pem;

/// P12 操作错误。
#[derive(Debug, thiserror::Error)]
pub enum P12Error {
    #[error("私钥 PKCS#8 编码失败：{0}")]
    KeyEncoding(String),
    #[error("证书 PEM 解析失败：{0}")]
    CertPem(String),
    #[error("P12 打包失败（参数或加密错误）")]
    Build,
}

/// 由 PKCS#8 私钥 DER 打包 P12（RSA / EC 通用），返回 DER 字节。
pub fn build_p12_from_pkcs8(
    pkcs8_der: &[u8],
    cert_pem: &str,
    ca_pems: &[String],
    password: &str,
    alias: &str,
) -> Result<Vec<u8>, P12Error> {
    let cert = pem::decode(cert_pem).map_err(|e| P12Error::CertPem(e.to_string()))?;

    let mut ca_ders: Vec<Vec<u8>> = Vec::new();
    for ca in ca_pems {
        let parsed = pem::decode(ca).map_err(|e| P12Error::CertPem(e.to_string()))?;
        ca_ders.push(parsed.contents().to_vec());
    }
    let ca_refs: Vec<&[u8]> = ca_ders.iter().map(Vec::as_slice).collect();

    let pfx = if ca_refs.is_empty() {
        ::p12::PFX::new(cert.contents(), pkcs8_der, None, password, alias)
    } else {
        ::p12::PFX::new_with_cas(cert.contents(), pkcs8_der, &ca_refs, password, alias)
    }
    .ok_or(P12Error::Build)?;

    Ok(pfx.to_der())
}

/// 打包 P12（RSA 私钥），返回 DER 字节。
pub fn build_p12_rsa(
    key: &rsa::PrivateKey,
    cert_pem: &str,
    ca_pems: &[String],
    password: &str,
    alias: &str,
) -> Result<Vec<u8>, P12Error> {
    use rsa::pkcs8::EncodePrivateKey;

    let key_der = key
        .to_pkcs8_der()
        .map_err(|e| P12Error::KeyEncoding(e.to_string()))?;
    build_p12_from_pkcs8(key_der.as_bytes(), cert_pem, ca_pems, password, alias)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_p12_rsa_roundtrip() {
        let key = crate::utils::keys::generate_rsa(1024).unwrap();
        let cert_pem =
            crate::utils::x509::self_signed_ca_rsa(&key, "CN=P12 Test,O=Demo,C=CN", 30, Some(0))
                .unwrap();
        let der = build_p12_rsa(&key, &cert_pem, &[], "changeit", "p12").unwrap();
        assert!(!der.is_empty());
        assert!(::p12::PFX::parse(&der).is_ok());
    }

    #[test]
    fn build_p12_ec_roundtrip() {
        use p256::pkcs8::EncodePrivateKey;
        let key = crate::utils::keys::generate_ec_p256().unwrap();
        let cert_pem =
            crate::utils::x509::self_signed_ca_ec(&key, "CN=P12 EC,O=Demo,C=CN", 30, Some(0))
                .unwrap();
        let key_der = key.to_pkcs8_der().unwrap();
        let der =
            build_p12_from_pkcs8(key_der.as_bytes(), &cert_pem, &[], "changeit", "p12").unwrap();
        assert!(!der.is_empty());
        assert!(::p12::PFX::parse(&der).is_ok());
    }
}
