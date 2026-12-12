//! PKCS#12（P12）打包（OpenSSL 后端）。
//!
//! 口令由调用方（管理端界面）外部输入，不在此持久化。

use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private};
use openssl::stack::Stack;
use openssl::x509::X509;

/// P12 操作错误。
#[derive(Debug, thiserror::Error)]
pub enum P12Error {
    #[error("私钥 PKCS#8 编码失败：{0}")]
    KeyEncoding(String),
    #[error("证书 PEM 解析失败：{0}")]
    CertPem(String),
    #[error("P12 打包失败：{0}")]
    Build(String),
}

/// 由私钥、叶子证书与可选 CA 链打包 P12，返回 DER 字节。
pub fn build_p12(
    key: &PKey<Private>,
    cert_pem: &str,
    ca_pems: &[String],
    password: &str,
    alias: &str,
) -> Result<Vec<u8>, P12Error> {
    let cert = X509::from_pem(cert_pem.as_bytes()).map_err(|e| P12Error::CertPem(e.to_string()))?;

    let mut ca_stack = Stack::new().map_err(|e| P12Error::Build(e.to_string()))?;
    for ca in ca_pems {
        let parsed = X509::from_pem(ca.as_bytes()).map_err(|e| P12Error::CertPem(e.to_string()))?;
        ca_stack
            .push(parsed)
            .map_err(|e| P12Error::Build(e.to_string()))?;
    }

    let mut builder = Pkcs12::builder();
    builder.name(alias).pkey(key).cert(&cert);
    if !ca_pems.is_empty() {
        builder.ca(ca_stack);
    }
    let pfx = builder
        .build2(password)
        .map_err(|e| P12Error::Build(e.to_string()))?;
    pfx.to_der().map_err(|e| P12Error::Build(e.to_string()))
}

/// 由 PKCS#8 私钥 DER 打包 P12（RSA / EC 通用），返回 DER 字节。
pub fn build_p12_from_pkcs8(
    pkcs8_der: &[u8],
    cert_pem: &str,
    ca_pems: &[String],
    password: &str,
    alias: &str,
) -> Result<Vec<u8>, P12Error> {
    let key =
        PKey::private_key_from_der(pkcs8_der).map_err(|e| P12Error::KeyEncoding(e.to_string()))?;
    build_p12(&key, cert_pem, ca_pems, password, alias)
}

/// 打包 P12（RSA 私钥），返回 DER 字节。
pub fn build_p12_rsa(
    key: &PKey<Private>,
    cert_pem: &str,
    ca_pems: &[String],
    password: &str,
    alias: &str,
) -> Result<Vec<u8>, P12Error> {
    build_p12(key, cert_pem, ca_pems, password, alias)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::pkcs12::Pkcs12;

    #[test]
    fn build_p12_rsa_roundtrip() {
        let key = crate::utils::keys::generate_rsa(2048).unwrap();
        let cert_pem =
            crate::utils::x509::self_signed_ca_rsa(&key, "CN=P12 Test,O=Demo,C=CN", 30, Some(0))
                .unwrap();
        let der = build_p12_rsa(&key, &cert_pem, &[], "changeit", "p12").unwrap();
        assert!(!der.is_empty());

        let parsed = Pkcs12::from_der(&der).unwrap().parse2("changeit").unwrap();
        assert!(parsed.cert.is_some());
        assert!(parsed.pkey.is_some());
    }

    fn openssl_available() -> bool {
        std::process::Command::new("openssl")
            .arg("version")
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false)
    }

    #[test]
    fn openssl_p12_readable_by_openssl() {
        if !openssl_available() {
            eprintln!("skip: 未找到 openssl CLI");
            return;
        }
        let key = crate::utils::keys::generate_rsa(2048).unwrap();
        let cert = crate::utils::x509::self_signed_ca_rsa(&key, "CN=OSS,O=Demo,C=CN", 30, Some(0))
            .unwrap();
        let der = build_p12(&key, &cert, &[], "changeit", "p12").unwrap();
        assert!(!der.is_empty());

        let path = {
            let name = format!("pki-oss-{}.p12", std::process::id());
            let t = std::env::temp_dir().join(&name);
            match std::fs::write(&t, &der) {
                Ok(_) => t,
                Err(_) => {
                    let c = std::env::current_dir()
                        .unwrap_or_else(|_| std::path::PathBuf::from("."))
                        .join(format!(".{name}"));
                    std::fs::write(&c, &der).unwrap();
                    c
                }
            }
        };
        let out = std::process::Command::new("openssl")
            .arg("pkcs12")
            .arg("-in")
            .arg(&path)
            .arg("-info")
            .arg("-noout")
            .arg("-passin")
            .arg("pass:changeit")
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(
            out.status.success(),
            "openssl 应能读取导出的 P12：{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn build_p12_ec_roundtrip() {
        let key = crate::utils::keys::generate_ec_p256().unwrap();
        let cert_pem =
            crate::utils::x509::self_signed_ca_ec(&key, "CN=P12 EC,O=Demo,C=CN", 30, Some(0))
                .unwrap();
        let der = build_p12(&key, &cert_pem, &[], "changeit", "p12").unwrap();
        assert!(!der.is_empty());

        let parsed = Pkcs12::from_der(&der).unwrap().parse2("changeit").unwrap();
        assert!(parsed.pkey.is_some());
    }
}
