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
    #[error("OpenSSL 调用失败：{0}")]
    OpenSsl(String),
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

/// 用系统 OpenSSL 打包 P12（AES-256-CBC + PBKDF2 + SHA-256 MAC），返回 DER 字节。
///
/// 需要 PATH 中可用 `openssl`（>= 1.1.1）。这是导出 P12 的**推荐路径**：
/// 生成的 P12 可被 OpenSSL 3/4、Java、macOS Keychain 等现代工具直接导入。
pub fn build_p12_openssl(
    key_pem: &str,
    cert_pem: &str,
    ca_pems: &[String],
    password: &str,
    alias: &str,
) -> Result<Vec<u8>, P12Error> {
    use std::process::Command;

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = {
        let name = format!("pki-p12-{}-{}", std::process::id(), stamp);
        let candidates = [
            std::env::temp_dir().join(&name),
            std::env::current_dir()
                .unwrap_or_else(|_| std::path::PathBuf::from("."))
                .join(format!(".{name}")),
        ];
        let mut chosen = None;
        for candidate in candidates {
            if std::fs::create_dir_all(&candidate).is_ok() {
                chosen = Some(candidate);
                break;
            }
        }
        chosen.ok_or_else(|| P12Error::OpenSsl("无法创建临时目录".to_owned()))?
    };

    let key_path = base.join("key.pem");
    let cert_path = base.join("cert.pem");
    let ca_path = base.join("ca.pem");
    let out_path = base.join("out.p12");
    let pw_path = base.join("pw.txt");

    let result = (|| -> Result<(), P12Error> {
        std::fs::write(&key_path, key_pem)
            .map_err(|e| P12Error::OpenSsl(format!("写入私钥失败：{e}")))?;
        std::fs::write(&cert_path, cert_pem)
            .map_err(|e| P12Error::OpenSsl(format!("写入证书失败：{e}")))?;
        std::fs::write(&pw_path, password)
            .map_err(|e| P12Error::OpenSsl(format!("写入口令失败：{e}")))?;

        let mut cmd = Command::new("openssl");
        cmd.args(["pkcs12", "-export"]).arg("-inkey").arg(&key_path);
        cmd.arg("-in").arg(&cert_path);
        if !ca_pems.is_empty() {
            std::fs::write(&ca_path, ca_pems.join("\n"))
                .map_err(|e| P12Error::OpenSsl(format!("写入 CA 链失败：{e}")))?;
            cmd.arg("-certfile").arg(&ca_path);
        }
        cmd.arg("-out")
            .arg(&out_path)
            .arg("-name")
            .arg(alias)
            .arg("-passout")
            .arg(format!("file:{}", pw_path.display()))
            .arg("-keypbe")
            .arg("AES-256-CBC")
            .arg("-certpbe")
            .arg("AES-256-CBC")
            .arg("-macalg")
            .arg("sha256");

        let output = cmd
            .output()
            .map_err(|e| P12Error::OpenSsl(format!("无法执行 openssl：{e}")))?;
        if !output.status.success() {
            return Err(P12Error::OpenSsl(format!(
                "openssl pkcs12 失败：{}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    })();

    let der = result.and_then(|_| {
        std::fs::read(&out_path).map_err(|e| P12Error::OpenSsl(format!("读取 P12 失败：{e}")))
    });
    let _ = std::fs::remove_dir_all(&base);
    der
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_p12_rsa_roundtrip() {
        let key = crate::utils::keys::generate_rsa(2048).unwrap();
        let cert_pem =
            crate::utils::x509::self_signed_ca_rsa(&key, "CN=P12 Test,O=Demo,C=CN", 30, Some(0))
                .unwrap();
        let der = build_p12_rsa(&key, &cert_pem, &[], "changeit", "p12").unwrap();
        assert!(!der.is_empty());
        assert!(::p12::PFX::parse(&der).is_ok());
    }

    #[test]
    fn openssl_p12_readable_by_openssl() {
        let key = crate::utils::keys::generate_rsa(2048).unwrap();
        let cert = crate::utils::x509::self_signed_ca_rsa(&key, "CN=OSS,O=Demo,C=CN", 30, Some(0))
            .unwrap();
        let key_pem = crate::utils::keys::rsa_private_to_pem(&key).unwrap();
        let der = build_p12_openssl(&key_pem, &cert, &[], "changeit", "p12").unwrap();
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
