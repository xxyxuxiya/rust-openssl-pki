//! 非对称密钥工具（OpenSSL 后端）。
//!
//! 密钥生成与 PKCS#8 PEM 编解码统一交给 OpenSSL；调用方只接触 `PKey<Private>`。

use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::rsa::Rsa;

/// 密钥操作错误。
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// 密钥生成失败。
    #[error("密钥生成失败：{0}")]
    Generation(String),
    /// PEM 编码 / 解析失败。
    #[error("密钥 PEM 编码/解析失败：{0}")]
    Codec(String),
}

/// 生成 RSA 私钥。
///
/// `bit_size` 不得小于 2048。
pub fn generate_rsa(bit_size: usize) -> Result<PKey<Private>, KeyError> {
    if bit_size < 2048 {
        return Err(KeyError::Generation("RSA 密钥长度不能小于 2048 bit".into()));
    }
    let rsa = Rsa::generate(bit_size as u32).map_err(|e| KeyError::Generation(e.to_string()))?;
    PKey::from_rsa(rsa).map_err(|e| KeyError::Generation(e.to_string()))
}

/// 将私钥编码为 **未加密** 的 PKCS#8 PEM。
///
/// 需要口令保护时由调用层（签发模块）再用 AES-256-GCM 封装，不要把私钥明文入库。
pub fn rsa_private_to_pem(key: &PKey<Private>) -> Result<String, KeyError> {
    key.private_key_to_pem_pkcs8()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .map_err(|e| KeyError::Codec(e.to_string()))
}

/// 从 PKCS#8 PEM 解析 RSA 私钥。
pub fn rsa_private_from_pem(pem: &str) -> Result<PKey<Private>, KeyError> {
    let key =
        PKey::private_key_from_pem(pem.as_bytes()).map_err(|e| KeyError::Codec(e.to_string()))?;
    if key.id() != Id::RSA {
        return Err(KeyError::Codec("不是 RSA 私钥".to_owned()));
    }
    Ok(key)
}

/// 生成 P-256（secp256r1）EC 私钥。
pub fn generate_ec_p256() -> Result<PKey<Private>, KeyError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| KeyError::Generation(e.to_string()))?;
    let key = EcKey::generate(&group).map_err(|e| KeyError::Generation(e.to_string()))?;
    PKey::from_ec_key(key).map_err(|e| KeyError::Generation(e.to_string()))
}

/// 将 P-256 私钥编码为 **未加密** 的 PKCS#8 PEM。
pub fn ec_p256_to_pem(key: &PKey<Private>) -> Result<String, KeyError> {
    key.private_key_to_pem_pkcs8()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .map_err(|e| KeyError::Codec(e.to_string()))
}

/// 从 PKCS#8 PEM 解析 P-256 私钥。
pub fn ec_p256_from_pem(pem: &str) -> Result<PKey<Private>, KeyError> {
    let key =
        PKey::private_key_from_pem(pem.as_bytes()).map_err(|e| KeyError::Codec(e.to_string()))?;
    if key.id() != Id::EC {
        return Err(KeyError::Codec("不是 EC 私钥".to_owned()));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ec_p256_pem_roundtrip() {
        let key = generate_ec_p256().unwrap();
        let pem = ec_p256_to_pem(&key).unwrap();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        let parsed = ec_p256_from_pem(&pem).unwrap();
        assert_eq!(parsed.id(), Id::EC);
    }

    #[test]
    fn rsa_pem_roundtrip() {
        let key = generate_rsa(2048).unwrap();
        let pem = rsa_private_to_pem(&key).unwrap();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert!(pem.contains("-----END PRIVATE KEY-----"));

        let parsed = rsa_private_from_pem(&pem).unwrap();
        assert_eq!(parsed.id(), Id::RSA);
    }

    #[test]
    fn rejects_too_small_key() {
        assert!(matches!(generate_rsa(512), Err(KeyError::Generation(_))));
    }

    #[test]
    fn rejects_invalid_pem() {
        assert!(matches!(
            rsa_private_from_pem("not a private key"),
            Err(KeyError::Codec(_))
        ));
    }
}
