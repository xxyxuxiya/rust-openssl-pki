//! 非对称密钥工具（RSA）。
//!
//! 对应参考实现 `RsaUtil` / `EccUtil` 中与证书签发相关的部分：
//! 密钥生成与 PKCS#8 PEM 编解码。签名/验签在证书签发模块中按需组合。

use p256::elliptic_curve::Generate;
use rand::rngs::SysRng;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::PrivateKey;

/// 密钥操作错误。
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// 密钥生成失败。
    #[error("RSA 密钥生成失败：{0}")]
    Generation(String),
    /// PEM 编码 / 解析失败。
    #[error("密钥 PEM 编码/解析失败：{0}")]
    Codec(String),
}

/// 生成 RSA 私钥。
///
/// `bit_size` 不得小于 1024（与参考实现一致；生产建议 2048 及以上）。
pub fn generate_rsa(bit_size: usize) -> Result<PrivateKey, KeyError> {
    if bit_size < 1024 {
        return Err(KeyError::Generation("RSA 密钥长度不能小于 1024 bit".into()));
    }
    let mut rng = SysRng;
    PrivateKey::new(&mut rng, bit_size).map_err(|e| KeyError::Generation(e.to_string()))
}

/// 将 RSA 私钥编码为 **未加密** 的 PKCS#8 PEM。
///
/// 需要口令保护时由调用层（签发模块）再用 AES-256-GCM 封装，不要把私钥明文入库。
pub fn rsa_private_to_pem(key: &PrivateKey) -> Result<String, KeyError> {
    key.to_pkcs8_pem(LineEnding::LF)
        .map(|s| s.to_string())
        .map_err(|e| KeyError::Codec(e.to_string()))
}

/// 从 PKCS#8 PEM 解析 RSA 私钥。
pub fn rsa_private_from_pem(pem: &str) -> Result<PrivateKey, KeyError> {
    PrivateKey::from_pkcs8_pem(pem).map_err(|e| KeyError::Codec(e.to_string()))
}

/// 生成 P-256（secp256r1）EC 私钥。
pub fn generate_ec_p256() -> Result<p256::SecretKey, KeyError> {
    let mut rng = rand::rng();
    Ok(p256::SecretKey::generate_from_rng(&mut rng))
}

/// 将 P-256 私钥编码为 **未加密** 的 PKCS#8 PEM。
pub fn ec_p256_to_pem(key: &p256::SecretKey) -> Result<String, KeyError> {
    key.to_pkcs8_pem(LineEnding::LF)
        .map(|s| s.to_string())
        .map_err(|e| KeyError::Codec(e.to_string()))
}

/// 从 PKCS#8 PEM 解析 P-256 私钥。
pub fn ec_p256_from_pem(pem: &str) -> Result<p256::SecretKey, KeyError> {
    p256::SecretKey::from_pkcs8_pem(pem).map_err(|e| KeyError::Codec(e.to_string()))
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
        assert_eq!(ec_p256_to_pem(&parsed).unwrap(), pem);
    }

    #[test]
    fn rsa_pem_roundtrip() {
        // 1024 bit 仅用于测试速度；生产应 >= 2048。
        let key = generate_rsa(1024).unwrap();
        let pem = rsa_private_to_pem(&key).unwrap();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert!(pem.contains("-----END PRIVATE KEY-----"));

        let parsed = rsa_private_from_pem(&pem).unwrap();
        // 往返编码应完全一致
        assert_eq!(rsa_private_to_pem(&parsed).unwrap(), pem);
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
