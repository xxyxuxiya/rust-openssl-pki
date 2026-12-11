//! AES-256-GCM 认证加密。
//!
//! 用于私钥落库保护，对齐数据库 `key_protection` 默认值 `AES-256-GCM`：
//! 密钥 32 字节、nonce 12 字节（每次加密随机生成）、密文自带 16 字节认证标签。
//!
//! nonce 不包含在密文中，调用方需与密文一同保存（对应 `key_iv` 列）。

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::{rngs::SysRng, TryRng};

/// AES-256 密钥长度（字节）。
pub const KEY_LEN: usize = 32;
/// GCM nonce 长度（字节）。
pub const NONCE_LEN: usize = 12;

/// AEAD 加解密错误。
#[derive(Debug, thiserror::Error)]
pub enum AeadError {
    /// 密钥长度不是 32 字节。
    #[error("AES-256-GCM 密钥必须为 32 字节")]
    InvalidKey,
    /// nonce 长度不是 12 字节。
    #[error("AES-GCM nonce 必须为 12 字节")]
    InvalidNonce,
    /// 认证失败（密钥不匹配或密文被篡改）。
    #[error("AES-GCM 加解密失败（密钥不匹配或密文被篡改）")]
    Failure,
    /// 系统随机数不可用。
    #[error("系统随机数不可用")]
    Rng,
}

/// 加密结果：随机 nonce + 密文（含认证标签）。
#[derive(Debug, Clone)]
pub struct SealedBox {
    /// 随机 nonce（12 字节）。
    pub nonce: [u8; NONCE_LEN],
    /// 密文（含 16 字节认证标签）。
    pub ciphertext: Vec<u8>,
}

/// 使用 AES-256-GCM 加密，随机生成 nonce。
pub fn seal(key: &[u8], plaintext: &[u8]) -> Result<SealedBox, AeadError> {
    if key.len() != KEY_LEN {
        return Err(AeadError::InvalidKey);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| AeadError::InvalidKey)?;
    let mut nonce = [0u8; NONCE_LEN];
    let mut rng = SysRng;
    rng.try_fill_bytes(&mut nonce).map_err(|_| AeadError::Rng)?;
    let nonce_ref = Nonce::try_from(nonce.as_slice()).map_err(|_| AeadError::InvalidNonce)?;
    let ciphertext = cipher
        .encrypt(&nonce_ref, plaintext)
        .map_err(|_| AeadError::Failure)?;
    Ok(SealedBox { nonce, ciphertext })
}

/// 使用 AES-256-GCM 解密，`nonce` 必须与加密时一致。
pub fn open(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, AeadError> {
    if key.len() != KEY_LEN {
        return Err(AeadError::InvalidKey);
    }
    if nonce.len() != NONCE_LEN {
        return Err(AeadError::InvalidNonce);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| AeadError::InvalidKey)?;
    let nonce_ref = Nonce::try_from(nonce).map_err(|_| AeadError::InvalidNonce)?;
    cipher
        .decrypt(&nonce_ref, ciphertext)
        .map_err(|_| AeadError::Failure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let key = [7u8; KEY_LEN];
        let message = b"-----BEGIN PRIVATE KEY----- ...";
        let sealed = seal(&key, message).unwrap();
        assert_eq!(sealed.nonce.len(), NONCE_LEN);
        assert_ne!(sealed.ciphertext.as_slice(), message);

        let opened = open(&key, &sealed.nonce, &sealed.ciphertext).unwrap();
        assert_eq!(opened, message);
    }

    #[test]
    fn random_nonce_differs_each_time() {
        let key = [1u8; KEY_LEN];
        let a = seal(&key, b"same").unwrap();
        let b = seal(&key, b"same").unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn tampering_detected() {
        let key = [2u8; KEY_LEN];
        let sealed = seal(&key, b"secret").unwrap();
        let mut broken = sealed.ciphertext.clone();
        broken[0] ^= 0xff;
        assert!(matches!(
            open(&key, &sealed.nonce, &broken),
            Err(AeadError::Failure)
        ));

        let wrong_key = [3u8; KEY_LEN];
        assert!(matches!(
            open(&wrong_key, &sealed.nonce, &sealed.ciphertext),
            Err(AeadError::Failure)
        ));
    }

    #[test]
    fn validates_lengths() {
        assert!(matches!(seal(&[0u8; 16], b"x"), Err(AeadError::InvalidKey)));
        assert!(matches!(
            open(&[0u8; KEY_LEN], &[0u8; 8], b"x"),
            Err(AeadError::InvalidNonce)
        ));
    }
}
