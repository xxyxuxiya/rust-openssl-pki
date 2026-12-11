//! 密钥派生函数（KDF）工具。
//!
//! 对应参考实现的 `KdfUtil`：HKDF（RFC 5869）与 PBKDF2（RFC 8018），均基于 HMAC-SHA256。

use hkdf::Hkdf;
use sha2::Sha256;

/// KDF 错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KdfError {
    /// 输出长度为 0。
    #[error("输出长度必须大于 0")]
    ZeroOutputLength,
    /// HKDF 协商长度超出 RFC 允许上限（255 * HashLen）。
    #[error("HKDF 输出长度超出上限")]
    HkdfLength,
}

/// HKDF-SHA256 派生（RFC 5869）。
///
/// `salt` 传 `None` 时按 RFC 使用全零盐；`info` 无上下文时传空切片。
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    output_length: usize,
) -> Result<Vec<u8>, KdfError> {
    if output_length == 0 {
        return Err(KdfError::ZeroOutputLength);
    }
    let hkdf = Hkdf::<Sha256>::new(salt, ikm);
    let mut okm = vec![0u8; output_length];
    hkdf.expand(info, &mut okm)
        .map_err(|_| KdfError::HkdfLength)?;
    Ok(okm)
}

/// PBKDF2-HMAC-SHA256 派生（RFC 8018）。
pub fn pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output_length: usize,
) -> Result<Vec<u8>, KdfError> {
    if output_length == 0 {
        return Err(KdfError::ZeroOutputLength);
    }
    let mut out = vec![0u8; output_length];
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_rfc5869_case1() {
        // RFC 5869 Test Case 1（无盐）
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let okm = hkdf_sha256(&ikm, Some(&salt), &info, 42).unwrap();
        assert_eq!(
            hex::encode_upper(&okm),
            "3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C5DB02D56ECC4C5BF34007208D5B887185865"
        );
    }

    #[test]
    fn pbkdf2_rfc_vector() {
        // PBKDF2-HMAC-SHA256(password, salt, 1, 32)
        let out = pbkdf2_sha256(b"password", b"salt", 1, 32).unwrap();
        assert_eq!(
            hex::encode_upper(&out),
            "120FB6CFFCF8B32C43E7225256C4F837A86548C92CCC35480805987CB70BE17B"
        );
    }

    #[test]
    fn rejects_zero_length() {
        assert_eq!(
            hkdf_sha256(b"ikm", None, b"", 0),
            Err(KdfError::ZeroOutputLength)
        );
        assert_eq!(
            pbkdf2_sha256(b"pw", b"salt", 1, 0),
            Err(KdfError::ZeroOutputLength)
        );
    }
}
