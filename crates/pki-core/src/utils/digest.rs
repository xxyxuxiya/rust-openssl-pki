//! 摘要与 HMAC 工具。
//!
//! 对应参考实现的 `ShaUtil` / `HmacUtil`（仅保留证书签发所需部分）。
//! 输出均为原始字节；需要十六进制时使用 `*_hex` 辅助函数（大写，与 OpenSSL 一致）。

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// SHA-1 摘要（20 字节）。
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out.copy_from_slice(&Sha1::digest(data));
    out
}

/// SHA-256 摘要（32 字节）。
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(data));
    out
}

/// SHA-384 摘要（48 字节）。
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out.copy_from_slice(&Sha384::digest(data));
    out
}

/// SHA-512 摘要（64 字节）。
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&Sha512::digest(data));
    out
}

/// SHA-256 摘要的大写十六进制字符串（用于 `fingerprint_sha256` 字段）。
pub fn sha256_hex_upper(data: &[u8]) -> String {
    hex::encode_upper(sha256(data))
}

/// HMAC-SHA256（32 字节）。
///
/// HMAC 允许任意长度密钥，故 `new_from_slice` 不会失败。
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC 支持任意长度密钥");
    mac.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha_known_vectors() {
        // 空输入与 "abc" 的标准向量
        assert_eq!(
            hex::encode_upper(sha1(b"abc")),
            "A9993E364706816ABA3E25717850C26C9CD0D89D"
        );
        assert_eq!(
            hex::encode_upper(sha256(b"abc")),
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        );
        assert_eq!(
            sha256_hex_upper(b""),
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        );
        // 长度自检
        assert_eq!(sha384(b"x").len(), 48);
        assert_eq!(sha512(b"x").len(), 64);
    }

    #[test]
    fn hmac_sha256_rfc4231_case1() {
        // RFC 4231 Test Case 1
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            hex::encode_upper(mac),
            "B0344C61D8DB38535CA8AFCEAF0BF12B881DC200C9833DA726E9376C2E32CFF7"
        );
    }
}
