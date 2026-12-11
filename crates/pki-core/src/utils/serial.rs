//! 证书序列号格式化。
//!
//! 与 OpenSSL / Java 参考实现保持一致：输出**大写**十六进制。
//! 字节数组编码天然为偶数长度（每字节两位）；对字符串输入，
//! 奇数长度时前补 `0`，避免跨系统比对时因前导 0 被省略而不一致。

/// 将序列号字节（大端）编码为大写十六进制字符串。
pub fn to_hex(serial: &[u8]) -> String {
    hex::encode_upper(serial)
}

/// 解析十六进制字符串为字节。
///
/// 容错规则：
/// - 允许可选前缀 `0x`/`0X`；
/// - 忽略大小写；
/// - 奇数长度时前补 `0`（即 `"AFF"` 等价于 `"0AFF"`）。
pub fn from_hex(input: &str) -> Result<Vec<u8>, SerialError> {
    let trimmed = input.trim();
    let without_prefix = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    if without_prefix.is_empty() {
        return Err(SerialError::Empty);
    }
    if !without_prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SerialError::InvalidHex);
    }

    let normalized = if without_prefix.len() % 2 == 1 {
        format!("0{without_prefix}")
    } else {
        without_prefix.to_string()
    };

    hex::decode(&normalized).map_err(|_| SerialError::InvalidHex)
}

/// 序列号解析错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SerialError {
    /// 输入为空。
    #[error("序列号不能为空")]
    Empty,
    /// 含非十六进制字符。
    #[error("序列号包含非法十六进制字符")]
    InvalidHex,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_hex_is_uppercase_and_padded() {
        assert_eq!(to_hex(&[0x0a, 0xff]), "0AFF");
        assert_eq!(to_hex(&[0x00, 0x01]), "0001");
        assert_eq!(to_hex(&[]), "");
    }

    #[test]
    fn from_hex_pads_odd_length() {
        assert_eq!(from_hex("AFF").unwrap(), vec![0x0a, 0xff]);
        assert_eq!(from_hex("0AFF").unwrap(), vec![0x0a, 0xff]);
        assert_eq!(from_hex(" 0x0aff ").unwrap(), vec![0x0a, 0xff]);
    }

    #[test]
    fn from_hex_rejects_invalid() {
        assert_eq!(from_hex(""), Err(SerialError::Empty));
        assert_eq!(from_hex("   "), Err(SerialError::Empty));
        assert_eq!(from_hex("ZZ"), Err(SerialError::InvalidHex));
        assert_eq!(from_hex("0x"), Err(SerialError::Empty));
    }

    #[test]
    fn roundtrip() {
        let bytes = vec![0x00, 0x12, 0xab, 0xcd];
        let text = to_hex(&bytes);
        assert_eq!(text, "0012ABCD");
        assert_eq!(from_hex(&text).unwrap(), bytes);
    }
}
