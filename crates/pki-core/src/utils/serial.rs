//! 证书序列号格式化。
//!
//! 与 OpenSSL / Java 参考实现保持一致：输出**大写**十六进制。

/// 将序列号字节（大端）编码为大写十六进制字符串。
pub fn to_hex(serial: &[u8]) -> String {
    hex::encode_upper(serial)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_hex_is_uppercase() {
        assert_eq!(to_hex(&[0x0a, 0xff]), "0AFF");
        assert_eq!(to_hex(&[0x00, 0x01]), "0001");
        assert_eq!(to_hex(&[]), "");
    }
}
