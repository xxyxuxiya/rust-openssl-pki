//! PEM 编解码（证书 / CSR / 私钥通用）。
//!
//! 对应参考实现的 `PemUtil` 的编解码部分；具体对象的编码/解析
//! （X.509、PKCS#8、PKCS#10 等）由各业务模块基于本模块完成。

/// 将 DER 字节按给定标签编码为 PEM 文本。
///
/// 例：`encode("CERTIFICATE", der)`。
pub fn encode(tag: &str, der: &[u8]) -> String {
    ::pem::encode(&::pem::Pem::new(tag, der))
}

/// 解析单段 PEM 文本，返回标签与内容。
pub fn decode(input: &str) -> Result<::pem::Pem, ::pem::PemError> {
    ::pem::parse(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let der = [0x30u8, 0x03, 0x02, 0x01, 0x01];
        let text = encode("CERTIFICATE", &der);
        assert!(text.contains("-----BEGIN CERTIFICATE-----"));
        assert!(text.contains("-----END CERTIFICATE-----"));

        let parsed = decode(&text).unwrap();
        assert_eq!(parsed.tag(), "CERTIFICATE");
        assert_eq!(parsed.contents(), der.as_slice());
    }

    #[test]
    fn decode_rejects_invalid() {
        assert!(decode("not a pem").is_err());
    }
}
