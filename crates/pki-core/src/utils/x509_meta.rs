//! 证书元数据与扩展解析（x509-parser 只读解析）。

use super::x509::X509Error;

/// 证书元数据（对齐 `certificate` 表字段，便于入库与展示）。
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertMetadata {
    pub version: u8,
    pub serial_hex: String,
    pub subject_dn: String,
    pub issuer_dn: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub subject_cn: Option<String>,
    pub subject_o: Option<String>,
    pub subject_ou: Option<String>,
    pub subject_c: Option<String>,
    pub subject_email: Option<String>,
    pub public_key_algorithm: Option<String>,
    pub signature_algorithm: Option<String>,
    pub is_ca: bool,
    pub path_len: Option<u32>,
    pub fingerprint_sha256: String,
    pub key_usage: Vec<String>,
    pub extended_key_usage: Vec<String>,
    pub subject_alt_names: Vec<String>,
    pub ski: Option<String>,
    pub aki: Option<String>,
    pub ocsp_urls: Vec<String>,
    pub ca_issuer_urls: Vec<String>,
    pub crl_urls: Vec<String>,
    pub custom_extensions: Vec<CertExtensionInfo>,
    pub signature_hex: String,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertExtensionInfo {
    pub oid: String,
    pub critical: bool,
    pub value_hex: String,
}

fn general_name_text(name: &x509_parser::extensions::GeneralName<'_>) -> String {
    use x509_parser::extensions::GeneralName;
    match name {
        GeneralName::DNSName(value) => format!("DNS:{value}"),
        GeneralName::RFC822Name(value) => format!("email:{value}"),
        GeneralName::URI(value) => format!("URI:{value}"),
        GeneralName::IPAddress(bytes) => {
            let ip = match bytes.len() {
                4 => std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
                16 => {
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(bytes);
                    std::net::Ipv6Addr::from(raw).to_string()
                }
                _ => hex::encode_upper(bytes),
            };
            format!("IP:{ip}")
        }
        GeneralName::DirectoryName(name) => format!("DirName:{name}"),
        GeneralName::RegisteredID(oid) => format!("RID:{}", oid.to_id_string()),
        other => format!("{other:?}"),
    }
}

#[derive(Default)]
struct ParsedExtensions {
    key_usage: Vec<String>,
    extended_key_usage: Vec<String>,
    subject_alt_names: Vec<String>,
    ski: Option<String>,
    aki: Option<String>,
    ocsp_urls: Vec<String>,
    ca_issuer_urls: Vec<String>,
    crl_urls: Vec<String>,
    custom_extensions: Vec<CertExtensionInfo>,
}

impl ParsedExtensions {
    fn apply(&mut self, ext: &x509_parser::extensions::X509Extension<'_>) {
        use x509_parser::extensions::ParsedExtension;
        match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(_) => {}
            ParsedExtension::KeyUsage(ku) => self.push_key_usage(ku),
            ParsedExtension::ExtendedKeyUsage(eku) => self.push_eku(eku),
            ParsedExtension::SubjectKeyIdentifier(kid) => {
                self.ski = Some(hex::encode_upper(kid.0));
            }
            ParsedExtension::AuthorityKeyIdentifier(aki_ext) => {
                self.aki = aki_ext
                    .key_identifier
                    .as_ref()
                    .map(|kid| hex::encode_upper(kid.0));
            }
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    self.subject_alt_names.push(general_name_text(name));
                }
            }
            ParsedExtension::AuthorityInfoAccess(aia) => self.push_aia(aia),
            ParsedExtension::CRLDistributionPoints(points) => self.push_crl(points),
            _ => self.custom_extensions.push(CertExtensionInfo {
                oid: ext.oid.to_id_string(),
                critical: ext.critical,
                value_hex: hex::encode_upper(ext.value),
            }),
        }
    }

    fn push_key_usage(&mut self, ku: &x509_parser::extensions::KeyUsage) {
        for (flag, name) in [
            (ku.digital_signature(), "DigitalSignature"),
            (ku.non_repudiation(), "NonRepudiation"),
            (ku.key_encipherment(), "KeyEncipherment"),
            (ku.data_encipherment(), "DataEncipherment"),
            (ku.key_agreement(), "KeyAgreement"),
            (ku.key_cert_sign(), "KeyCertSign"),
            (ku.crl_sign(), "CrlSign"),
            (ku.encipher_only(), "EncipherOnly"),
            (ku.decipher_only(), "DecipherOnly"),
        ] {
            if flag {
                self.key_usage.push(name.to_owned());
            }
        }
    }

    fn push_eku(&mut self, eku: &x509_parser::extensions::ExtendedKeyUsage<'_>) {
        for (enabled, name) in [
            (eku.any, "AnyExtendedKeyUsage"),
            (eku.server_auth, "ServerAuth"),
            (eku.client_auth, "ClientAuth"),
            (eku.code_signing, "CodeSigning"),
            (eku.email_protection, "EmailProtection"),
            (eku.time_stamping, "TimeStamping"),
            (eku.ocsp_signing, "OcspSigning"),
        ] {
            if enabled {
                self.extended_key_usage.push(name.to_owned());
            }
        }
        for oid in &eku.other {
            self.extended_key_usage.push(oid.to_id_string());
        }
    }

    fn push_aia(&mut self, aia: &x509_parser::extensions::AuthorityInfoAccess<'_>) {
        use x509_parser::extensions::GeneralName;
        for desc in aia.iter() {
            let location = match &desc.access_location {
                GeneralName::URI(uri) => uri.to_string(),
                other => format!("{other:?}"),
            };
            match desc.access_method.to_id_string().as_str() {
                "1.3.6.1.5.5.7.48.1" => self.ocsp_urls.push(location),
                "1.3.6.1.5.5.7.48.2" => self.ca_issuer_urls.push(location),
                _ => {}
            }
        }
    }

    fn push_crl(&mut self, points: &x509_parser::extensions::CRLDistributionPoints<'_>) {
        use x509_parser::extensions::{DistributionPointName, GeneralName};
        for point in points.iter() {
            if let Some(DistributionPointName::FullName(names)) = &point.distribution_point {
                for name in names {
                    if let GeneralName::URI(uri) = name {
                        self.crl_urls.push(uri.to_string());
                    }
                }
            }
        }
    }
}

fn parse_extensions(cert: &x509_parser::certificate::X509Certificate<'_>) -> ParsedExtensions {
    let mut parsed = ParsedExtensions::default();
    for ext in cert.extensions() {
        parsed.apply(ext);
    }
    parsed
}

/// 解析证书 DER，提取元数据。
pub fn parse_cert_metadata(der: &[u8]) -> Result<CertMetadata, X509Error> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|e| X509Error::Parse(e.to_string()))?;

    let subject = cert.subject();
    let bc = cert.basic_constraints().ok().flatten();
    let is_ca = bc.as_ref().map(|b| b.value.ca).unwrap_or(false);
    let path_len = bc.as_ref().and_then(|b| b.value.path_len_constraint);
    let ext = parse_extensions(&cert);

    let meta = CertMetadata {
        version: cert.version().0 as u8 + 1,
        serial_hex: crate::utils::serial::to_hex(cert.raw_serial()),
        subject_dn: subject.to_string(),
        issuer_dn: cert.issuer().to_string(),
        not_before_unix: cert.validity().not_before.to_datetime().unix_timestamp(),
        not_after_unix: cert.validity().not_after.to_datetime().unix_timestamp(),
        subject_cn: subject
            .iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(str::to_owned),
        subject_o: subject
            .iter_organization()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(str::to_owned),
        subject_ou: subject
            .iter_organizational_unit()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(str::to_owned),
        subject_c: subject
            .iter_country()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(str::to_owned),
        subject_email: subject
            .iter_email()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(str::to_owned),
        public_key_algorithm: Some(cert.public_key().algorithm.algorithm.to_id_string()),
        signature_algorithm: Some(cert.signature_algorithm.algorithm.to_id_string()),
        is_ca,
        path_len,
        fingerprint_sha256: crate::utils::digest::sha256_hex_upper(der),
        key_usage: ext.key_usage,
        extended_key_usage: ext.extended_key_usage,
        subject_alt_names: ext.subject_alt_names,
        ski: ext.ski,
        aki: ext.aki,
        ocsp_urls: ext.ocsp_urls,
        ca_issuer_urls: ext.ca_issuer_urls,
        crl_urls: ext.crl_urls,
        custom_extensions: ext.custom_extensions,
        signature_hex: hex::encode_upper(&cert.signature_value.data),
    };

    Ok(meta)
}
