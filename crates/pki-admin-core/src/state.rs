//! 管理端内存状态与操作（CA / 密钥 / CSR / 签发 / P12）。

use std::net::IpAddr;

use pki_core::pki::{self, KeyAlgorithm, LocalKey};
use pki_core::template::{self, CertTemplate, CustomOidDef, TemplateInputs};
use pki_core::utils::x509::{self, CertMetadata, EkuKind, KeyUsageKind, LeafOptions};
use serde::{Deserialize, Serialize};

struct CaState {
    dn: String,
    key: LocalKey,
    cert_pem: String,
    meta: Option<CertMetadata>,
}

struct IssuedState {
    subject: String,
    serial: String,
    cert_pem: String,
    key: Option<LocalKey>,
    meta: Option<CertMetadata>,
}

/// 本地管理端状态（CA / 叶子私钥 / 已签发证书，均在内存）。
#[derive(Default)]
pub struct AdminState {
    ca: Option<CaState>,
    leaf_key: Option<LocalKey>,
    issued: Vec<IssuedState>,
}

impl Drop for AdminState {
    fn drop(&mut self) {
        // 显式按序释放私钥；OpenSSL 在释放 RSA/EC 私钥时会清理私有分量。
        // 显式 zeroize / 内存锁定留待 CA 持久化方案一并实现。
        self.ca = None;
        self.leaf_key = None;
        self.issued.clear();
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaInfo {
    pub dn: String,
    pub cert_pem: String,
    pub meta: Option<CertMetadata>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedInfo {
    pub subject: String,
    pub serial: String,
    pub cert_pem: String,
    pub has_key: bool,
    pub meta: Option<CertMetadata>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct P12Export {
    pub path: String,
    pub size: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyResult {
    pub csr_pem: String,
    pub issued: Option<IssuedInfo>,
    pub dn: String,
    pub validity_days: u64,
}

impl AdminState {
    pub fn ca_info(&self) -> Option<CaInfo> {
        self.ca.as_ref().map(|ca| CaInfo {
            dn: ca.dn.clone(),
            cert_pem: ca.cert_pem.clone(),
            meta: ca.meta.clone(),
        })
    }

    pub fn leaf_key_algorithm(&self) -> Option<String> {
        self.leaf_key.as_ref().map(|key| key.algorithm().to_owned())
    }

    pub fn issued_infos(&self) -> Vec<IssuedInfo> {
        self.issued.iter().map(issued_info).collect()
    }

    pub fn create_ca(
        &mut self,
        alg: KeyAlgorithm,
        dn: &str,
        days: u64,
        path_len: Option<u8>,
    ) -> Result<CaInfo, String> {
        let (key, cert_pem) = pki::create_self_signed_ca(alg, dn, days, path_len)?;
        let meta = pki::cert_metadata(&cert_pem).ok();
        let info = CaInfo {
            dn: dn.to_owned(),
            cert_pem: cert_pem.clone(),
            meta: meta.clone(),
        };
        self.ca = Some(CaState {
            dn: dn.to_owned(),
            key,
            cert_pem,
            meta,
        });
        Ok(info)
    }

    pub fn generate_key(&mut self, alg: KeyAlgorithm) -> Result<String, String> {
        let key = pki::generate_key(alg)?;
        let label = key.algorithm().to_owned();
        self.leaf_key = Some(key);
        Ok(label)
    }

    pub fn generate_csr(&self, dn: &str) -> Result<String, String> {
        let key = self
            .leaf_key
            .as_ref()
            .ok_or_else(|| "请先生成密钥".to_owned())?;
        pki::create_csr(key, dn)
    }

    pub fn issue(
        &mut self,
        csr_pem: &str,
        days: u64,
        options: &LeafOptions,
    ) -> Result<IssuedInfo, String> {
        let (ca_key, ca_dn) = self
            .ca
            .as_ref()
            .map(|ca| (ca.key.clone(), ca.dn.clone()))
            .ok_or_else(|| "请先在「CA 管理」创建 CA".to_owned())?;

        // 只有 CSR 公钥与当前叶子私钥匹配时才绑定私钥；
        // 外部 CSR 的私钥不在本进程内，避免导出错误密钥的 P12。
        let csr_info = x509::parse_csr(csr_pem).map_err(|e| e.to_string())?;
        let leaf_key = self
            .leaf_key
            .clone()
            .and_then(|key| match pki::public_key_der(&key) {
                Ok(der) if der == csr_info.spki_der => Some(key),
                _ => None,
            });
        let cert_pem = pki::issue(&ca_key, &ca_dn, csr_pem, days, options)?;
        Ok(self.store_issued(cert_pem, leaf_key))
    }

    pub fn apply_template(
        &mut self,
        template: &CertTemplate,
        inputs: &TemplateInputs,
        csr_only: bool,
    ) -> Result<ApplyResult, String> {
        let applied = template::apply(template, inputs).map_err(|e| e.to_string())?;
        let leaf_key = self
            .leaf_key
            .clone()
            .ok_or_else(|| "请先生成密钥（签发页上方）".to_owned())?;
        let csr_pem = pki::create_csr(&leaf_key, &applied.dn)?;

        if csr_only {
            return Ok(ApplyResult {
                csr_pem,
                issued: None,
                dn: applied.dn,
                validity_days: applied.validity_days,
            });
        }

        let (ca_key, ca_dn) = self
            .ca
            .as_ref()
            .map(|ca| (ca.key.clone(), ca.dn.clone()))
            .ok_or_else(|| "请先在「CA 管理」创建 CA".to_owned())?;
        let cert_pem = pki::issue(
            &ca_key,
            &ca_dn,
            &csr_pem,
            applied.validity_days,
            &applied.options,
        )?;
        let issued = self.store_issued(cert_pem, Some(leaf_key));
        Ok(ApplyResult {
            csr_pem,
            issued: Some(issued),
            dn: applied.dn,
            validity_days: applied.validity_days,
        })
    }

    pub fn export_p12(
        &self,
        serial: &str,
        password: &str,
        alias: &str,
        dir: &str,
    ) -> Result<P12Export, String> {
        if password.is_empty() {
            return Err("请输入 P12 密码".to_owned());
        }
        if alias.trim().is_empty()
            || alias.contains('/')
            || alias.contains('\\')
            || alias.contains("..")
        {
            return Err("P12 别名不能为空或包含路径字符".to_owned());
        }
        let cert = self
            .issued
            .iter()
            .find(|cert| cert.serial == serial)
            .ok_or_else(|| "未找到该证书".to_owned())?;
        let key = cert
            .key
            .as_ref()
            .ok_or_else(|| "该证书缺少私钥，无法导出 P12".to_owned())?;
        let ca_pems: Vec<String> = self.ca.iter().map(|ca| ca.cert_pem.clone()).collect();
        let der = pki::export_p12(key, &cert.cert_pem, &ca_pems, password, alias)?;
        std::fs::create_dir_all(dir).map_err(|e| format!("创建导出目录失败：{e}"))?;
        let path = std::path::Path::new(dir).join(format!("{alias}.p12"));
        std::fs::write(&path, &der).map_err(|e| format!("写文件失败：{e}"))?;
        Ok(P12Export {
            path: path.display().to_string(),
            size: der.len(),
        })
    }

    fn store_issued(&mut self, cert_pem: String, key: Option<LocalKey>) -> IssuedInfo {
        let meta = pki::cert_metadata(&cert_pem).ok();
        let subject = meta
            .as_ref()
            .and_then(|meta| meta.subject_cn.clone())
            .unwrap_or_else(|| "(unknown)".to_owned());
        let serial = meta
            .as_ref()
            .map(|meta| meta.serial_hex.clone())
            .unwrap_or_default();
        let info = IssuedInfo {
            subject: subject.clone(),
            serial: serial.clone(),
            cert_pem: cert_pem.clone(),
            has_key: key.is_some(),
            meta: meta.clone(),
        };
        self.issued.push(IssuedState {
            subject,
            serial,
            cert_pem,
            key,
            meta,
        });
        info
    }
}

fn issued_info(cert: &IssuedState) -> IssuedInfo {
    IssuedInfo {
        subject: cert.subject.clone(),
        serial: cert.serial.clone(),
        cert_pem: cert.cert_pem.clone(),
        has_key: cert.key.is_some(),
        meta: cert.meta.clone(),
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomOidDto {
    pub oid: String,
    pub value: String,
    pub critical: bool,
    pub variable: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateDto {
    pub name: String,
    pub fixed_dn: String,
    pub variable_dn: Vec<String>,
    pub validity_days: u64,
    pub variable_validity: bool,
    pub key_usage: Vec<String>,
    pub eku: Vec<String>,
    pub san_dns: Vec<String>,
    pub variable_san: bool,
    pub custom_oids: Vec<CustomOidDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateInputsDto {
    pub dn_values: Vec<String>,
    pub validity_days: Option<u64>,
    pub san_dns: Vec<String>,
    pub custom_oid_values: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeafOptionsDto {
    pub key_usage: Vec<String>,
    pub eku: Vec<String>,
    pub san_dns: Vec<String>,
    pub san_ips: Vec<String>,
}

impl TemplateDto {
    pub fn into_template(self) -> CertTemplate {
        CertTemplate {
            name: self.name,
            fixed_dn: self.fixed_dn,
            variable_dn: self.variable_dn,
            validity_days: self.validity_days,
            variable_validity: self.variable_validity,
            key_usage: self.key_usage,
            eku: self.eku,
            san_dns: self.san_dns,
            variable_san: self.variable_san,
            custom_oids: self
                .custom_oids
                .into_iter()
                .map(|oid| CustomOidDef {
                    oid: oid.oid,
                    value: oid.value,
                    critical: oid.critical,
                    variable: oid.variable,
                })
                .collect(),
        }
    }

    pub fn from_template(template: CertTemplate) -> Self {
        Self {
            name: template.name,
            fixed_dn: template.fixed_dn,
            variable_dn: template.variable_dn,
            validity_days: template.validity_days,
            variable_validity: template.variable_validity,
            key_usage: template.key_usage,
            eku: template.eku,
            san_dns: template.san_dns,
            variable_san: template.variable_san,
            custom_oids: template
                .custom_oids
                .into_iter()
                .map(|oid| CustomOidDto {
                    oid: oid.oid,
                    value: oid.value,
                    critical: oid.critical,
                    variable: oid.variable,
                })
                .collect(),
        }
    }
}

impl TemplateInputsDto {
    pub fn into_inputs(self) -> TemplateInputs {
        TemplateInputs {
            dn_values: self.dn_values,
            validity_days: self.validity_days,
            san_dns: self.san_dns,
            custom_oid_values: self.custom_oid_values,
        }
    }
}

impl LeafOptionsDto {
    pub fn into_leaf_options(self) -> Result<LeafOptions, String> {
        let key_usage = self
            .key_usage
            .iter()
            .map(|value| parse_key_usage(value))
            .collect::<Result<Vec<_>, _>>()?;
        let eku = self
            .eku
            .iter()
            .map(|value| parse_eku(value))
            .collect::<Result<Vec<_>, _>>()?;
        let san_dns = self
            .san_dns
            .into_iter()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .collect();
        let mut san_ips = Vec::new();
        for value in self.san_ips {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            san_ips.push(
                value
                    .parse::<IpAddr>()
                    .map_err(|_| format!("非法 SAN IP：{value}"))?,
            );
        }
        Ok(LeafOptions {
            key_usage,
            eku,
            san_dns,
            san_ips,
            custom_extensions: Vec::new(),
        })
    }
}

pub fn parse_alg(value: &str) -> Result<KeyAlgorithm, String> {
    match value {
        "Rsa2048" => Ok(KeyAlgorithm::Rsa2048),
        "Rsa3072" => Ok(KeyAlgorithm::Rsa3072),
        "EcP256" => Ok(KeyAlgorithm::EcP256),
        other => Err(format!("未知密钥算法：{other}")),
    }
}

fn parse_key_usage(value: &str) -> Result<KeyUsageKind, String> {
    Ok(match value {
        "DigitalSignature" => KeyUsageKind::DigitalSignature,
        "NonRepudiation" => KeyUsageKind::NonRepudiation,
        "KeyEncipherment" => KeyUsageKind::KeyEncipherment,
        "DataEncipherment" => KeyUsageKind::DataEncipherment,
        "KeyAgreement" => KeyUsageKind::KeyAgreement,
        "KeyCertSign" => KeyUsageKind::KeyCertSign,
        "CrlSign" => KeyUsageKind::CrlSign,
        other => return Err(format!("未知 KeyUsage：{other}")),
    })
}

fn parse_eku(value: &str) -> Result<EkuKind, String> {
    Ok(match value {
        "ServerAuth" => EkuKind::ServerAuth,
        "ClientAuth" => EkuKind::ClientAuth,
        "CodeSigning" => EkuKind::CodeSigning,
        "EmailProtection" => EkuKind::EmailProtection,
        "TimeStamping" => EkuKind::TimeStamping,
        "OcspSigning" => EkuKind::OcspSigning,
        other => return Err(format!("未知 EKU：{other}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreign_csr_does_not_bind_leaf_key() {
        let mut state = AdminState::default();
        state
            .create_ca(
                KeyAlgorithm::EcP256,
                "CN=Admin Core CA,O=Demo,C=CN",
                30,
                Some(0),
            )
            .unwrap();
        state.generate_key(KeyAlgorithm::EcP256).unwrap();
        let csr = state
            .generate_csr("CN=own.example.com,O=Demo,C=CN")
            .unwrap();
        let own = state.issue(&csr, 30, &LeafOptions::default()).unwrap();
        assert!(own.has_key);

        let dir = std::env::temp_dir().join(format!("pki-admin-core-{}", std::process::id()));
        let exported = state
            .export_p12(&own.serial, "changeit", "own", &dir.to_string_lossy())
            .unwrap();
        assert!(exported.size > 0);
        std::fs::remove_dir_all(&dir).ok();

        state.generate_key(KeyAlgorithm::EcP256).unwrap();
        let foreign = state.issue(&csr, 30, &LeafOptions::default()).unwrap();
        assert!(!foreign.has_key);
        let error = state
            .export_p12(&foreign.serial, "changeit", "foreign", ".")
            .unwrap_err();
        assert!(error.contains("缺少私钥"));
    }
}
