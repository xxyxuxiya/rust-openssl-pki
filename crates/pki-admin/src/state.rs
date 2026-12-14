//! 管理端内存状态与操作（CA / 密钥 / CSR / 签发 / P12）。

use std::net::IpAddr;

use pki_core::pki::{self, KeyAlgorithm, LocalKey};
use pki_core::template::{self, CertTemplate, CustomOidDef, TemplateInputs};
use pki_core::utils::x509::{self, CertMetadata, EkuKind, KeyUsageKind, LeafOptions};
use serde::{Deserialize, Serialize};

/// CA 角色：Root → Policy → Issuing → Intermediate；叶子由 Issuing / Intermediate 签发。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CaRole {
    Root,
    Policy,
    Issuing,
    Intermediate,
}

impl CaRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Root => "根 CA",
            Self::Policy => "Policy CA",
            Self::Issuing => "Issuing CA",
            Self::Intermediate => "Intermediate CA",
        }
    }

    pub fn next_roles(self) -> &'static [CaRole] {
        match self {
            Self::Root => &[CaRole::Policy, CaRole::Issuing],
            Self::Policy => &[CaRole::Issuing],
            Self::Issuing => &[CaRole::Intermediate],
            Self::Intermediate => &[],
        }
    }

    pub fn can_sign_leaf(self) -> bool {
        matches!(self, Self::Issuing | Self::Intermediate)
    }
}

struct CaState {
    serial: String,
    role: CaRole,
    parent: Option<String>,
    online: bool,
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
    parent: String,
}

/// 本地管理端状态（多 CA 树 / 叶子私钥 / 已签发证书，均在内存）。
#[derive(Default)]
pub struct AdminState {
    cas: Vec<CaState>,
    leaf_key: Option<LocalKey>,
    issued: Vec<IssuedState>,
}

impl Drop for AdminState {
    fn drop(&mut self) {
        // 显式按序释放私钥；OpenSSL 在释放 RSA/EC 私钥时会清理私有分量。
        // 显式 zeroize / 内存锁定留待 CA 持久化方案一并实现。
        self.cas.clear();
        self.leaf_key = None;
        self.issued.clear();
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaInfo {
    pub serial: String,
    pub role: CaRole,
    pub parent: Option<String>,
    pub online: bool,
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
    pub parent: String,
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
    pub fn ca_infos(&self) -> Vec<CaInfo> {
        self.cas.iter().map(ca_info).collect()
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
        if self.cas.iter().any(|ca| ca.role == CaRole::Root) {
            return Err("根 CA 已存在，只能创建一个".to_owned());
        }
        let (key, cert_pem) = pki::create_self_signed_ca(alg, dn, days, path_len)?;
        let meta = pki::cert_metadata(&cert_pem).map_err(|e| format!("解析 CA 证书失败：{e}"))?;
        let serial = meta.serial_hex.clone();
        let info = CaInfo {
            serial: serial.clone(),
            role: CaRole::Root,
            parent: None,
            online: false,
            dn: dn.to_owned(),
            cert_pem: cert_pem.clone(),
            meta: Some(meta.clone()),
        };
        self.cas.push(CaState {
            serial,
            role: CaRole::Root,
            parent: None,
            online: false,
            dn: dn.to_owned(),
            key,
            cert_pem,
            meta: Some(meta),
        });
        Ok(info)
    }

    pub fn create_sub_ca(
        &mut self,
        parent_serial: &str,
        role: CaRole,
        alg: KeyAlgorithm,
        dn: &str,
        days: u64,
        path_len: Option<u8>,
    ) -> Result<CaInfo, String> {
        let parent = self
            .cas
            .iter()
            .find(|ca| ca.serial == parent_serial)
            .ok_or_else(|| "父 CA 不存在".to_owned())?;
        if !parent.role.next_roles().contains(&role) {
            return Err(format!("{} 不能签发 {}", parent.role.label(), role.label()));
        }
        if !parent.online {
            return Err(format!(
                "{} 处于离线状态，不能签发子 CA",
                parent.role.label()
            ));
        }
        if let Some(parent_path_len) = parent.meta.as_ref().and_then(|meta| meta.path_len) {
            if parent_path_len == 0 {
                return Err("父 CA 路径长度为 0，不能再签发子 CA".to_owned());
            }
            let max_child = (parent_path_len - 1).min(u32::from(u8::MAX)) as u8;
            match path_len {
                Some(child) if child <= max_child => {}
                Some(child) => {
                    return Err(format!(
                        "子 CA 路径长度 {child} 超过父 CA 允许的最大值 {max_child}"
                    ))
                }
                None => {
                    return Err(format!(
                        "父 CA 路径长度为 {parent_path_len} 时，子 CA 必须指定不超过 {max_child} 的路径长度"
                    ))
                }
            }
        }
        let parent_key = parent.key.clone();
        let parent_dn = parent.dn.clone();
        let key = pki::generate_key(alg)?;
        let csr = pki::create_csr(&key, dn)?;
        let cert_pem = pki::issue_ca(
            &parent_key,
            &parent_dn,
            &csr,
            days,
            path_len,
            &ca_leaf_options(),
        )?;
        let meta = pki::cert_metadata(&cert_pem).map_err(|e| format!("解析 CA 证书失败：{e}"))?;
        let serial = meta.serial_hex.clone();
        let info = CaInfo {
            serial: serial.clone(),
            role,
            parent: Some(parent_serial.to_owned()),
            online: true,
            dn: dn.to_owned(),
            cert_pem: cert_pem.clone(),
            meta: Some(meta.clone()),
        };
        self.cas.push(CaState {
            serial,
            role,
            parent: Some(parent_serial.to_owned()),
            online: true,
            dn: dn.to_owned(),
            key,
            cert_pem,
            meta: Some(meta),
        });
        Ok(info)
    }

    pub fn set_ca_online(&mut self, serial: &str, online: bool) -> Result<(), String> {
        let ca = self
            .cas
            .iter_mut()
            .find(|ca| ca.serial == serial)
            .ok_or_else(|| "CA 不存在".to_owned())?;
        ca.online = online;
        Ok(())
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
        parent_serial: &str,
        csr_pem: &str,
        days: u64,
        options: &LeafOptions,
    ) -> Result<IssuedInfo, String> {
        let (ca_key, ca_dn) = self.signing_ca(parent_serial)?;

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
        Ok(self.store_issued(parent_serial, cert_pem, leaf_key))
    }

    pub fn apply_template(
        &mut self,
        parent_serial: &str,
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

        let (ca_key, ca_dn) = self.signing_ca(parent_serial)?;
        let cert_pem = pki::issue(
            &ca_key,
            &ca_dn,
            &csr_pem,
            applied.validity_days,
            &applied.options,
        )?;
        let issued = self.store_issued(parent_serial, cert_pem, Some(leaf_key));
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
        let ca_pems = self.ca_chain(&cert.parent);
        let der = pki::export_p12(key, &cert.cert_pem, &ca_pems, password, alias)?;
        std::fs::create_dir_all(dir).map_err(|e| format!("创建导出目录失败：{e}"))?;
        let path = std::path::Path::new(dir).join(format!("{alias}.p12"));
        std::fs::write(&path, &der).map_err(|e| format!("写文件失败：{e}"))?;
        Ok(P12Export {
            path: path.display().to_string(),
            size: der.len(),
        })
    }

    fn signing_ca(&self, serial: &str) -> Result<(LocalKey, String), String> {
        let ca = self
            .cas
            .iter()
            .find(|ca| ca.serial == serial)
            .ok_or_else(|| "请先在「CA 管理」创建可签发的 CA".to_owned())?;
        if !ca.role.can_sign_leaf() {
            return Err(format!(
                "{} 不能签发叶子证书，请选择 Issuing CA 或 Intermediate CA",
                ca.role.label()
            ));
        }
        if !ca.online {
            return Err(format!("{} 处于离线状态，不能签发证书", ca.role.label()));
        }
        Ok((ca.key.clone(), ca.dn.clone()))
    }

    fn ca_chain(&self, parent_serial: &str) -> Vec<String> {
        let mut pems = Vec::new();
        let mut current = Some(parent_serial.to_owned());
        while let Some(serial) = current {
            let Some(ca) = self.cas.iter().find(|ca| ca.serial == serial) else {
                break;
            };
            pems.push(ca.cert_pem.clone());
            current = ca.parent.clone();
        }
        pems
    }

    fn store_issued(
        &mut self,
        parent: &str,
        cert_pem: String,
        key: Option<LocalKey>,
    ) -> IssuedInfo {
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
            parent: parent.to_owned(),
        };
        self.issued.push(IssuedState {
            subject,
            serial,
            cert_pem,
            key,
            meta,
            parent: parent.to_owned(),
        });
        info
    }
}

fn ca_info(ca: &CaState) -> CaInfo {
    CaInfo {
        serial: ca.serial.clone(),
        role: ca.role,
        parent: ca.parent.clone(),
        online: ca.online,
        dn: ca.dn.clone(),
        cert_pem: ca.cert_pem.clone(),
        meta: ca.meta.clone(),
    }
}

fn issued_info(cert: &IssuedState) -> IssuedInfo {
    IssuedInfo {
        subject: cert.subject.clone(),
        serial: cert.serial.clone(),
        cert_pem: cert.cert_pem.clone(),
        has_key: cert.key.is_some(),
        meta: cert.meta.clone(),
        parent: cert.parent.clone(),
    }
}

fn ca_leaf_options() -> LeafOptions {
    LeafOptions {
        key_usage: vec![
            KeyUsageKind::DigitalSignature,
            KeyUsageKind::KeyCertSign,
            KeyUsageKind::CrlSign,
        ],
        ..Default::default()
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

    fn create_chain(state: &mut AdminState, dn: &str) -> (CaInfo, CaInfo, CaInfo) {
        let root = state
            .create_ca(KeyAlgorithm::EcP256, &format!("CN={dn} Root"), 30, Some(3))
            .unwrap();
        assert!(!root.online);
        state.set_ca_online(&root.serial, true).unwrap();
        let policy = state
            .create_sub_ca(
                &root.serial,
                CaRole::Policy,
                KeyAlgorithm::EcP256,
                &format!("CN={dn} Policy"),
                30,
                Some(2),
            )
            .unwrap();
        let issuing = state
            .create_sub_ca(
                &policy.serial,
                CaRole::Issuing,
                KeyAlgorithm::EcP256,
                &format!("CN={dn} Issuing"),
                30,
                Some(1),
            )
            .unwrap();
        (root, policy, issuing)
    }

    #[test]
    fn foreign_csr_does_not_bind_leaf_key() {
        let mut state = AdminState::default();
        let (_root, _policy, issuing) = create_chain(&mut state, "Admin Core");
        state.generate_key(KeyAlgorithm::EcP256).unwrap();
        let csr = state
            .generate_csr("CN=own.example.com,O=Demo,C=CN")
            .unwrap();
        let own = state
            .issue(&issuing.serial, &csr, 30, &LeafOptions::default())
            .unwrap();
        assert!(own.has_key);
        assert_eq!(own.parent, issuing.serial);

        let dir = std::env::temp_dir().join(format!("pki-admin-{}", std::process::id()));
        let exported = state
            .export_p12(&own.serial, "changeit", "own", &dir.to_string_lossy())
            .unwrap();
        assert!(exported.size > 0);
        std::fs::remove_dir_all(&dir).ok();

        state.generate_key(KeyAlgorithm::EcP256).unwrap();
        let foreign = state
            .issue(&issuing.serial, &csr, 30, &LeafOptions::default())
            .unwrap();
        assert!(!foreign.has_key);
        let error = state
            .export_p12(&foreign.serial, "changeit", "foreign", ".")
            .unwrap_err();
        assert!(error.contains("缺少私钥"));
    }

    #[test]
    fn hierarchy_roles_and_parents() {
        let mut state = AdminState::default();
        let (root, policy, issuing) = create_chain(&mut state, "Hierarchy");
        let intermediate = state
            .create_sub_ca(
                &issuing.serial,
                CaRole::Intermediate,
                KeyAlgorithm::EcP256,
                "CN=Hierarchy Intermediate",
                30,
                Some(0),
            )
            .unwrap();
        assert_eq!(policy.parent.as_deref(), Some(root.serial.as_str()));
        assert_eq!(issuing.parent.as_deref(), Some(policy.serial.as_str()));
        assert_eq!(
            intermediate.parent.as_deref(),
            Some(issuing.serial.as_str())
        );
        let meta = intermediate.meta.as_ref().unwrap();
        assert!(meta.is_ca);
        assert_eq!(meta.path_len, Some(0));
        assert_eq!(meta.issuer_dn, issuing.meta.as_ref().unwrap().subject_dn);
        assert!(
            state
                .cas
                .iter()
                .find(|ca| ca.serial == root.serial)
                .unwrap()
                .online
        );
        assert!(policy.online);
        assert!(issuing.online);
        assert!(intermediate.online);
        state.set_ca_online(&issuing.serial, false).unwrap();
        assert!(
            !state
                .cas
                .iter()
                .find(|ca| ca.serial == issuing.serial)
                .unwrap()
                .online
        );
        assert!(state.ca_infos().iter().any(|ca| ca.role == CaRole::Root));
        assert!(
            state
                .ca_infos()
                .iter()
                .filter(|ca| ca.role == CaRole::Root)
                .count()
                == 1
        );

        assert!(state
            .create_ca(KeyAlgorithm::EcP256, "CN=Second Root", 30, Some(1))
            .is_err());
        assert_eq!(
            state
                .ca_infos()
                .iter()
                .filter(|ca| ca.role == CaRole::Root)
                .count(),
            1
        );
        assert!(state.cas.iter().any(|ca| ca.serial == root.serial));

        // 非法层级：Root 不能直接签 Intermediate / Leaf；Intermediate 不能再签子 CA。
        assert!(state
            .create_sub_ca(
                &root.serial,
                CaRole::Intermediate,
                KeyAlgorithm::EcP256,
                "CN=Bad Intermediate",
                30,
                Some(0),
            )
            .is_err());
        assert!(state
            .create_sub_ca(
                &intermediate.serial,
                CaRole::Issuing,
                KeyAlgorithm::EcP256,
                "CN=Bad Issuing",
                30,
                Some(0),
            )
            .is_err());
        assert!(state
            .issue(&root.serial, "not-a-csr", 30, &LeafOptions::default())
            .is_err());
    }

    #[test]
    fn path_len_and_online_rules() {
        let mut state = AdminState::default();
        let root = state
            .create_ca(KeyAlgorithm::EcP256, "CN=Rules Root", 30, Some(1))
            .unwrap();
        assert!(state
            .create_sub_ca(
                &root.serial,
                CaRole::Issuing,
                KeyAlgorithm::EcP256,
                "CN=Policy Under Offline Root",
                30,
                Some(0),
            )
            .is_err());
        state.set_ca_online(&root.serial, true).unwrap();
        assert!(state
            .create_sub_ca(
                &root.serial,
                CaRole::Issuing,
                KeyAlgorithm::EcP256,
                "CN=Too Much Path Len",
                30,
                Some(1),
            )
            .is_err());
        assert!(state
            .create_sub_ca(
                &root.serial,
                CaRole::Issuing,
                KeyAlgorithm::EcP256,
                "CN=Unbounded Child",
                30,
                None,
            )
            .is_err());
        let issuing = state
            .create_sub_ca(
                &root.serial,
                CaRole::Issuing,
                KeyAlgorithm::EcP256,
                "CN=Rules Issuing",
                30,
                Some(0),
            )
            .unwrap();
        assert!(state
            .create_sub_ca(
                &issuing.serial,
                CaRole::Intermediate,
                KeyAlgorithm::EcP256,
                "CN=Too Deep",
                30,
                Some(0),
            )
            .is_err());

        state.generate_key(KeyAlgorithm::EcP256).unwrap();
        let csr = state
            .generate_csr("CN=rules.example.com,O=Demo,C=CN")
            .unwrap();
        assert!(state
            .issue(&issuing.serial, &csr, 30, &LeafOptions::default())
            .is_ok());
        state.set_ca_online(&issuing.serial, false).unwrap();
        assert!(state
            .issue(&issuing.serial, &csr, 30, &LeafOptions::default())
            .is_err());
    }

    fn openssl_available() -> bool {
        std::process::Command::new("openssl")
            .arg("version")
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false)
    }

    #[test]
    fn hierarchy_verifies_with_openssl() {
        if !openssl_available() {
            eprintln!("skip: 未找到 openssl CLI");
            return;
        }
        let mut state = AdminState::default();
        let (root, policy, issuing) = create_chain(&mut state, "Verify");
        let intermediate = state
            .create_sub_ca(
                &issuing.serial,
                CaRole::Intermediate,
                KeyAlgorithm::EcP256,
                "CN=Verify Intermediate",
                30,
                Some(0),
            )
            .unwrap();
        state.generate_key(KeyAlgorithm::EcP256).unwrap();
        let csr = state
            .generate_csr("CN=verify.example.com,O=Demo,C=CN")
            .unwrap();
        let leaf = state
            .issue(&intermediate.serial, &csr, 30, &LeafOptions::default())
            .unwrap();
        let dir = std::env::temp_dir().join(format!("pki-hierarchy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let root_path = dir.join("root.pem");
        let untrusted_path = dir.join("untrusted.pem");
        let leaf_path = dir.join("leaf.pem");
        std::fs::write(&root_path, &root.cert_pem).unwrap();
        let untrusted = format!(
            "{}\n{}\n{}\n",
            policy.cert_pem.trim_end(),
            issuing.cert_pem.trim_end(),
            intermediate.cert_pem.trim_end()
        );
        std::fs::write(&untrusted_path, untrusted).unwrap();
        std::fs::write(&leaf_path, &leaf.cert_pem).unwrap();
        let out = std::process::Command::new("openssl")
            .arg("verify")
            .arg("-CAfile")
            .arg(&root_path)
            .arg("-untrusted")
            .arg(&untrusted_path)
            .arg(&leaf_path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            out.status.success(),
            "openssl verify 应通过：{stdout}{stderr}"
        );
    }
}
