// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Single declared Windows service identity model (`docs/design/08` §2, `24` §3, `11` §1).

use serde::{Deserialize, Serialize};

use crate::brand::{BrandManifest, BrandOsIdentity, embedded};

pub const WINDOWS_SERVICES_MANIFEST_RAW: &str =
    include_str!("../../../deploy/packaging/windows/grdr-services.json.in");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsServiceRole {
    Daemon,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsAccountKind {
    LocalSystem,
    LocalService,
    NetworkService,
    VirtualService,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsServiceStartType {
    Auto,
    Demand,
    Disabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsServiceSidType {
    None,
    Unrestricted,
    Restricted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsNetworkRule {
    None,
    OutboundServerAndUpdates,
    LoopbackAndPolicyUpstreams,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsChildRole {
    Engine,
    Uplink,
    Proxy,
    Updater,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsChildIntegrity {
    Low,
    Medium,
    Inherit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsChildMitigations {
    Strict,
    Baseline,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsDaemonChild {
    pub role: WindowsChildRole,
    pub binary: String,
    pub network: WindowsNetworkRule,
    pub outbound_network: bool,
    pub integrity: WindowsChildIntegrity,
    pub mitigations: WindowsChildMitigations,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedWindowsService {
    pub role: WindowsServiceRole,
    pub brand_key: String,
    pub service_name: String,
    pub account_kind: WindowsAccountKind,
    pub account: String,
    pub start_type: WindowsServiceStartType,
    pub sid_type: WindowsServiceSidType,
    pub network: WindowsNetworkRule,
    pub outbound_network: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsServiceModel {
    pub short_name: String,
    pub windows_data_dir: String,
    pub services: Vec<ResolvedWindowsService>,
    pub daemon_children: Vec<WindowsDaemonChild>,
}

#[derive(Debug, Deserialize)]
struct RawWindowsServicesManifest {
    schema: String,
    services: Vec<RawWindowsServiceDecl>,
    #[serde(default)]
    daemon_children: Vec<WindowsDaemonChild>,
}

#[derive(Debug, Deserialize)]
struct RawWindowsServiceDecl {
    role: WindowsServiceRole,
    brand_key: String,
    account_kind: WindowsAccountKind,
    start_type: WindowsServiceStartType,
    sid_type: WindowsServiceSidType,
    network: WindowsNetworkRule,
    outbound_network: bool,
}

impl WindowsAccountKind {
    /// Returns the Windows SCM account name for `service_name`.
    #[must_use]
    pub fn scm_account_name(self, service_name: &str) -> String {
        match self {
            Self::LocalSystem => "LocalSystem".to_owned(),
            Self::LocalService => r"NT AUTHORITY\LocalService".to_owned(),
            Self::NetworkService => r"NT AUTHORITY\NetworkService".to_owned(),
            Self::VirtualService => format!(r"NT SERVICE\{service_name}"),
        }
    }
}

impl WindowsServiceModel {
    /// Parses the embedded `brand.toml` and `deploy/packaging/windows/grdr-services.json`.
    pub fn embedded() -> Result<Self, String> {
        let brand = embedded().map_err(|err| err.to_string())?;
        Self::from_brand_manifest(brand, WINDOWS_SERVICES_MANIFEST_RAW)
    }

    /// Parses and validates `services_json_raw` against `[os_identity]` keys in `brand_toml_raw`.
    pub fn parse(brand_toml_raw: &str, services_json_raw: &str) -> Result<Self, String> {
        let brand = BrandManifest::parse_source(brand_toml_raw).map_err(|err| err.to_string())?;
        Self::from_brand_manifest(&brand, services_json_raw)
    }

    fn from_brand_manifest(brand: &BrandManifest, services_json_raw: &str) -> Result<Self, String> {
        let windows_data_dir = brand.os_identity.windows_data_dir.clone();
        let rendered = brand
            .render_template(services_json_raw)
            .map_err(|err| format!("invalid grdr-services.json template: {err}"))?;

        let manifest: RawWindowsServicesManifest = serde_json::from_str(&rendered)
            .map_err(|err| format!("invalid grdr-services.json: {err}"))?;
        if manifest.schema != "grdr.windows.services.v1alpha1" {
            return Err(format!(
                "unsupported grdr-services.json schema `{}`",
                manifest.schema
            ));
        }

        let mut services = Vec::with_capacity(manifest.services.len());
        let mut has_daemon = false;
        for raw in manifest.services {
            if services
                .iter()
                .any(|existing: &ResolvedWindowsService| existing.role == raw.role)
            {
                return Err(format!(
                    "duplicate Windows service role `{:?}` in grdr-services.json",
                    raw.role
                ));
            }
            let service_name = service_name_for_key(&brand.os_identity, &raw.brand_key)
                .filter(|name| !name.is_empty())
                .ok_or_else(|| {
                    format!(
                        "brand manifest missing os_identity.{} for {:?}",
                        raw.brand_key, raw.role
                    )
                })?
                .to_owned();
            if raw.role == WindowsServiceRole::Daemon {
                has_daemon = true;
            }
            let account = raw.account_kind.scm_account_name(&service_name);
            services.push(ResolvedWindowsService {
                role: raw.role,
                brand_key: raw.brand_key,
                service_name,
                account_kind: raw.account_kind,
                account,
                start_type: raw.start_type,
                sid_type: raw.sid_type,
                network: raw.network,
                outbound_network: raw.outbound_network,
            });
        }
        if !has_daemon {
            return Err("grdr-services.json must declare a daemon service".to_owned());
        }
        validate_daemon_children(&manifest.daemon_children)?;
        Ok(Self {
            short_name: brand.identity.short_name.clone(),
            windows_data_dir,
            services,
            daemon_children: manifest.daemon_children,
        })
    }

    /// Returns the resolved daemon service declaration.
    #[must_use]
    pub fn daemon(&self) -> Option<&ResolvedWindowsService> {
        self.services
            .iter()
            .find(|svc| svc.role == WindowsServiceRole::Daemon)
    }

    /// Returns the declared daemon-spawned child policy for `role`.
    #[must_use]
    pub fn child(&self, role: WindowsChildRole) -> Option<&WindowsDaemonChild> {
        self.daemon_children.iter().find(|child| child.role == role)
    }
}

fn validate_daemon_children(children: &[WindowsDaemonChild]) -> Result<(), String> {
    for (idx, child) in children.iter().enumerate() {
        if children
            .iter()
            .skip(idx.saturating_add(1))
            .any(|other| other.role == child.role)
        {
            return Err(format!(
                "duplicate daemon child role `{:?}` in grdr-services.json",
                child.role
            ));
        }
        let binary = child.binary.trim();
        if binary.is_empty()
            || binary != child.binary
            || binary.contains(['/', '\\', ':', '\0'])
            || binary.contains("..")
            || binary.chars().any(char::is_control)
        {
            return Err(format!(
                "invalid daemon child binary `{}` for {:?}",
                child.binary, child.role
            ));
        }
        let allows_egress = child.network != WindowsNetworkRule::None;
        if child.outbound_network != allows_egress {
            return Err(format!(
                "daemon child {:?} outbound_network={} contradicts network={:?}",
                child.role, child.outbound_network, child.network
            ));
        }
    }
    Ok(())
}

fn service_name_for_key<'a>(os: &'a BrandOsIdentity, brand_key: &str) -> Option<&'a str> {
    match brand_key {
        "windows_daemon_service" => Some(os.windows_daemon_service.as_str()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_windows_services_model_matches_single_declared_topology() {
        let model = WindowsServiceModel::embedded().expect("embedded windows service model");
        let daemon = model.daemon().expect("daemon entry");
        assert_eq!(daemon.service_name, "grdr-daemon");
        assert_eq!(daemon.account_kind, WindowsAccountKind::LocalSystem);
        assert_eq!(daemon.account, "LocalSystem");
        assert_eq!(daemon.start_type, WindowsServiceStartType::Auto);
        assert_eq!(daemon.sid_type, WindowsServiceSidType::Unrestricted);
        assert_eq!(daemon.network, WindowsNetworkRule::None);
        assert_eq!(model.services, vec![daemon.clone()]);

        let engine = model.child(WindowsChildRole::Engine).expect("engine child");
        assert_eq!(engine.binary, "grdr-engine.exe");
        assert_eq!(engine.network, WindowsNetworkRule::None);
        assert!(!engine.outbound_network);
        assert_eq!(engine.integrity, WindowsChildIntegrity::Low);
        assert_eq!(engine.mitigations, WindowsChildMitigations::Strict);

        let uplink = model.child(WindowsChildRole::Uplink).expect("uplink child");
        assert_eq!(uplink.binary, "grdr-uplink.exe");
        assert_eq!(uplink.network, WindowsNetworkRule::OutboundServerAndUpdates);
        assert!(uplink.outbound_network);
        assert_eq!(uplink.integrity, WindowsChildIntegrity::Medium);
        assert_eq!(uplink.mitigations, WindowsChildMitigations::Strict);

        let proxy = model.child(WindowsChildRole::Proxy).expect("proxy child");
        assert_eq!(proxy.binary, "grdr-proxy.exe");
        assert_eq!(
            proxy.network,
            WindowsNetworkRule::LoopbackAndPolicyUpstreams
        );
        assert!(proxy.outbound_network);
        assert_eq!(proxy.integrity, WindowsChildIntegrity::Medium);
        assert_eq!(proxy.mitigations, WindowsChildMitigations::Strict);

        let updater = model
            .child(WindowsChildRole::Updater)
            .expect("updater child");
        assert_eq!(updater.binary, "grdr-updater.exe");
        assert_eq!(updater.network, WindowsNetworkRule::None);
        assert!(!updater.outbound_network);
        assert_eq!(updater.integrity, WindowsChildIntegrity::Inherit);
        assert_eq!(updater.mitigations, WindowsChildMitigations::Baseline);
    }

    #[test]
    fn rejects_contradictory_or_unsafe_daemon_child_entries() {
        let brand = include_str!("../../../contracts/interface/brand/brand.toml");
        let base = |children_json: &str| {
            format!(
                r#"{{
  "schema": "grdr.windows.services.v1alpha1",
  "services": [{{
    "role": "daemon",
    "brand_key": "windows_daemon_service",
    "account_kind": "local_system",
    "start_type": "auto",
    "sid_type": "unrestricted",
    "network": "none",
    "outbound_network": false
  }}],
  "daemon_children": {children_json}
}}"#
            )
        };
        assert!(
            WindowsServiceModel::parse(
                brand,
                &base(
                    r#"[{"role":"engine","binary":"grdr-engine.exe","network":"none","outbound_network":true,"integrity":"low","mitigations":"strict"}]"#
                )
            )
            .is_err()
        );
        assert!(
            WindowsServiceModel::parse(
                brand,
                &base(
                    r#"[{"role":"uplink","binary":"..\\evil.exe","network":"outbound_server_and_updates","outbound_network":true,"integrity":"medium","mitigations":"strict"}]"#
                )
            )
            .is_err()
        );
        assert!(
            WindowsServiceModel::parse(
                brand,
                &base(
                    r#"[{"role":"proxy","binary":"grdr-proxy.exe","network":"loopback_and_policy_upstreams","outbound_network":true,"integrity":"medium","mitigations":"strict"},{"role":"proxy","binary":"other.exe","network":"none","outbound_network":false,"integrity":"low","mitigations":"strict"}]"#
                )
            )
            .is_err()
        );
    }
}
