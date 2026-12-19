// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Single declared Windows service identity model (`docs/design/08` §2, `24` §3, `11` §1).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::brand::{BrandManifest, BrandOsIdentity, embedded};

pub const WINDOWS_SERVICES_MANIFEST_RAW: &str =
    include_str!("../../../deploy/packaging/windows/grdr-services.json");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsServiceRole {
    Daemon,
    Engine,
    Uplink,
    Proxy,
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
    pub dir_acls: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsServiceModel {
    pub short_name: String,
    pub windows_data_dir: String,
    pub services: Vec<ResolvedWindowsService>,
}

#[derive(Debug, Deserialize)]
struct RawWindowsServicesManifest {
    schema: String,
    services: Vec<RawWindowsServiceDecl>,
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
    #[serde(default)]
    dir_acls: BTreeMap<String, String>,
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

        let manifest: RawWindowsServicesManifest = serde_json::from_str(services_json_raw)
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
                dir_acls: raw.dir_acls,
            });
        }
        if !has_daemon {
            return Err("grdr-services.json must declare a daemon service".to_owned());
        }
        Ok(Self {
            short_name: brand.identity.short_name.clone(),
            windows_data_dir,
            services,
        })
    }

    /// Returns the resolved daemon service declaration.
    #[must_use]
    pub fn daemon(&self) -> Option<&ResolvedWindowsService> {
        self.services
            .iter()
            .find(|svc| svc.role == WindowsServiceRole::Daemon)
    }
}

fn service_name_for_key<'a>(os: &'a BrandOsIdentity, brand_key: &str) -> Option<&'a str> {
    match brand_key {
        "windows_daemon_service" => Some(os.windows_daemon_service.as_str()),
        "windows_engine_service" => Some(os.windows_engine_service.as_str()),
        "windows_uplink_service" => Some(os.windows_uplink_service.as_str()),
        "windows_proxy_service" => Some(os.windows_proxy_service.as_str()),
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
        assert_eq!(model.services.len(), 4);
        for role in [
            WindowsServiceRole::Engine,
            WindowsServiceRole::Uplink,
            WindowsServiceRole::Proxy,
        ] {
            let worker = model
                .services
                .iter()
                .find(|s| s.role == role)
                .expect("worker role");
            assert_eq!(worker.account_kind, WindowsAccountKind::VirtualService);
            assert_eq!(worker.start_type, WindowsServiceStartType::Demand);
            assert_eq!(worker.sid_type, WindowsServiceSidType::Restricted);
        }
    }
}
