// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Declared Windows service identities and derived SIDs shared across crates and programs.

use std::sync::OnceLock;

pub use grdr_crypto::derive_windows_service_sid;
pub use grdr_schema::{
    WindowsAccountKind, WindowsChildIntegrity, WindowsChildMitigations, WindowsChildRole,
    WindowsDaemonChild, WindowsNetworkRule, WindowsServiceModel, WindowsServiceRole,
    WindowsServiceSidType, WindowsServiceStartType,
};

pub const SID_LOCAL_SYSTEM: &str = "S-1-5-18";
pub const SID_LOCAL_SERVICE: &str = "S-1-5-19";
pub const SID_NETWORK_SERVICE: &str = "S-1-5-20";
/// Built-in Windows Modules Installer (`NT SERVICE\TrustedInstaller`) SID that owns `System32` binaries and OS ancestors; trusted only for filesystem ACL checks, never as a Guardrails service peer.
pub const SID_TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// Access a worker's service or AppContainer SID gets on its working directory: read, write,
/// delete and traverse, and no right to change its permissions.
pub const WORKER_DIR_MODIFY_MASK: u32 = 0x0013_01bf;
/// SACL that labels a worker directory Low integrity, inherited by what it holds, so a Low worker can write.
pub const WORKER_DIR_LOW_LABEL_SDDL: &str = "S:(ML;OICI;NW;;;LW)";
const SDDL_ALIAS_SYSTEM: &str = "SY";
const SDDL_ALIAS_LOCAL_SERVICE: &str = "LS";
const SDDL_ALIAS_NETWORK_SERVICE: &str = "NS";
const SERVICE_SID_PREFIX: &str = "S-1-5-80-";

static EMBEDDED_IDENTITIES: OnceLock<Result<DeclaredWindowsIdentities, String>> = OnceLock::new();

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredWindowsService {
    pub role: WindowsServiceRole,
    pub service_name: String,
    pub account_kind: WindowsAccountKind,
    pub account: String,
    pub start_type: WindowsServiceStartType,
    pub sid_type: WindowsServiceSidType,
    pub network: WindowsNetworkRule,
    pub outbound_network: bool,
    pub service_sid: String,
    pub account_sid: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredWindowsIdentities {
    pub short_name: String,
    pub windows_data_dir: String,
    pub services: Vec<DeclaredWindowsService>,
    pub daemon_children: Vec<WindowsDaemonChild>,
    trusted_service_sids: Vec<String>,
}

impl DeclaredWindowsIdentities {
    /// Returns the cached declared Windows identities from embedded manifests.
    pub fn embedded() -> Result<&'static Self, String> {
        let cached = EMBEDDED_IDENTITIES.get_or_init(|| {
            let model = WindowsServiceModel::embedded()?;
            Self::from_model(model)
        });
        cached.as_ref().map_err(Clone::clone)
    }

    /// Parses and resolves Windows identities from explicit brand and service manifests.
    pub fn from_manifests(brand_toml_raw: &str, services_json_raw: &str) -> Result<Self, String> {
        let model = WindowsServiceModel::parse(brand_toml_raw, services_json_raw)?;
        Self::from_model(model)
    }

    fn from_model(model: WindowsServiceModel) -> Result<Self, String> {
        let mut services = Vec::with_capacity(model.services.len());
        let mut trusted_service_sids = Vec::new();
        for svc in model.services {
            let service_sid = derive_windows_service_sid(&svc.service_name).map_err(|err| {
                format!(
                    "derive Windows service SID for `{}`: {err}",
                    svc.service_name
                )
            })?;
            let account_sid = account_sid_for(svc.account_kind, &service_sid);
            push_unique(&mut trusted_service_sids, account_sid.clone());
            if svc.sid_type != WindowsServiceSidType::None {
                push_unique(&mut trusted_service_sids, service_sid.clone());
            }
            services.push(DeclaredWindowsService {
                role: svc.role,
                service_name: svc.service_name,
                account_kind: svc.account_kind,
                account: svc.account,
                start_type: svc.start_type,
                sid_type: svc.sid_type,
                network: svc.network,
                outbound_network: svc.outbound_network,
                service_sid,
                account_sid,
            });
        }
        Ok(Self {
            short_name: model.short_name,
            windows_data_dir: model.windows_data_dir,
            services,
            daemon_children: model.daemon_children,
            trusted_service_sids,
        })
    }

    /// Returns the declared daemon service entry.
    #[must_use]
    pub fn daemon(&self) -> Option<&DeclaredWindowsService> {
        self.services
            .iter()
            .find(|svc| svc.role == WindowsServiceRole::Daemon)
    }

    /// Returns the declared daemon-spawned child policy for `role`.
    #[must_use]
    pub fn daemon_child(&self, role: WindowsChildRole) -> Option<&WindowsDaemonChild> {
        self.daemon_children.iter().find(|child| child.role == role)
    }

    /// Returns the exact account SID expected on the daemon process token and pipe owner.
    #[must_use]
    pub fn daemon_pipe_owner_sids(&self) -> Vec<String> {
        self.daemon()
            .map(|d| vec![d.account_sid.clone()])
            .unwrap_or_default()
    }

    /// Returns the daemon account SID plus its service SID (when configured) for ingest ACL/policy checks.
    #[must_use]
    pub fn daemon_pipe_and_service_sids(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(d) = self.daemon() {
            push_unique(&mut out, d.account_sid.clone());
            if d.sid_type != WindowsServiceSidType::None {
                push_unique(&mut out, d.service_sid.clone());
            }
        }
        out
    }

    /// Returns true when `token_user_sid` matches the declared daemon account SID.
    #[must_use]
    pub fn daemon_token_matches(&self, token_user_sid: &str) -> bool {
        self.daemon()
            .is_some_and(|d| d.account_sid == token_user_sid)
    }

    /// All SIDs trusted as Guardrails service identities in this declaration.
    #[must_use]
    pub fn trusted_service_account_sids(&self) -> &[String] {
        &self.trusted_service_sids
    }

    /// Returns true if `sid_or_sddl` is a service identity or SDDL alias declared by this model.
    #[must_use]
    pub fn is_trusted_service_sid(&self, sid_or_sddl: &str) -> bool {
        let normalized = normalize_sddl_sid(sid_or_sddl);
        self.trusted_service_sids
            .iter()
            .any(|allowed| allowed == normalized)
    }

    /// Returns declared Windows SCM service names derived from `brand.toml` and
    /// `grdr-services.json`, with the daemon service first.
    #[must_use]
    pub fn scm_daemon_probe_names(&self) -> Vec<String> {
        let mut names = Vec::with_capacity(self.services.len());
        if let Some(d) = self.daemon() {
            push_unique(&mut names, d.service_name.clone());
        }
        for svc in &self.services {
            push_unique(&mut names, svc.service_name.clone());
        }
        names
    }

    /// Returns true when `sid_or_sddl` names any Windows service-account SID class (`SYSTEM`,
    /// `LocalService`, `NetworkService`, or any `S-1-5-80-*`).
    #[must_use]
    pub fn is_windows_service_account_class(sid_or_sddl: &str) -> bool {
        let normalized = normalize_sddl_sid(sid_or_sddl);
        matches!(
            normalized,
            SID_LOCAL_SYSTEM | SID_LOCAL_SERVICE | SID_NETWORK_SERVICE
        ) || normalized.starts_with(SERVICE_SID_PREFIX)
    }
}

/// Normalizes SDDL built-in service aliases (`SY`, `LS`, `NS`) to canonical SIDs.
#[must_use]
pub fn normalize_sddl_sid(sid_or_sddl: &str) -> &str {
    match sid_or_sddl {
        SDDL_ALIAS_SYSTEM => SID_LOCAL_SYSTEM,
        SDDL_ALIAS_LOCAL_SERVICE => SID_LOCAL_SERVICE,
        SDDL_ALIAS_NETWORK_SERVICE => SID_NETWORK_SERVICE,
        other => other,
    }
}

fn push_unique(target: &mut Vec<String>, sid: String) {
    if !target.contains(&sid) {
        target.push(sid);
    }
}

fn account_sid_for(account_kind: WindowsAccountKind, service_sid: &str) -> String {
    match account_kind {
        WindowsAccountKind::LocalSystem => SID_LOCAL_SYSTEM.to_owned(),
        WindowsAccountKind::LocalService => SID_LOCAL_SERVICE.to_owned(),
        WindowsAccountKind::NetworkService => SID_NETWORK_SERVICE.to_owned(),
        WindowsAccountKind::VirtualService => service_sid.to_owned(),
    }
}

/// Returns expected daemon owner SIDs for Protected Windows IPC clients.
pub fn protected_daemon_expected_sids() -> Result<Vec<String>, String> {
    let ids = DeclaredWindowsIdentities::embedded()?;
    Ok(ids.daemon_pipe_owner_sids())
}

/// Returns daemon SCM probe service names derived from the embedded brand and service manifests.
pub fn declared_scm_probe_names() -> Result<Vec<String>, String> {
    let ids = DeclaredWindowsIdentities::embedded()?;
    Ok(ids.scm_daemon_probe_names())
}

/// True only if `sid_or_sddl` belongs to the embedded declared Guardrails Windows service set.
#[must_use]
pub fn is_declared_windows_service_sid(sid_or_sddl: &str) -> bool {
    DeclaredWindowsIdentities::embedded().is_ok_and(|ids| ids.is_trusted_service_sid(sid_or_sddl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_trusted_sids_include_only_declared_guardrails_identities() {
        let ids = DeclaredWindowsIdentities::embedded().expect("embedded");
        assert_eq!(
            ids.daemon_pipe_owner_sids(),
            vec![SID_LOCAL_SYSTEM.to_owned()]
        );
        assert!(ids.is_trusted_service_sid(SID_LOCAL_SYSTEM));
        assert!(ids.is_trusted_service_sid(SDDL_ALIAS_SYSTEM));

        let daemon_sid = derive_windows_service_sid("grdr-daemon").unwrap();
        assert!(ids.is_trusted_service_sid(&daemon_sid));
        for retired in ["grdr-engine", "grdr-uplink", "grdr-proxy"] {
            let derived = derive_windows_service_sid(retired).unwrap();
            assert!(!ids.is_trusted_service_sid(&derived), "{retired}");
        }

        let spooler = derive_windows_service_sid("Spooler").unwrap();
        assert!(!ids.is_trusted_service_sid(&spooler));
        let ti = derive_windows_service_sid("TrustedInstaller").unwrap();
        assert_eq!(ti, SID_TRUSTED_INSTALLER);
        assert!(!ids.is_trusted_service_sid(SID_TRUSTED_INSTALLER));
        assert!(!ids.is_trusted_service_sid(SID_LOCAL_SERVICE));
        assert!(!ids.is_trusted_service_sid(SDDL_ALIAS_LOCAL_SERVICE));
        assert!(!ids.is_trusted_service_sid(SID_NETWORK_SERVICE));
        assert!(!ids.is_trusted_service_sid(SDDL_ALIAS_NETWORK_SERVICE));
    }

    #[test]
    fn local_service_and_network_service_are_accepted_only_when_declared() {
        let brand = include_str!("../../../contracts/interface/brand/brand.toml");
        let custom = r#"{
          "schema": "grdr.windows.services.v1alpha1",
          "services": [
            {
              "role": "daemon",
              "brand_key": "windows_daemon_service",
              "account_kind": "network_service",
              "start_type": "auto",
              "sid_type": "unrestricted",
              "network": "none",
              "outbound_network": false
            }
          ]
        }"#;
        let ids = DeclaredWindowsIdentities::from_manifests(brand, custom).expect("custom");
        assert!(ids.is_trusted_service_sid(SID_NETWORK_SERVICE));
        assert!(ids.is_trusted_service_sid(SDDL_ALIAS_NETWORK_SERVICE));
        assert!(!ids.is_trusted_service_sid(SID_LOCAL_SERVICE));
        assert!(!ids.is_trusted_service_sid(SDDL_ALIAS_LOCAL_SERVICE));
    }

    #[test]
    fn daemon_token_matches_only_the_declared_daemon_account_sid() {
        let embedded = DeclaredWindowsIdentities::embedded().expect("embedded");
        assert!(embedded.daemon_token_matches(SID_LOCAL_SYSTEM));
        assert!(!embedded.daemon_token_matches(SID_TRUSTED_INSTALLER));
        assert!(!embedded.daemon_token_matches(SID_LOCAL_SERVICE));
        for retired in ["grdr-engine", "grdr-uplink", "grdr-proxy"] {
            let derived = derive_windows_service_sid(retired).unwrap();
            assert!(!embedded.daemon_token_matches(&derived), "{retired}");
        }
    }
}
