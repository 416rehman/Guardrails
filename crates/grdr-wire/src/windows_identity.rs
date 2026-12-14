// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Declared Windows service identities and derived SIDs shared across crates and programs.

use std::collections::BTreeMap;
use std::sync::OnceLock;

pub use grdr_crypto::derive_windows_service_sid;
pub use grdr_schema::{
    WindowsAccountKind, WindowsNetworkRule, WindowsServiceModel, WindowsServiceRole,
    WindowsServiceSidType, WindowsServiceStartType,
};

pub const SID_LOCAL_SYSTEM: &str = "S-1-5-18";
pub const SID_LOCAL_SERVICE: &str = "S-1-5-19";
pub const SID_NETWORK_SERVICE: &str = "S-1-5-20";
/// Built-in Windows Modules Installer (`NT SERVICE\TrustedInstaller`) SID that owns `System32` binaries and OS ancestors; trusted only for filesystem ACL checks, never as a Guardrails service peer.
pub const SID_TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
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
    pub dir_acls: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredWindowsIdentities {
    pub short_name: String,
    pub windows_data_dir: String,
    pub services: Vec<DeclaredWindowsService>,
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
                dir_acls: svc.dir_acls,
            });
        }
        Ok(Self {
            short_name: model.short_name,
            windows_data_dir: model.windows_data_dir,
            services,
            trusted_service_sids,
        })
    }

    /// Returns the declared daemon service entry.
    #[must_use]
    pub fn daemon(&self) -> Option<&DeclaredWindowsService> {
        self.service(WindowsServiceRole::Daemon)
    }

    /// Returns the declared service entry for `role`, if present.
    #[must_use]
    pub fn service(&self, role: WindowsServiceRole) -> Option<&DeclaredWindowsService> {
        self.services.iter().find(|svc| svc.role == role)
    }

    /// Returns true when `token_user_sid` matches either the declared proxy or daemon account SID.
    #[must_use]
    pub fn proxy_token_matches(&self, token_user_sid: &str) -> bool {
        self.service(WindowsServiceRole::Proxy)
            .is_some_and(|proxy| proxy.account_sid == token_user_sid)
            || self.daemon_token_matches(token_user_sid)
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

    /// Returns true when `sid_or_sddl` belongs to a non-daemon worker service declared by this model.
    #[must_use]
    pub fn is_declared_worker_service_sid(&self, sid_or_sddl: &str) -> bool {
        let normalized = normalize_sddl_sid(sid_or_sddl);
        self.services.iter().any(|svc| {
            svc.role != WindowsServiceRole::Daemon
                && (svc.account_sid == normalized || svc.service_sid == normalized)
        })
    }

    /// Returns declared service SIDs granted read (or full) access to `dir_id` in `grdr-services.json`.
    #[must_use]
    pub fn dir_reader_sids(&self, dir_id: &str) -> Vec<String> {
        let mut out = Vec::new();
        for svc in &self.services {
            if matches!(
                svc.dir_acls.get(dir_id).map(String::as_str),
                Some("read" | "generic_all")
            ) {
                push_unique(&mut out, svc.account_sid.clone());
            }
        }
        out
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

        for svc in ["grdr-daemon", "grdr-engine", "grdr-uplink", "grdr-proxy"] {
            let derived = derive_windows_service_sid(svc).unwrap();
            assert!(ids.is_trusted_service_sid(&derived), "{svc}");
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
              "account_kind": "local_system",
              "start_type": "auto",
              "sid_type": "unrestricted",
              "network": "none",
              "outbound_network": false
            },
            {
              "role": "uplink",
              "brand_key": "windows_uplink_service",
              "account_kind": "network_service",
              "start_type": "demand",
              "sid_type": "restricted",
              "network": "outbound_server_and_updates",
              "outbound_network": true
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
    fn proxy_token_matches_only_declared_proxy_or_daemon_account_sid() {
        let embedded = DeclaredWindowsIdentities::embedded().expect("embedded");
        let proxy_sid = &embedded
            .service(WindowsServiceRole::Proxy)
            .expect("proxy")
            .account_sid;
        let engine_sid = &embedded
            .service(WindowsServiceRole::Engine)
            .expect("engine")
            .account_sid;
        assert!(embedded.proxy_token_matches(proxy_sid));
        assert!(embedded.proxy_token_matches(SID_LOCAL_SYSTEM));
        assert!(!embedded.proxy_token_matches(engine_sid));
        assert!(!embedded.proxy_token_matches(SID_TRUSTED_INSTALLER));
        assert!(!embedded.proxy_token_matches(SID_LOCAL_SERVICE));

        let brand = include_str!("../../../contracts/interface/brand/brand.toml");
        let custom = r#"{
          "schema": "grdr.windows.services.v1alpha1",
          "services": [
            {
              "role": "daemon",
              "brand_key": "windows_daemon_service",
              "account_kind": "local_service",
              "start_type": "auto",
              "sid_type": "unrestricted",
              "network": "none",
              "outbound_network": false
            },
            {
              "role": "proxy",
              "brand_key": "windows_proxy_service",
              "account_kind": "virtual_service",
              "start_type": "demand",
              "sid_type": "restricted",
              "network": "loopback_and_policy_upstreams",
              "outbound_network": true
            }
          ]
        }"#;
        let ids = DeclaredWindowsIdentities::from_manifests(brand, custom).expect("custom");
        let custom_proxy = &ids
            .service(WindowsServiceRole::Proxy)
            .expect("proxy")
            .account_sid;
        assert!(ids.proxy_token_matches(custom_proxy));
        assert!(ids.proxy_token_matches(SID_LOCAL_SERVICE));
        assert!(!ids.proxy_token_matches(SID_LOCAL_SYSTEM));
    }

    #[test]
    fn dir_reader_sids_and_worker_predicate_reflect_declared_services() {
        let ids = DeclaredWindowsIdentities::embedded().expect("embedded");
        assert!(!ids.is_declared_worker_service_sid(SID_LOCAL_SYSTEM));
        for role in [
            WindowsServiceRole::Engine,
            WindowsServiceRole::Uplink,
            WindowsServiceRole::Proxy,
        ] {
            let sid = &ids.service(role).expect("worker").service_sid;
            assert!(ids.is_declared_worker_service_sid(sid), "{role:?}");
        }
        for dir_id in ["DataDir", "StateDir"] {
            let readers = ids.dir_reader_sids(dir_id);
            assert!(readers.contains(&SID_LOCAL_SYSTEM.to_owned()), "{dir_id}");
            for role in [
                WindowsServiceRole::Engine,
                WindowsServiceRole::Uplink,
                WindowsServiceRole::Proxy,
            ] {
                let sid = &ids.service(role).expect("worker").account_sid;
                assert!(readers.contains(sid), "{dir_id} missing {role:?}");
            }
        }
        assert!(ids.dir_reader_sids("UnknownDir").is_empty());
    }
}
