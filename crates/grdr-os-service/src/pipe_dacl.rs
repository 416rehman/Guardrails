// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use grdr_wire::windows_identity::{
    DeclaredWindowsIdentities, SID_LOCAL_SYSTEM, WindowsServiceRole,
};

use crate::ServiceError;

pub const PIPE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
pub const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
pub const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const WINDOWS_PIPE_PREFIX: &str = r"\\.\pipe\";
const MAX_PIPE_LEAF_LEN: usize = 240;
const WINDOWS_SID_MAX_AUTHORITY: u64 = 0x0000_FFFF_FFFF_FFFF;
const WINDOWS_SID_MAX_SUBAUTHORITIES: usize = 15;
const BROAD_SIDS: &[&str] = &["S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545"];
/// `FILE_GENERIC_READ | FILE_GENERIC_WRITE`, which includes `FILE_CREATE_PIPE_INSTANCE`: what the
/// server needs to create further instances, and nothing that rewrites the DACL or owner.
const PIPE_SERVER_INSTANCE_MASK: u32 = 0x0012_019f;
/// `ALL APPLICATION PACKAGES` (`S-1-15-2-1`): every AppContainer token carries it.
const ALL_APP_PACKAGES_SDDL: &str = "AC";
const LOW_INTEGRITY_RID: u32 = 0x1000;
const MEDIUM_INTEGRITY_RID: u32 = 0x2000;
const HIGH_INTEGRITY_RID: u32 = 0x3000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamedPipeAccessRight {
    FileReadData,
    FileWriteData,
    FileReadAttributes,
    ReadControl,
    Synchronize,
    FileCreatePipeInstance,
    FileGenericWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipeMandatoryLabel {
    Low,
    #[default]
    Medium,
    High,
}

/// Whether AppContainer clients may open the pipe. Windows checks an AppContainer token twice,
/// and the second pass counts only ACEs for package or capability SIDs, so admitting them takes an
/// ACE of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppContainerClients {
    #[default]
    Refused,
    AllPackages,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipeSecurityProfile {
    ProtectedService {
        service_sid: String,
        #[serde(default)]
        mandatory_label: PipeMandatoryLabel,
        #[serde(default)]
        app_container_clients: AppContainerClients,
    },
    UserSession {
        user_sid: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedPipeDaclSpec {
    pub pipe_name: String,
    pub owner_sid: String,
    pub open_mode_flags: u32,
    pub pipe_mode_flags: u32,
    pub client_rights: Vec<NamedPipeAccessRight>,
    pub sddl: String,
}

impl NamedPipeAccessRight {
    #[must_use]
    pub const fn access_mask_bit(self) -> u32 {
        match self {
            Self::FileReadData => 0x0000_0001,
            Self::FileWriteData => 0x0000_0002,
            Self::FileReadAttributes => 0x0000_0080,
            Self::ReadControl => 0x0002_0000,
            Self::Synchronize => 0x0010_0000,
            Self::FileCreatePipeInstance => 0x0000_0004,
            Self::FileGenericWrite => 0x4000_0000,
        }
    }

    /// Exact SDDL right representation with zero broad generic aliases (`FA`/`FW`/`FR`).
    #[must_use]
    pub const fn sddl_code(self) -> &'static str {
        match self {
            Self::FileReadData => "0x00000001",
            Self::FileWriteData => "0x00000002",
            Self::FileReadAttributes => "0x00000080",
            Self::ReadControl => "RC",
            Self::Synchronize => "0x00100000",
            Self::FileCreatePipeInstance => "0x00000004",
            Self::FileGenericWrite => "GW",
        }
    }

    #[must_use]
    pub const fn is_forbidden_for_clients(self) -> bool {
        matches!(self, Self::FileCreatePipeInstance | Self::FileGenericWrite)
    }
}

impl PipeMandatoryLabel {
    /// The no-write-up label that admits exactly the clients at or above `minimum_rid`.
    #[must_use]
    pub const fn for_minimum_integrity(minimum_rid: u32) -> Self {
        if minimum_rid < MEDIUM_INTEGRITY_RID {
            Self::Low
        } else if minimum_rid < HIGH_INTEGRITY_RID {
            Self::Medium
        } else {
            Self::High
        }
    }

    #[must_use]
    pub const fn integrity_rid(self) -> u32 {
        match self {
            Self::Low => LOW_INTEGRITY_RID,
            Self::Medium => MEDIUM_INTEGRITY_RID,
            Self::High => HIGH_INTEGRITY_RID,
        }
    }

    #[must_use]
    pub const fn sddl_code(self) -> &'static str {
        match self {
            Self::Low => "LW",
            Self::Medium => "ME",
            Self::High => "HI",
        }
    }
}

pub fn validate_windows_sid(raw_sid: &str) -> Result<&str, ServiceError> {
    let sid = raw_sid.trim();
    if BROAD_SIDS.contains(&sid) {
        return Err(ServiceError::DaclViolation(format!(
            "broad Windows SID `{sid}` is prohibited for pipe ownership or session DACL"
        )));
    }
    let rest = sid.strip_prefix("S-1-").ok_or_else(|| {
        ServiceError::DaclViolation(format!(
            "invalid Windows SID `{raw_sid}`: must start with S-1-"
        ))
    })?;
    let mut parts = rest.split('-');
    let Some(first) = parts.next() else {
        return Err(ServiceError::DaclViolation("SID missing authority".into()));
    };
    let auth_ok = !first.is_empty()
        && first.bytes().all(|b| b.is_ascii_digit())
        && first
            .parse::<u64>()
            .is_ok_and(|val| val <= WINDOWS_SID_MAX_AUTHORITY);
    if !auth_ok {
        return Err(ServiceError::DaclViolation(format!(
            "invalid 48-bit Windows SID authority in `{raw_sid}`"
        )));
    }
    let mut subauth_count = 0usize;
    for part in parts {
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || part.parse::<u32>().is_err()
        {
            return Err(ServiceError::DaclViolation(format!(
                "invalid 32-bit Windows SID subauthority in `{raw_sid}`"
            )));
        }
        subauth_count = subauth_count.saturating_add(1);
    }
    if subauth_count == 0 || subauth_count > WINDOWS_SID_MAX_SUBAUTHORITIES {
        return Err(ServiceError::DaclViolation(format!(
            "Windows SID `{raw_sid}` must contain 1..={WINDOWS_SID_MAX_SUBAUTHORITIES} subauthorities"
        )));
    }
    Ok(sid)
}

fn protected_client_aces(access_mask: u32, app_container_clients: AppContainerClients) -> String {
    let mut aces = format!("(A;;0x{access_mask:08x};;;AU)");
    if app_container_clients == AppContainerClients::AllPackages {
        aces.push_str(&format!(
            "(A;;0x{access_mask:08x};;;{ALL_APP_PACKAGES_SDDL})"
        ));
    }
    aces
}

fn resolve_client_rights(
    requested_client_rights: &[NamedPipeAccessRight],
) -> Result<(Vec<NamedPipeAccessRight>, u32), ServiceError> {
    for right in requested_client_rights {
        if right.is_forbidden_for_clients() {
            return Err(ServiceError::DaclViolation(format!(
                "client right {right:?} is forbidden on endpoint pipes (RFC 0003)"
            )));
        }
    }
    let rights = if requested_client_rights.is_empty() {
        vec![
            NamedPipeAccessRight::FileReadData,
            NamedPipeAccessRight::FileWriteData,
            NamedPipeAccessRight::FileReadAttributes,
            NamedPipeAccessRight::ReadControl,
            NamedPipeAccessRight::Synchronize,
        ]
    } else {
        requested_client_rights.to_vec()
    };
    let access_mask: u32 = rights.iter().fold(0u32, |acc, r| acc | r.access_mask_bit());
    Ok((rights, access_mask))
}

pub fn build_named_pipe_dacl(
    pipe_name: &str,
    profile: &PipeSecurityProfile,
    requested_client_rights: &[NamedPipeAccessRight],
) -> Result<NamedPipeDaclSpec, ServiceError> {
    validate_pipe_name(pipe_name)?;
    let (rights, access_mask) = resolve_client_rights(requested_client_rights)?;

    let raw_owner_sid = match profile {
        PipeSecurityProfile::ProtectedService { service_sid, .. } => service_sid,
        PipeSecurityProfile::UserSession { user_sid } => user_sid,
    };
    let owner_sid = validate_windows_sid(raw_owner_sid)?;

    // A user-session pipe's server and clients share one SID. Owner Rights (`OW`) replaces the
    // owner's implicit READ_CONTROL and WRITE_DAC, so no same-user process can rewrite the DACL,
    // but every token holding that SID matches `OW` and so still holds FILE_CREATE_PIPE_INSTANCE.
    // The DACL cannot separate them: a same-user squatter is stopped by
    // PIPE_FLAG_FIRST_PIPE_INSTANCE on the first instance and by the client's check of the server
    // process (owner SID and pid) before it sends anything.
    let (system_ace, owner_ace, client_ace, label_code) = match profile {
        PipeSecurityProfile::ProtectedService {
            mandatory_label,
            app_container_clients,
            ..
        } => (
            "",
            format!("(A;;GA;;;{owner_sid})"),
            protected_client_aces(access_mask, *app_container_clients),
            mandatory_label.sddl_code(),
        ),
        PipeSecurityProfile::UserSession { .. } => (
            "(A;;GA;;;SY)",
            format!("(A;;0x{PIPE_SERVER_INSTANCE_MASK:08x};;;OW)"),
            format!("(A;;0x{access_mask:08x};;;{owner_sid})"),
            PipeMandatoryLabel::Medium.sddl_code(),
        ),
    };
    let sddl =
        format!("O:{owner_sid}D:P{system_ace}{owner_ace}{client_ace}S:(ML;;NW;;;{label_code})");

    Ok(NamedPipeDaclSpec {
        pipe_name: pipe_name.to_string(),
        owner_sid: owner_sid.to_string(),
        open_mode_flags: PIPE_ACCESS_DUPLEX | PIPE_FLAG_FIRST_PIPE_INSTANCE,
        pipe_mode_flags: PIPE_REJECT_REMOTE_CLIENTS,
        client_rights: rights,
        sddl,
    })
}

/// Builds a Protected pipe DACL strictly restricted to `identities`.
///
/// Refuses any owner `service_sid` not declared in `identities`, and grants `SY`
/// (`LocalSystem`) only when `identities` declares `LocalSystem`.
pub fn build_declared_protected_pipe_dacl(
    pipe_name: &str,
    service_sid: &str,
    mandatory_label: PipeMandatoryLabel,
    app_container_clients: AppContainerClients,
    requested_client_rights: &[NamedPipeAccessRight],
    identities: &DeclaredWindowsIdentities,
) -> Result<NamedPipeDaclSpec, ServiceError> {
    validate_pipe_name(pipe_name)?;
    let (rights, access_mask) = resolve_client_rights(requested_client_rights)?;
    let owner_sid = validate_windows_sid(service_sid)?;
    if !identities.is_trusted_service_sid(owner_sid) {
        return Err(ServiceError::DaclViolation(format!(
            "undeclared Protected pipe service SID `{owner_sid}`"
        )));
    }
    let sy_ace =
        if identities.is_trusted_service_sid(SID_LOCAL_SYSTEM) && owner_sid != SID_LOCAL_SYSTEM {
            "(A;;GA;;;SY)"
        } else {
            ""
        };
    let client_ace = protected_client_aces(access_mask, app_container_clients);
    let sddl = format!(
        "O:{owner_sid}D:P{sy_ace}(A;;GA;;;{owner_sid}){client_ace}S:(ML;;NW;;;{})",
        mandatory_label.sddl_code()
    );
    Ok(NamedPipeDaclSpec {
        pipe_name: pipe_name.to_string(),
        owner_sid: owner_sid.to_string(),
        open_mode_flags: PIPE_ACCESS_DUPLEX | PIPE_FLAG_FIRST_PIPE_INSTANCE,
        pipe_mode_flags: PIPE_REJECT_REMOTE_CLIENTS,
        client_rights: rights,
        sddl,
    })
}

/// Convenience wrapper for `build_declared_protected_pipe_dacl` using embedded manifests.
pub fn build_embedded_protected_pipe_dacl(
    pipe_name: &str,
    service_sid: &str,
    mandatory_label: PipeMandatoryLabel,
    app_container_clients: AppContainerClients,
    requested_client_rights: &[NamedPipeAccessRight],
) -> Result<NamedPipeDaclSpec, ServiceError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(|err| {
        ServiceError::DaclViolation(format!("declared Windows identity error: {err}"))
    })?;
    build_declared_protected_pipe_dacl(
        pipe_name,
        service_sid,
        mandatory_label,
        app_container_clients,
        requested_client_rights,
        identities,
    )
}

/// Builds a single-instance private named pipe DACL granting access exclusively to
/// `owner_sid` (full server control) and `worker_service_sid` (`NT SERVICE\<name>`).
/// Refuses broad SIDs (`AU`, `WD`, `Users`), non-service SIDs, and AppContainer ACEs.
pub fn build_private_worker_pipe_dacl(
    pipe_name: &str,
    owner_sid: &str,
    worker_service_sid: &str,
    mandatory_label: PipeMandatoryLabel,
    requested_client_rights: &[NamedPipeAccessRight],
) -> Result<NamedPipeDaclSpec, ServiceError> {
    validate_pipe_name(pipe_name)?;
    let (rights, access_mask) = resolve_client_rights(requested_client_rights)?;
    let owner = validate_windows_sid(owner_sid)?;
    let worker = validate_windows_sid(worker_service_sid)?;
    if !worker.starts_with("S-1-5-80-") {
        return Err(ServiceError::DaclViolation(format!(
            "private worker pipe requires NT SERVICE SID (`S-1-5-80-*`), got `{worker}`"
        )));
    }
    if worker == owner {
        return Err(ServiceError::DaclViolation(
            "private worker pipe server owner and worker service SID must differ".to_string(),
        ));
    }
    let sddl = format!(
        "O:{owner}D:P(A;;GA;;;{owner})(A;;0x{access_mask:08x};;;{worker})S:(ML;;NW;;;{})",
        mandatory_label.sddl_code()
    );
    Ok(NamedPipeDaclSpec {
        pipe_name: pipe_name.to_string(),
        owner_sid: owner.to_string(),
        open_mode_flags: PIPE_ACCESS_DUPLEX | PIPE_FLAG_FIRST_PIPE_INSTANCE,
        pipe_mode_flags: PIPE_REJECT_REMOTE_CLIENTS,
        client_rights: rights,
        sddl,
    })
}

/// Builds a private worker pipe DACL for `role` strictly from `identities`.
pub fn build_declared_private_worker_pipe_dacl(
    pipe_name: &str,
    role: WindowsServiceRole,
    requested_client_rights: &[NamedPipeAccessRight],
    identities: &DeclaredWindowsIdentities,
) -> Result<NamedPipeDaclSpec, ServiceError> {
    if role == WindowsServiceRole::Daemon {
        return Err(ServiceError::DaclViolation(
            "private worker pipe cannot target the daemon role".to_string(),
        ));
    }
    let daemon_sid = identities
        .daemon()
        .map(|d| d.account_sid.as_str())
        .ok_or_else(|| {
            ServiceError::DaclViolation("declared Windows daemon identity missing".to_string())
        })?;
    let worker = identities.service(role).ok_or_else(|| {
        ServiceError::DaclViolation(format!(
            "declared Windows worker identity missing for {role:?}"
        ))
    })?;
    build_private_worker_pipe_dacl(
        pipe_name,
        daemon_sid,
        &worker.service_sid,
        PipeMandatoryLabel::High,
        requested_client_rights,
    )
}

/// Convenience wrapper for `build_declared_private_worker_pipe_dacl` using embedded manifests.
pub fn build_embedded_private_worker_pipe_dacl(
    pipe_name: &str,
    role: WindowsServiceRole,
    requested_client_rights: &[NamedPipeAccessRight],
) -> Result<NamedPipeDaclSpec, ServiceError> {
    let identities = DeclaredWindowsIdentities::embedded().map_err(|err| {
        ServiceError::DaclViolation(format!("declared Windows identity error: {err}"))
    })?;
    build_declared_private_worker_pipe_dacl(pipe_name, role, requested_client_rights, identities)
}

fn validate_pipe_name(pipe_name: &str) -> Result<(), ServiceError> {
    let Some(leaf) = pipe_name.strip_prefix(WINDOWS_PIPE_PREFIX) else {
        return Err(ServiceError::DaclViolation(format!(
            "invalid Windows named pipe path `{pipe_name}`"
        )));
    };
    if leaf.is_empty()
        || leaf.len() > MAX_PIPE_LEAF_LEN
        || leaf.contains("..")
        || leaf
            .chars()
            .any(|c| c == '\\' || c == '/' || c == '\0' || c.is_control() || c.is_whitespace())
    {
        return Err(ServiceError::DaclViolation(format!(
            "invalid Windows named pipe leaf `{leaf}`"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_sddl_injection_broad_sids_bad_pipe_names_and_derives_exact_mask() {
        let injected = PipeSecurityProfile::ProtectedService {
            service_sid: "S-1-5-80-1)(A;;GA;;;WD".into(),
            mandatory_label: PipeMandatoryLabel::Medium,
            app_container_clients: AppContainerClients::Refused,
        };
        assert!(matches!(
            build_named_pipe_dacl(r"\\.\pipe\grdr-decide", &injected, &[]),
            Err(ServiceError::DaclViolation(_))
        ));

        for broad in ["S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545"] {
            assert!(validate_windows_sid(broad).is_err());
        }

        let profile = PipeSecurityProfile::ProtectedService {
            service_sid: "S-1-5-80-12345".into(),
            mandatory_label: PipeMandatoryLabel::Medium,
            app_container_clients: AppContainerClients::Refused,
        };
        let decide_profile = PipeSecurityProfile::ProtectedService {
            service_sid: "S-1-5-80-12345".into(),
            mandatory_label: PipeMandatoryLabel::Low,
            app_container_clients: AppContainerClients::AllPackages,
        };
        assert!(matches!(
            build_named_pipe_dacl(r"\\.\pipe\..\evil", &profile, &[]),
            Err(ServiceError::DaclViolation(_))
        ));
        assert!(matches!(
            build_named_pipe_dacl(
                r"\\.\pipe\grdr-decide",
                &profile,
                &[NamedPipeAccessRight::FileGenericWrite],
            ),
            Err(ServiceError::DaclViolation(_))
        ));

        let ro_spec = build_named_pipe_dacl(
            r"\\.\pipe\grdr-local",
            &profile,
            &[
                NamedPipeAccessRight::FileReadData,
                NamedPipeAccessRight::ReadControl,
                NamedPipeAccessRight::Synchronize,
            ],
        )
        .unwrap();
        assert!(ro_spec.sddl.contains("0x00120001"));
        assert!(ro_spec.sddl.contains(";;;AU)"));
        assert!(!ro_spec.sddl.contains(";;;WD"));
        assert!(ro_spec.sddl.contains("S:(ML;;NW;;;ME)"));
        assert!(!ro_spec.sddl.contains(";;;AC)"));
        let low_spec =
            build_named_pipe_dacl(r"\\.\pipe\grdr-decide", &decide_profile, &[]).unwrap();
        assert!(low_spec.sddl.contains(";;;AU)"));
        assert!(!low_spec.sddl.contains(";;;WD"));
        assert!(low_spec.sddl.contains("S:(ML;;NW;;;LW)"));
        assert!(low_spec.sddl.contains("(A;;0x00120083;;;AC)"));
        assert_eq!(
            NamedPipeAccessRight::FileReadAttributes.sddl_code(),
            "0x00000080"
        );
        assert_eq!(
            NamedPipeAccessRight::FileWriteData.sddl_code(),
            "0x00000002"
        );
        assert_eq!(NamedPipeAccessRight::Synchronize.sddl_code(), "0x00100000");

        assert!(validate_windows_sid("S-1-281474976710656-1").is_err());
        assert!(validate_windows_sid("S-1-5-4294967296").is_err());
        assert!(validate_windows_sid("S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16").is_err());

        let default_spec = build_named_pipe_dacl(r"\\.\pipe\grdr-decide", &profile, &[]).unwrap();
        assert_eq!(default_spec.client_rights.len(), 5);
        assert!(default_spec.sddl.contains("0x00120083"));
        assert_ne!(
            default_spec.open_mode_flags & PIPE_FLAG_FIRST_PIPE_INSTANCE,
            0
        );
        assert_ne!(default_spec.pipe_mode_flags & PIPE_REJECT_REMOTE_CLIENTS, 0);
    }

    #[test]
    fn user_session_owner_rights_replace_the_implicit_owner_grant() {
        let user_sid = "S-1-5-21-1-2-3-1001";
        let profile = PipeSecurityProfile::UserSession {
            user_sid: user_sid.into(),
        };
        let spec = build_named_pipe_dacl(r"\\.\pipe\grdr-local", &profile, &[]).expect("dacl");
        assert_eq!(
            spec.sddl,
            format!(
                "O:{user_sid}D:P(A;;GA;;;SY)(A;;0x0012019f;;;OW)(A;;0x00120083;;;{user_sid})S:(ML;;NW;;;ME)"
            )
        );
        assert_eq!(
            PIPE_SERVER_INSTANCE_MASK & 0x000c_0000,
            0,
            "no WRITE_DAC or WRITE_OWNER"
        );
        assert_ne!(spec.open_mode_flags & PIPE_FLAG_FIRST_PIPE_INSTANCE, 0);
    }

    #[test]
    fn mandatory_label_follows_the_integrity_floor() {
        for label in [
            PipeMandatoryLabel::Low,
            PipeMandatoryLabel::Medium,
            PipeMandatoryLabel::High,
        ] {
            assert_eq!(
                PipeMandatoryLabel::for_minimum_integrity(label.integrity_rid()),
                label
            );
        }
        assert_eq!(
            PipeMandatoryLabel::for_minimum_integrity(0x2fff),
            PipeMandatoryLabel::Medium
        );
    }

    #[test]
    fn declared_protected_pipe_dacl_grants_only_declared_sids_and_refuses_foreign_services() {
        let identities = DeclaredWindowsIdentities::embedded().expect("embedded identities");
        let daemon_owner = identities
            .daemon_pipe_owner_sids()
            .into_iter()
            .next()
            .expect("daemon owner");
        let rights = [
            NamedPipeAccessRight::FileReadData,
            NamedPipeAccessRight::FileWriteData,
            NamedPipeAccessRight::FileReadAttributes,
            NamedPipeAccessRight::ReadControl,
            NamedPipeAccessRight::Synchronize,
        ];

        let spec = build_embedded_protected_pipe_dacl(
            r"\\.\pipe\grdr-protected-local",
            &daemon_owner,
            PipeMandatoryLabel::Medium,
            AppContainerClients::Refused,
            &rights,
        )
        .expect("declared daemon DACL");
        assert_eq!(spec.owner_sid, daemon_owner);
        assert!(spec.sddl.contains(&format!("(A;;GA;;;{daemon_owner})")));
        assert!(spec.sddl.contains(";;;AU)"));
        assert!(!spec.sddl.contains(";;;SY)"));
        assert!(!spec.sddl.contains(";;;AC)"));
        assert!(!spec.sddl.contains(";;;LS)"));
        assert!(!spec.sddl.contains(";;;NS)"));
        assert!(!spec.sddl.contains(";;;WD)"));

        let spooler = grdr_wire::windows_identity::derive_windows_service_sid("Spooler").unwrap();
        for rejected in [spooler.as_str(), "S-1-5-19", "S-1-5-20", "S-1-5-80-12345"] {
            assert!(
                matches!(
                    build_embedded_protected_pipe_dacl(
                        r"\\.\pipe\grdr-protected-local",
                        rejected,
                        PipeMandatoryLabel::Medium,
                        AppContainerClients::Refused,
                        &rights,
                    ),
                    Err(ServiceError::DaclViolation(_))
                ),
                "expected undeclared SID `{rejected}` to be refused"
            );
        }
    }

    #[test]
    fn unvalidated_protected_service_and_non_system_declarations_do_not_grant_local_system() {
        let profile = PipeSecurityProfile::ProtectedService {
            service_sid: "S-1-5-80-12345".into(),
            mandatory_label: PipeMandatoryLabel::High,
            app_container_clients: AppContainerClients::Refused,
        };
        let unvalidated = build_named_pipe_dacl(r"\\.\pipe\grdr-test", &profile, &[]).unwrap();
        assert!(!unvalidated.sddl.contains(";;;SY)"));
        assert!(!unvalidated.sddl.contains("S-1-5-18"));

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
        assert!(matches!(
            build_declared_protected_pipe_dacl(
                r"\\.\pipe\grdr-proxy-control",
                grdr_wire::windows_identity::SID_LOCAL_SYSTEM,
                PipeMandatoryLabel::High,
                AppContainerClients::Refused,
                &[],
                &ids,
            ),
            Err(ServiceError::DaclViolation(_))
        ));
        let proxy_sid = &ids
            .service(grdr_wire::windows_identity::WindowsServiceRole::Proxy)
            .expect("proxy")
            .account_sid;
        let proxy_spec = build_declared_protected_pipe_dacl(
            r"\\.\pipe\grdr-proxy-control",
            proxy_sid,
            PipeMandatoryLabel::High,
            AppContainerClients::Refused,
            &[],
            &ids,
        )
        .expect("proxy dacl");
        assert!(!proxy_spec.sddl.contains(";;;SY)"));
        assert!(!proxy_spec.sddl.contains("S-1-5-18"));
    }

    #[test]
    fn private_worker_pipe_dacl_grants_only_daemon_and_target_service_sid() {
        let embedded = DeclaredWindowsIdentities::embedded().expect("embedded identities");
        let engine_sid = &embedded
            .service(WindowsServiceRole::Engine)
            .expect("engine")
            .service_sid;
        let uplink_sid = &embedded
            .service(WindowsServiceRole::Uplink)
            .expect("uplink")
            .service_sid;
        let proxy_sid = &embedded
            .service(WindowsServiceRole::Proxy)
            .expect("proxy")
            .service_sid;

        let spec = build_embedded_private_worker_pipe_dacl(
            r"\\.\pipe\grdr-svc-engine-test",
            WindowsServiceRole::Engine,
            &[],
        )
        .expect("private engine pipe dacl");
        assert_eq!(spec.owner_sid, SID_LOCAL_SYSTEM);
        assert_eq!(
            spec.open_mode_flags,
            PIPE_ACCESS_DUPLEX | PIPE_FLAG_FIRST_PIPE_INSTANCE
        );
        assert_eq!(spec.pipe_mode_flags, PIPE_REJECT_REMOTE_CLIENTS);
        assert!(spec.sddl.contains(&format!("(A;;GA;;;{SID_LOCAL_SYSTEM})")));
        assert!(
            spec.sddl
                .contains(&format!("(A;;0x00120083;;;{engine_sid})"))
        );
        assert!(spec.sddl.contains("S:(ML;;NW;;;HI)"));
        for forbidden in [
            ";;;AU",
            ";;;WD",
            ";;;BU",
            ";;;AC",
            ";;;BA",
            uplink_sid.as_str(),
            proxy_sid.as_str(),
        ] {
            assert!(
                !spec.sddl.contains(forbidden),
                "unexpected `{forbidden}` in {}",
                spec.sddl
            );
        }

        assert!(matches!(
            build_embedded_private_worker_pipe_dacl(
                r"\\.\pipe\grdr-svc-daemon-test",
                WindowsServiceRole::Daemon,
                &[],
            ),
            Err(ServiceError::DaclViolation(_))
        ));
        assert!(matches!(
            build_private_worker_pipe_dacl(
                r"\\.\pipe\grdr-svc-bad",
                SID_LOCAL_SYSTEM,
                "S-1-5-19",
                PipeMandatoryLabel::High,
                &[],
            ),
            Err(ServiceError::DaclViolation(_))
        ));
    }
}
