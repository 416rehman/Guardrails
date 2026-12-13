// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Brand identity, OS protected paths, embedded `limits.toml` budgets,
//! and OS peer / Unix path verification helpers for `grdr`.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use grdr_ipc_os::LocalEndpointAddress;
use grdr_os_clock::{Clock, SystemClock};
use grdr_strings::{BRAND_NAME, BRAND_SHORT_NAME};
#[cfg(any(target_os = "linux", target_os = "macos", test))]
use grdr_wire::data_dirs::{DataDirs, DirEnv, resolve_data_dirs};
#[cfg(unix)]
use grdr_wire::endpoint::PathExpectation;
use grdr_wire::endpoint::{EndpointOverrides, PlatformKind, resolve_endpoint};
use grdr_wire::limits::{EmbeddedLimits, embedded_limits};
use grdr_wire::messages::EndpointServiceKind;
use grdr_wire::peer_auth::{ClientIdentityPolicy, OsPeerClaims, Profile};

static LOADED_BRAND: OnceLock<Result<LoadedBrand, String>> = OnceLock::new();

#[cfg(unix)]
pub(crate) type PeerHoldGuard = Option<grdr_peer_os::unix_peer::UnixPeerHold>;
#[cfg(not(unix))]
pub(crate) type PeerHoldGuard = ();

#[cfg(unix)]
pub(crate) type ScmProbeResult = Vec<Option<()>>;
#[cfg(windows)]
pub(crate) type ScmProbeResult = Vec<Option<grdr_peer_os::win_peer::ScmServiceProbe>>;

#[cfg(unix)]
pub(crate) type UnixPreFacts = Option<Vec<grdr_wire::endpoint::PathComponentFact>>;
#[cfg(not(unix))]
pub(crate) struct UnixPreFacts;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IpcCallError {
    InvalidUsage(String),
    Refused(String),
    Unreachable(String),
    FailClosed(String),
}

struct LoadedBrand {
    namespace: String,
    product_name: String,
    short_name: String,
    #[cfg(windows)]
    windows_daemon_service: String,
    #[cfg(windows)]
    windows_data_dir: String,
    #[cfg(target_os = "macos")]
    macos_daemon_label: String,
    #[cfg(target_os = "macos")]
    macos_agent_label: String,
    #[cfg(target_os = "linux")]
    linux_systemd_unit_prefix: String,
    #[cfg(windows)]
    scm_service_names: Vec<String>,
}

pub(crate) struct BrandPaths {
    pub(crate) namespace: &'static str,
    pub(crate) product_name: &'static str,
    pub(crate) short_name: &'static str,
    #[cfg(windows)]
    pub(crate) windows_daemon_service: &'static str,
    #[cfg(windows)]
    pub(crate) windows_data_dir: &'static str,
    #[cfg(target_os = "macos")]
    pub(crate) macos_daemon_label: &'static str,
    #[cfg(target_os = "macos")]
    pub(crate) macos_agent_label: &'static str,
    #[cfg(target_os = "linux")]
    pub(crate) linux_systemd_unit_prefix: &'static str,
    #[cfg(windows)]
    pub(crate) scm_service_names: Vec<String>,
    #[cfg(any(target_os = "linux", test))]
    pub(crate) linux_protected_dirs: [PathBuf; 2],
    #[cfg(target_os = "macos")]
    pub(crate) macos_protected_dirs: [PathBuf; 2],
}

impl IpcCallError {
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::InvalidUsage(msg)
            | Self::Refused(msg)
            | Self::Unreachable(msg)
            | Self::FailClosed(msg) => msg,
        }
    }

    pub(crate) const fn exit_status(&self) -> crate::cli_term::ExitStatusCode {
        match self {
            Self::InvalidUsage(_) => crate::cli_term::ExitStatusCode::Usage,
            Self::Refused(_) => crate::cli_term::ExitStatusCode::Refused,
            Self::Unreachable(_) => crate::cli_term::ExitStatusCode::Unreachable,
            Self::FailClosed(_) => crate::cli_term::ExitStatusCode::NegativeAnswer,
        }
    }
}

pub(crate) fn brand_paths() -> Result<BrandPaths, String> {
    let loaded = LOADED_BRAND
        .get_or_init(load_embedded_brand)
        .as_ref()
        .map_err(Clone::clone)?;

    #[cfg(any(target_os = "linux", test))]
    let short_lower = loaded.short_name.to_ascii_lowercase();
    #[cfg(any(target_os = "linux", test))]
    let linux_protected_dirs = [
        PathBuf::from(format!("/run/{short_lower}")),
        protected_dirs(PlatformKind::Linux)?.state_dir,
    ];
    #[cfg(target_os = "macos")]
    let macos_protected_dirs = {
        let data_dir = protected_dirs(PlatformKind::MacOs)?.data_dir;
        [data_dir.clone(), data_dir.join("run")]
    };

    Ok(BrandPaths {
        namespace: loaded.namespace.as_str(),
        product_name: loaded.product_name.as_str(),
        short_name: loaded.short_name.as_str(),
        #[cfg(windows)]
        windows_daemon_service: loaded.windows_daemon_service.as_str(),
        #[cfg(windows)]
        windows_data_dir: loaded.windows_data_dir.as_str(),
        #[cfg(target_os = "macos")]
        macos_daemon_label: loaded.macos_daemon_label.as_str(),
        #[cfg(target_os = "macos")]
        macos_agent_label: loaded.macos_agent_label.as_str(),
        #[cfg(target_os = "linux")]
        linux_systemd_unit_prefix: loaded.linux_systemd_unit_prefix.as_str(),
        #[cfg(windows)]
        scm_service_names: loaded.scm_service_names.clone(),
        #[cfg(any(target_os = "linux", test))]
        linux_protected_dirs,
        #[cfg(target_os = "macos")]
        macos_protected_dirs,
    })
}

fn load_embedded_brand() -> Result<LoadedBrand, String> {
    let display = grdr_schema::load_embedded_brand_display()
        .map_err(|e| format!("GRDR-CLI-0001: failed loading brand display metadata: {e}"))?;
    let _dirs = grdr_schema::brand_data_dirs()
        .ok_or_else(|| "GRDR-CLI-0001: brand manifest names no data directory".to_owned())?;
    let ids = grdr_wire::windows_identity::DeclaredWindowsIdentities::embedded()
        .map_err(|e| format!("GRDR-CLI-0001: failed loading Windows identities: {e}"))?;
    let _windows_daemon_service = ids
        .daemon()
        .map(|daemon| daemon.service_name.clone())
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| "GRDR-CLI-0001: missing Windows daemon service declaration".to_owned())?;

    if display.short_name != BRAND_SHORT_NAME || display.product_name != BRAND_NAME {
        return Err(format!(
            "GRDR-CLI-0001: embedded brand.toml disagrees with grdr_strings ({} vs {BRAND_SHORT_NAME})",
            display.short_name
        ));
    }

    Ok(LoadedBrand {
        namespace: display.namespace,
        product_name: display.product_name,
        short_name: display.short_name,
        #[cfg(windows)]
        windows_daemon_service: _windows_daemon_service,
        #[cfg(windows)]
        windows_data_dir: _dirs.windows_data_dir,
        #[cfg(target_os = "macos")]
        macos_daemon_label: display.macos_daemon_label,
        #[cfg(target_os = "macos")]
        macos_agent_label: display.macos_agent_label,
        #[cfg(target_os = "linux")]
        linux_systemd_unit_prefix: display.linux_systemd_unit_prefix,
        #[cfg(windows)]
        scm_service_names: ids.scm_daemon_probe_names(),
    })
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn protected_dirs(platform: PlatformKind) -> Result<DataDirs, String> {
    let names = grdr_schema::brand_data_dirs()
        .ok_or_else(|| "GRDR-CLI-0001: brand manifest names no data directory".to_owned())?;
    Ok(resolve_data_dirs(
        Profile::Protected,
        platform,
        &DirEnv::default(),
        &names,
    ))
}

pub(crate) fn cli_limits() -> Result<EmbeddedLimits, String> {
    embedded_limits().map_err(|e| format!("GRDR-CLI-0001: failed loading limits.toml: {e}"))
}

pub(crate) fn ipc_budget_ms() -> Result<(u64, u64), String> {
    let limits = cli_limits()?;
    let ack_ms = limits.connect_timeout_ms.max(1);
    let total_ms = limits
        .connect_timeout_ms
        .saturating_add(limits.read_timeout_ms)
        .max(ack_ms);
    Ok((ack_ms, total_ms))
}

pub(crate) fn user_proposals_dir() -> Result<PathBuf, String> {
    let paths = brand_paths()?;
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return Ok(PathBuf::from(local)
                .join(paths.windows_data_dir)
                .join("proposals"));
        }
        if let Ok(profile) = std::env::var("USERPROFILE")
            && !profile.trim().is_empty()
        {
            return Ok(PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join(paths.windows_data_dir)
                .join("proposals"));
        }
    }
    #[cfg(not(windows))]
    {
        let slug = paths.short_name.to_ascii_lowercase();
        if let Ok(xdg_state) = std::env::var("XDG_STATE_HOME")
            && !xdg_state.trim().is_empty()
        {
            return Ok(PathBuf::from(xdg_state).join(&slug).join("proposals"));
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return Ok(PathBuf::from(home)
                .join(".local")
                .join("state")
                .join(&slug)
                .join("proposals"));
        }
    }
    Err("GRDR-CLI-0001: unable to resolve private user state directory for proposals".to_owned())
}

pub(crate) fn sanitize_endpoint_override(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Err(
            "GRDR-CLI-0005: HTTP daemon URLs are disabled; use a peer-verified OS IPC socket or named pipe"
                .to_owned(),
        );
    }
    Ok(Some(trimmed.to_owned()))
}

pub(crate) const fn endpoint_env_name(service: EndpointServiceKind) -> &'static str {
    match service {
        EndpointServiceKind::Local => "GRDR_LOCAL_ENDPOINT",
        _ => "GRDR_DECIDE_ENDPOINT",
    }
}

pub(crate) fn validate_endpoint_override_with_env(
    profile: Profile,
    endpoint_override: Option<&str>,
    env_override: Option<&str>,
) -> Result<Option<String>, IpcCallError> {
    let candidate = endpoint_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| env_override.map(str::trim).filter(|s| !s.is_empty()));
    let Some(clean) = sanitize_endpoint_override(candidate).map_err(IpcCallError::InvalidUsage)?
    else {
        return Ok(None);
    };
    if profile == Profile::Protected {
        return Err(IpcCallError::Refused(
            "GRDR-CLI-0005: Protected profile prohibits daemon endpoint overrides.".to_owned(),
        ));
    }
    Ok(Some(clean))
}

pub(crate) fn resolve_endpoint_override(
    service: EndpointServiceKind,
    profile: Profile,
    endpoint_override: Option<&str>,
) -> Result<Option<String>, IpcCallError> {
    let env_raw = std::env::var(endpoint_env_name(service)).ok();
    validate_endpoint_override_with_env(profile, endpoint_override, env_raw.as_deref())
}

pub(crate) fn resolve_service_address(
    service: EndpointServiceKind,
    profile: Profile,
    endpoint_override: Option<&str>,
) -> Result<LocalEndpointAddress, IpcCallError> {
    let mut overrides = EndpointOverrides {
        home_dir: std::env::var_os("HOME").map(PathBuf::from),
        xdg_runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        local_app_data: std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
        #[cfg(windows)]
        windows_user_sid: (profile != Profile::Protected)
            .then(|| grdr_peer_os::win_peer::current_process_sid().ok())
            .flatten(),
        ..EndpointOverrides::default()
    };
    if let Some(clean) = resolve_endpoint_override(service, profile, endpoint_override)? {
        if cfg!(windows) {
            overrides.env_override_pipe_name = Some(clean);
        } else {
            overrides.env_override_unix_path = Some(PathBuf::from(clean));
        }
    }
    let plat = if cfg!(windows) {
        PlatformKind::Windows
    } else if cfg!(target_os = "macos") {
        PlatformKind::MacOs
    } else {
        PlatformKind::Linux
    };
    let resolved = resolve_endpoint(service, profile, &overrides, plat)
        .map_err(|e| IpcCallError::FailClosed(e.to_string()))?;
    if let Some(ref p) = resolved.unix_path {
        return Ok(LocalEndpointAddress::UnixSocket { path: p.clone() });
    }
    resolved
        .pipe_name
        .as_ref()
        .map(|pipe| LocalEndpointAddress::WindowsPipe {
            pipe_name: pipe.clone(),
        })
        .ok_or_else(|| {
            IpcCallError::FailClosed("resolved endpoint has neither unix_path nor pipe_name".into())
        })
}

pub(crate) fn client_identity_policy(profile: Profile) -> Result<ClientIdentityPolicy, String> {
    #[cfg(windows)]
    let expected_windows_sids = if profile == Profile::Protected {
        grdr_wire::windows_identity::protected_daemon_expected_sids()?
    } else {
        vec![grdr_peer_os::win_peer::current_process_sid().map_err(|e| e.to_string())?]
    };
    #[cfg(not(windows))]
    let expected_windows_sids = Vec::new();
    Ok(ClientIdentityPolicy {
        profile,
        allowed_server_uids: if profile == Profile::Protected {
            vec![0]
        } else {
            vec![current_uid(), 0]
        },
        expected_windows_sids,
        minimum_integrity_rid: if profile == Profile::Protected {
            0x3000
        } else {
            0x2000
        },
        require_start_time_before_connect: true,
        require_kernel_peer_token: true,
    })
}

pub(crate) fn remaining_dur(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    (deadline > now).then(|| deadline.duration_since(now))
}

pub(crate) fn boot_mono_ms(clock: &SystemClock) -> Result<u64, String> {
    let up = clock
        .boot_uptime()
        .map_err(|e| format!("boot clock unavailable: {e}"))?;
    u64::try_from(up.as_millis()).map_err(|_| "boot uptime overflow".to_owned())
}

#[cfg(unix)]
pub(crate) fn verify_unix_server_path_pre(
    addr: &LocalEndpointAddress,
) -> Result<UnixPreFacts, IpcCallError> {
    let LocalEndpointAddress::UnixSocket { path } = addr else {
        return Ok(None);
    };
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(IpcCallError::Unreachable(format!(
                "daemon socket missing: {err}"
            )));
        }
        Err(err) => {
            return Err(IpcCallError::FailClosed(format!(
                "inspect unix socket: {err}"
            )));
        }
        Ok(_) => {}
    }
    let facts = grdr_peer_os::unix_peer::inspect_unix_path_live(path)
        .map_err(|e| IpcCallError::FailClosed(e.to_string()))?;
    Ok(Some(facts))
}

#[cfg(not(unix))]
pub(crate) fn verify_unix_server_path_pre(
    _addr: &LocalEndpointAddress,
) -> Result<UnixPreFacts, IpcCallError> {
    Ok(UnixPreFacts)
}

#[cfg(unix)]
pub(crate) fn verify_unix_server_path_post(
    addr: &LocalEndpointAddress,
    profile: Profile,
    pre: UnixPreFacts,
) -> Result<(), String> {
    let LocalEndpointAddress::UnixSocket { path } = addr else {
        return Ok(());
    };
    let mut facts = pre.ok_or_else(|| "missing unix pre-connect path facts".to_owned())?;
    grdr_peer_os::unix_peer::refresh_unix_path_post_connect(&mut facts, path)
        .map_err(|e| e.to_string())?;
    grdr_wire::endpoint::check_path(
        &facts,
        &PathExpectation {
            profile,
            trusted_owner_uids: vec![0, current_uid()],
            trusted_group_gids: vec![0, current_gid()],
            allow_world_writable_socket_leaf: profile == Profile::Protected,
        },
    )
    .map_err(|e| e.to_string())
}

#[cfg(not(unix))]
pub(crate) fn verify_unix_server_path_post(
    _addr: &LocalEndpointAddress,
    _profile: Profile,
    _pre: UnixPreFacts,
) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
pub(crate) fn probe_guardrails_scm() -> Result<ScmProbeResult, String> {
    let paths = brand_paths()?;
    let refs: Vec<&str> = paths.scm_service_names.iter().map(String::as_str).collect();
    Ok(grdr_peer_os::win_peer::probe_scm_services(&refs))
}

#[cfg(not(windows))]
pub(crate) fn probe_guardrails_scm() -> Result<ScmProbeResult, String> {
    Ok(Vec::new())
}

#[cfg(unix)]
pub(crate) fn extract_server_claims(
    link: &grdr_ipc_os::unix_domain::UnixDomainLink,
    _profile: Profile,
    _pre_scm: &ScmProbeResult,
) -> Result<(OsPeerClaims, u64, PeerHoldGuard), String> {
    let clock = SystemClock::new();
    let boot_uptime_ms = boot_mono_ms(&clock)?;
    let wall_now = clock
        .now_wall()
        .map_err(|e| format!("wall clock unavailable: {e}"))?;
    let wall_unix_us =
        u64::try_from(wall_now.as_microsecond()).map_err(|_| "negative wall clock".to_owned())?;
    let stamp = grdr_peer_os::unix_peer::UnixConnectStamp {
        boot_uptime_ms,
        wall_unix_us,
    };
    let hold = grdr_peer_os::unix_peer::read_unix_socket_peer(link.borrowed_fd(), stamp)
        .map_err(|e| e.to_string())?;
    let claims = hold.claims.clone();
    Ok((OsPeerClaims::Unix(claims), stamp.for_platform(), Some(hold)))
}

#[cfg(windows)]
pub(crate) fn extract_server_claims(
    link: &grdr_ipc_os::windows_pipe::WindowsNamedPipeLink,
    profile: Profile,
    pre_scm: &ScmProbeResult,
) -> Result<(OsPeerClaims, u64, PeerHoldGuard), String> {
    let paths = brand_paths()?;
    let refs: Vec<&str> = paths.scm_service_names.iter().map(String::as_str).collect();
    let connected_at = grdr_peer_os::win_peer::current_filetime_100ns();
    let claims = grdr_peer_os::win_peer::read_windows_pipe_server(
        link.borrowed_handle(),
        profile,
        &refs,
        pre_scm,
    )
    .map_err(|e| e.to_string())?;
    Ok((OsPeerClaims::Windows(claims), connected_at, ()))
}

#[cfg(unix)]
fn current_uid() -> u32 {
    grdr_peer_os::unix_peer::current_effective_ids().map_or(u32::MAX, |ids| ids.0)
}

#[cfg(not(unix))]
fn current_uid() -> u32 {
    0
}

#[cfg(unix)]
fn current_gid() -> u32 {
    grdr_peer_os::unix_peer::current_effective_ids().map_or(u32::MAX, |ids| ids.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_brand_paths_and_embedded_limits_without_fallbacks() {
        let paths = brand_paths().expect("embedded brand paths must load cleanly");
        assert_eq!(paths.short_name, BRAND_SHORT_NAME);
        assert_eq!(
            paths.linux_protected_dirs[0],
            PathBuf::from("/run/guardrails")
        );
        assert_eq!(
            paths.linux_protected_dirs[1],
            PathBuf::from("/var/lib/grdr/state")
        );

        let limits = cli_limits().expect("embedded limits.toml must load cleanly");
        assert!(limits.max_frame_bytes >= 65_536);
        let (ack_ms, total_ms) = ipc_budget_ms().expect("ipc budget");
        assert!(ack_ms > 0 && total_ms >= ack_ms);
    }

    #[test]
    fn endpoint_override_validation_handles_env_http_and_protected_profile() {
        assert_eq!(
            endpoint_env_name(EndpointServiceKind::Local),
            "GRDR_LOCAL_ENDPOINT"
        );
        assert_eq!(
            endpoint_env_name(EndpointServiceKind::Decide),
            "GRDR_DECIDE_ENDPOINT"
        );
        assert!(matches!(
            validate_endpoint_override_with_env(Profile::User, None, Some("http://127.0.0.1:8788")),
            Err(IpcCallError::InvalidUsage(_))
        ));
        assert!(matches!(
            validate_endpoint_override_with_env(
                Profile::Protected,
                None,
                Some("https://127.0.0.1:8788")
            ),
            Err(IpcCallError::InvalidUsage(_))
        ));
        assert!(matches!(
            validate_endpoint_override_with_env(Profile::Protected, None, Some("custom-pipe")),
            Err(IpcCallError::Refused(_))
        ));
        assert_eq!(
            validate_endpoint_override_with_env(Profile::Protected, Some("  "), Some("")),
            Ok(None)
        );
        assert_eq!(
            validate_endpoint_override_with_env(
                Profile::User,
                Some("  /run/user/decide.sock  "),
                Some("http://127.0.0.1:8788")
            ),
            Ok(Some("/run/user/decide.sock".to_owned()))
        );
    }
}
