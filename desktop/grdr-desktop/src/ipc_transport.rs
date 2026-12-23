// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Path, PathBuf};
use std::time::Duration;

use grdr_ipc_os::LocalEndpointAddress;
use grdr_ipc_os::proto_io::ProtoIpcStream;
use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline, SystemConnector};
use grdr_os_clock::{Clock, SystemClock};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, verify_open_file_trust,
};
use grdr_ui_model::{InstallProfile, OsKind};
use grdr_wire::endpoint::{EndpointOverrides, PlatformKind, resolve_endpoint};
#[cfg(unix)]
use grdr_wire::endpoint::{PathExpectation, check_path};
use grdr_wire::fill_random_bytes;
use grdr_wire::frame::{IPC_WIRE_VERSION, WireFrame, WirePayload, embedded_max_frame_bytes};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{
    ChannelProfileKind, EndpointServiceKind, HelloFrame, LocalCommandKind, LocalRequestFrame,
    LocalResponseFrame,
};
use grdr_wire::peer_auth::{ClientIdentityPolicy, OsPeerClaims, Profile, open};

const MAX_CREDIT_SKIPS: usize = 8;

#[must_use]
pub fn current_os_kind() -> OsKind {
    OsKind::from_os_str(std::env::consts::OS)
}

#[must_use]
pub fn detect_hostname() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME", "HOST"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    "local-host".to_owned()
}

#[must_use]
pub fn detect_profile() -> InstallProfile {
    #[cfg(windows)]
    {
        let Ok(scm_names) = grdr_wire::windows_identity::declared_scm_probe_names() else {
            return InstallProfile::Protected;
        };
        let Some(dirs) = grdr_wire::data_dirs::data_dirs(Profile::Protected) else {
            return InstallProfile::Protected;
        };
        let refs: Vec<&str> = scm_names.iter().map(String::as_str).collect();
        if grdr_peer_os::win_peer::probe_scm_services(&refs)
            .into_iter()
            .any(|p| p.is_some())
            || trusted_protected_dir_exists(&dirs.data_dir)
        {
            return InstallProfile::Protected;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if trusted_protected_dir_exists(Path::new("/Library/Application Support/grdr"))
            || trusted_protected_dir_exists(Path::new("/var/lib/guardrails"))
        {
            return InstallProfile::Protected;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if trusted_protected_dir_exists(Path::new("/run/guardrails"))
            || trusted_protected_dir_exists(Path::new("/var/lib/guardrails"))
        {
            return InstallProfile::Protected;
        }
    }
    InstallProfile::User
}

fn trusted_protected_dir_exists(path: &Path) -> bool {
    if check_no_ancestor_symlinks(path).is_err() {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.uid() == 0 && (meta.mode() & 0o022) == 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn resolve_sibling_binary(name: &str, profile: InstallProfile) -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("failed locating current desktop executable: {e}"))?;
    let parent = exe
        .parent()
        .ok_or_else(|| "missing executable parent directory".to_owned())?;
    let file_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let candidate = parent.join(file_name);
    let file =
        open_nofollow_file(&candidate, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
            format!(
                "trusted sibling binary `{}` unavailable: {e}",
                candidate.display()
            )
        })?;
    verify_open_file_trust(&file, profile == InstallProfile::Protected).map_err(|e| {
        format!(
            "sibling binary `{}` failed trust check: {e}",
            candidate.display()
        )
    })?;
    Ok(candidate)
}

pub fn resolve_approver_binary(profile: InstallProfile) -> Result<PathBuf, String> {
    let brand = grdr_schema::brand::embedded().map_err(|err| err.to_string())?;
    let binary = format!("{}-approve", brand.identity.namespace);
    resolve_sibling_binary(&binary, profile)
}

#[must_use]
pub fn detect_agent_caller() -> bool {
    grdr_agents::lineage::caller_in_agent_lineage()
}

#[must_use]
pub fn to_wire_profile(profile: InstallProfile) -> Profile {
    match profile {
        InstallProfile::Protected => Profile::Protected,
        InstallProfile::User => Profile::User,
    }
}

fn current_platform() -> PlatformKind {
    if cfg!(target_os = "windows") {
        PlatformKind::Windows
    } else if cfg!(target_os = "macos") {
        PlatformKind::MacOs
    } else {
        PlatformKind::Linux
    }
}

pub fn send_local_command(
    profile: Profile,
    kind: LocalCommandKind,
    argument: String,
    payload: Vec<u8>,
    limit: u32,
) -> Result<LocalResponseFrame, String> {
    let overrides = EndpointOverrides {
        home_dir: std::env::var_os("HOME").map(PathBuf::from),
        xdg_runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        local_app_data: std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
        #[cfg(windows)]
        windows_user_sid: (profile != Profile::Protected)
            .then(|| grdr_peer_os::win_peer::current_process_sid().ok())
            .flatten(),
        ..EndpointOverrides::default()
    };
    let resolved = resolve_endpoint(
        EndpointServiceKind::Local,
        profile,
        &overrides,
        current_platform(),
    )
    .map_err(|e| e.to_string())?;
    let addr = if cfg!(windows) {
        resolved
            .pipe_name
            .map(|pipe_name| LocalEndpointAddress::WindowsPipe { pipe_name })
            .ok_or_else(|| "missing Windows local pipe".to_owned())?
    } else {
        resolved
            .unix_path
            .map(|path| LocalEndpointAddress::UnixSocket { path })
            .ok_or_else(|| "missing Unix local socket".to_owned())?
    };

    let policy = client_identity_policy(profile)?;
    let limits = embedded_limits().map_err(|e| e.to_string())?;
    let max_frame_bytes = embedded_max_frame_bytes().unwrap_or(limits.max_frame_bytes);
    let clock = SystemClock::new();
    let timeout = Duration::from_millis(limits.read_timeout_ms);
    let deadline =
        IpcDeadline::from_millis_capped(limits.connect_timeout_ms, limits.read_timeout_ms);
    let wall = clock.now_wall().map_err(|e| e.to_string())?;
    let ts = FixedTimestampSource::new(wall);

    #[cfg(unix)]
    let (pre_facts, expectation) = match &addr {
        LocalEndpointAddress::UnixSocket { path } => {
            let (uid, gid) = grdr_peer_os::unix_peer::current_effective_ids()
                .ok_or_else(|| "unable to resolve uid".to_owned())?;
            let exp = PathExpectation {
                profile,
                trusted_owner_uids: if profile == Profile::Protected {
                    vec![0]
                } else {
                    vec![uid, 0]
                },
                trusted_group_gids: if profile == Profile::Protected {
                    vec![0]
                } else {
                    vec![0, gid]
                },
                allow_world_writable_socket_leaf: profile == Profile::Protected,
            };
            let facts = grdr_peer_os::unix_peer::inspect_unix_path_live(path)
                .map_err(|e| format!("inspect Unix endpoint before connect: {e}"))?;
            let mut pre_check = facts.clone();
            grdr_peer_os::unix_peer::refresh_unix_path_post_connect(&mut pre_check, path)
                .map_err(|e| format!("inspect Unix endpoint before connect: {e}"))?;
            check_path(&pre_check, &exp)
                .map_err(|e| format!("unsafe Unix endpoint before connect: {e}"))?;
            (Some(facts), Some(exp))
        }
        LocalEndpointAddress::WindowsPipe { .. } => (None, None),
    };

    #[cfg(windows)]
    let scm_names = grdr_wire::windows_identity::declared_scm_probe_names()?;
    #[cfg(windows)]
    let scm_refs: Vec<&str> = scm_names.iter().map(String::as_str).collect();
    #[cfg(windows)]
    let pre_scm = grdr_peer_os::win_peer::probe_scm_services(&scm_refs);
    let link = SystemConnector::default()
        .connect(&addr, deadline, &ts)
        .map_err(|e| format!("local daemon unreachable ({e})"))?;

    #[cfg(unix)]
    if let (LocalEndpointAddress::UnixSocket { path }, Some(mut facts), Some(exp)) =
        (&addr, pre_facts, expectation)
    {
        grdr_peer_os::unix_peer::refresh_unix_path_post_connect(&mut facts, path)
            .map_err(|e| format!("inspect Unix endpoint after connect: {e}"))?;
        check_path(&facts, &exp).map_err(|e| format!("Unix endpoint TOCTOU check failed: {e}"))?;
    }

    #[cfg(windows)]
    let (claims, connected_ticks) = {
        let connected_at = grdr_peer_os::win_peer::current_filetime_100ns();
        let claims = grdr_peer_os::win_peer::read_windows_pipe_server(
            link.borrowed_handle(),
            profile,
            &scm_refs,
            &pre_scm,
        )
        .map_err(|e| format!("read Windows peer claims: {e}"))?;
        (OsPeerClaims::Windows(claims), connected_at)
    };
    #[cfg(unix)]
    let (claims, connected_ticks, _hold) = {
        let stamp = grdr_peer_os::unix_peer::UnixConnectStamp {
            boot_uptime_ms: clock
                .boot_uptime()
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            wall_unix_us: clock
                .now_wall()
                .ok()
                .and_then(|t| u64::try_from(t.as_microsecond()).ok())
                .unwrap_or(0),
        };
        let hold = grdr_peer_os::unix_peer::read_unix_socket_peer(link.borrowed_fd(), stamp)
            .map_err(|e| format!("read Unix peer claims: {e}"))?;
        let claims = hold.claims.clone();
        (OsPeerClaims::Unix(claims), stamp.for_platform(), Some(hold))
    };

    let mut nonce = [0u8; 32];
    fill_random_bytes(&mut nonce).map_err(|e| format!("nonce rng failed: {e}"))?;
    let hello = HelloFrame {
        protocol_version: IPC_WIRE_VERSION,
        service: EndpointServiceKind::Local as i32,
        profile: match profile {
            Profile::Protected => ChannelProfileKind::Protected as i32,
            Profile::User => ChannelProfileKind::User as i32,
            Profile::Inherited => ChannelProfileKind::Inherited as i32,
        },
        client_nonce: nonce.to_vec(),
        pid: std::process::id(),
        capabilities: vec!["local.v1".to_owned()],
    };
    let (mut chan, _ready) = open(
        ProtoIpcStream::with_timeouts(link, timeout, timeout),
        &claims,
        connected_ticks,
        &policy,
        hello,
        max_frame_bytes,
    )
    .map_err(|e| format!("daemon peer auth failed: {e}"))?;

    let mono_ms = clock
        .boot_uptime()
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let req = LocalRequestFrame {
        request_id: format!("desk-{}-{mono_ms}", std::process::id()),
        kind: kind as i32,
        argument,
        payload,
        limit,
    };
    chan.send_frame(WireFrame::with_payload(
        1,
        1,
        WirePayload::LocalRequest(req),
    ))
    .map_err(|e| format!("send request failed: {e}"))?;

    for _ in 0..MAX_CREDIT_SKIPS {
        let reply = chan
            .recv_frame()
            .map_err(|e| format!("recv reply failed: {e}"))?;
        match reply.payload {
            Some(WirePayload::CreditGrant(_)) => continue,
            Some(WirePayload::LocalResponse(frame)) => return Ok(frame),
            Some(WirePayload::Error(err)) => {
                return Err(format!("{}: {}", err.code, err.message));
            }
            _ => return Err("unexpected daemon response payload".to_owned()),
        }
    }
    Err("too many credit frames before reply".to_owned())
}

fn client_identity_policy(profile: Profile) -> Result<ClientIdentityPolicy, String> {
    #[cfg(windows)]
    let expected_windows_sids = if profile == Profile::Protected {
        grdr_wire::windows_identity::protected_daemon_expected_sids()?
    } else {
        vec![
            grdr_peer_os::win_peer::current_process_sid()
                .map_err(|e| format!("unable to read Windows SID: {e}"))?,
        ]
    };
    #[cfg(not(windows))]
    let expected_windows_sids = Vec::new();

    #[cfg(unix)]
    let current_uid = grdr_peer_os::unix_peer::current_effective_ids()
        .map(|ids| ids.0)
        .ok_or_else(|| "unable to read effective uid".to_owned())?;
    #[cfg(not(unix))]
    let current_uid = 0;

    Ok(ClientIdentityPolicy {
        profile,
        allowed_server_uids: if profile == Profile::Protected {
            vec![0]
        } else {
            vec![current_uid, 0]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_client_policy_uses_declared_daemon_sids_only() {
        let policy = client_identity_policy(Profile::Protected).expect("protected policy");
        #[cfg(windows)]
        {
            let expected = grdr_wire::windows_identity::protected_daemon_expected_sids()
                .expect("declared daemon sids");
            assert_eq!(policy.expected_windows_sids, expected);
            assert!(
                !policy
                    .expected_windows_sids
                    .contains(&"S-1-5-19".to_owned())
            );
            assert!(
                !policy
                    .expected_windows_sids
                    .contains(&"S-1-5-20".to_owned())
            );
        }
        #[cfg(not(windows))]
        assert!(policy.expected_windows_sids.is_empty());
    }

    #[test]
    fn protected_windows_probe_uses_declared_brand_data_dir_and_scm_names() {
        let dirs = grdr_wire::data_dirs::data_dirs(Profile::Protected).expect("data_dirs");
        #[cfg(windows)]
        assert_eq!(dirs.data_dir, PathBuf::from(r"C:\ProgramData\grdr"));
        #[cfg(not(windows))]
        assert!(dirs.data_dir.to_string_lossy().contains("grdr"));
        let scm_names =
            grdr_wire::windows_identity::declared_scm_probe_names().expect("scm probe names");
        assert_eq!(scm_names.first().map(String::as_str), Some("grdr-daemon"));
    }
}
