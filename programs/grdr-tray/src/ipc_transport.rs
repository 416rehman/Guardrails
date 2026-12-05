// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use grdr_ipc_os::LocalEndpointAddress;
use grdr_ipc_os::proto_io::ProtoIpcStream;
use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline, SystemConnector};
use grdr_os_clock::{Clock, SystemClock};
use grdr_peer_os::fs_open::check_no_ancestor_symlinks;
#[cfg(windows)]
use grdr_schema::BrandManifest;
use grdr_ui_model::OsKind;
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
use jiff::Timestamp;

use crate::brand::tray_brand;
use crate::ipc::TrayError;

const MAX_CREDIT_SKIPS: usize = 8;

#[must_use]
pub fn default_data_dir(profile: Profile) -> PathBuf {
    if profile != Profile::Protected
        && let Ok(env_dir) = std::env::var("GRDR_STATE_DIR")
        && !env_dir.trim().is_empty()
    {
        return PathBuf::from(env_dir);
    }
    let Ok(brand) = tray_brand() else {
        return PathBuf::new();
    };
    #[cfg(windows)]
    {
        let short_name = &brand.identity.short_name;
        if profile != Profile::Protected
            && let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return PathBuf::from(local).join(short_name).join("data");
        }
        windows_protected_data_dir(short_name)
    }
    #[cfg(not(windows))]
    {
        let dir_name = crate::brand::unix_dir_name(brand);
        if profile != Profile::Protected
            && let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".local/state")
                .join(&dir_name)
                .join("data");
        }
        PathBuf::from("/var/lib").join(dir_name)
    }
}

#[cfg(windows)]
fn windows_protected_data_dir(short_name: &str) -> PathBuf {
    PathBuf::from(r"C:\ProgramData")
        .join(short_name)
        .join("data")
}

#[cfg(windows)]
fn windows_scm_services() -> Vec<String> {
    tray_brand()
        .map(BrandManifest::windows_scm_services)
        .unwrap_or_default()
}

#[must_use]
pub fn current_os_kind() -> OsKind {
    OsKind::from_os_str(std::env::consts::OS)
}

#[must_use]
pub fn detect_agent_caller() -> bool {
    grdr_agents::lineage::caller_in_agent_lineage()
}

#[must_use]
pub fn current_platform() -> PlatformKind {
    if cfg!(target_os = "windows") {
        PlatformKind::Windows
    } else if cfg!(target_os = "macos") {
        PlatformKind::MacOs
    } else {
        PlatformKind::Linux
    }
}

#[must_use]
pub fn detect_profile(explicit: Option<Profile>) -> Profile {
    if let Some(p) = explicit {
        return p;
    }
    let Ok(brand) = tray_brand() else {
        return Profile::Protected;
    };
    #[cfg(windows)]
    {
        let names = brand.windows_scm_services();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        if grdr_peer_os::win_peer::probe_scm_services(&refs)
            .into_iter()
            .any(|p| p.is_some())
            || trusted_protected_dir_exists(&windows_protected_data_dir(&brand.identity.short_name))
        {
            return Profile::Protected;
        }
    }
    #[cfg(unix)]
    {
        let dir_name = crate::brand::unix_dir_name(brand);
        let mut protected = vec![
            PathBuf::from("/run").join(&dir_name),
            PathBuf::from("/var/lib").join(&dir_name),
        ];
        if cfg!(target_os = "macos") {
            protected.push(
                PathBuf::from("/Library/Application Support").join(&brand.identity.namespace),
            );
        }
        if protected
            .iter()
            .any(|dir| trusted_protected_dir_exists(dir))
        {
            return Profile::Protected;
        }
    }
    Profile::User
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

pub fn send_local_command(
    profile: Profile,
    endpoint_override: Option<&str>,
    kind: LocalCommandKind,
    argument: String,
    payload: Vec<u8>,
    limit: u32,
) -> Result<LocalResponseFrame, TrayError> {
    if profile == Profile::Protected && endpoint_override.is_some() {
        return Err(TrayError::DaemonIpc(
            "Protected profile prohibits local endpoint overrides".to_owned(),
        ));
    }
    let addr = resolve_local_endpoint(profile, endpoint_override)?;
    let policy = client_identity_policy(profile)?;
    let limits = embedded_limits().map_err(|e| TrayError::DaemonIpc(e.to_string()))?;
    let max_frame_bytes = embedded_max_frame_bytes().unwrap_or(limits.max_frame_bytes);
    let clock = SystemClock::new();
    let read_timeout = Duration::from_millis(limits.read_timeout_ms);
    let deadline =
        IpcDeadline::from_millis_capped(limits.connect_timeout_ms, limits.read_timeout_ms);
    let ts = FixedTimestampSource::new(clock.now_wall().unwrap_or(Timestamp::UNIX_EPOCH));

    #[cfg(unix)]
    let (pre_facts, expectation) = match &addr {
        LocalEndpointAddress::UnixSocket { path } => {
            let exp = unix_path_expectation(profile)?;
            let facts = grdr_peer_os::unix_peer::inspect_unix_path_live(path).map_err(|e| {
                TrayError::DaemonIpc(format!("inspect Unix endpoint before connect: {e}"))
            })?;
            let mut pre_check = facts.clone();
            grdr_peer_os::unix_peer::refresh_unix_path_post_connect(&mut pre_check, path).map_err(
                |e| TrayError::DaemonIpc(format!("inspect Unix endpoint before connect: {e}")),
            )?;
            check_path(&pre_check, &exp).map_err(|e| {
                TrayError::DaemonIpc(format!("unsafe Unix endpoint before connect: {e}"))
            })?;
            (Some(facts), Some(exp))
        }
        LocalEndpointAddress::WindowsPipe { .. } => (None, None),
    };

    #[cfg(windows)]
    let scm_names = windows_scm_services();
    #[cfg(windows)]
    let scm_refs: Vec<&str> = scm_names.iter().map(String::as_str).collect();
    #[cfg(windows)]
    let pre_scm = grdr_peer_os::win_peer::probe_scm_services(&scm_refs);
    let link = SystemConnector::default()
        .connect(&addr, deadline, &ts)
        .map_err(|e| TrayError::DaemonIpc(format!("daemon offline: {e}")))?;

    #[cfg(unix)]
    if let (LocalEndpointAddress::UnixSocket { path }, Some(mut facts), Some(exp)) =
        (&addr, pre_facts, expectation)
    {
        grdr_peer_os::unix_peer::refresh_unix_path_post_connect(&mut facts, path).map_err(|e| {
            TrayError::DaemonIpc(format!("inspect Unix endpoint after connect: {e}"))
        })?;
        check_path(&facts, &exp)
            .map_err(|e| TrayError::DaemonIpc(format!("Unix endpoint TOCTOU check failed: {e}")))?;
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
        .map_err(|e| TrayError::DaemonIpc(format!("read Windows peer claims: {e}")))?;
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
            .map_err(|e| TrayError::DaemonIpc(format!("read Unix peer claims: {e}")))?;
        let claims = hold.claims.clone();
        (OsPeerClaims::Unix(claims), stamp.for_platform(), Some(hold))
    };

    let mut nonce = [0u8; 32];
    fill_random_bytes(&mut nonce)
        .map_err(|e| TrayError::DaemonIpc(format!("nonce entropy failed: {e}")))?;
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
        ProtoIpcStream::with_timeouts(link, read_timeout, read_timeout),
        &claims,
        connected_ticks,
        &policy,
        hello,
        max_frame_bytes,
    )
    .map_err(|e| TrayError::DaemonIpc(format!("daemon peer auth failed: {e}")))?;

    let mono_ms = clock
        .boot_uptime()
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let req = LocalRequestFrame {
        request_id: format!("tray-{}-{mono_ms}", std::process::id()),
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
    .map_err(|e| TrayError::DaemonIpc(format!("send local request: {e}")))?;

    for _ in 0..MAX_CREDIT_SKIPS {
        let reply = chan
            .recv_frame()
            .map_err(|e| TrayError::DaemonIpc(format!("recv local response: {e}")))?;
        match reply.payload {
            Some(WirePayload::CreditGrant(_)) => continue,
            Some(WirePayload::LocalResponse(frame)) => return Ok(frame),
            Some(WirePayload::Error(err)) => {
                return Err(TrayError::DaemonIpc(format!(
                    "{}: {}",
                    err.code, err.message
                )));
            }
            _ => {
                return Err(TrayError::DaemonIpc(
                    "unexpected IPC response frame".to_owned(),
                ));
            }
        }
    }
    Err(TrayError::DaemonIpc(
        "too many credit frames before response".to_owned(),
    ))
}

fn resolve_local_endpoint(
    profile: Profile,
    endpoint_override: Option<&str>,
) -> Result<LocalEndpointAddress, TrayError> {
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
    if profile != Profile::Protected
        && let Some(raw) = endpoint_override
    {
        if cfg!(windows) {
            overrides.env_override_pipe_name = Some(raw.to_owned());
        } else {
            overrides.env_override_unix_path = Some(PathBuf::from(raw));
        }
    }
    let resolved = resolve_endpoint(
        EndpointServiceKind::Local,
        profile,
        &overrides,
        current_platform(),
    )
    .map_err(|e| TrayError::DaemonIpc(e.to_string()))?;
    if cfg!(windows) {
        resolved
            .pipe_name
            .map(|pipe_name| LocalEndpointAddress::WindowsPipe { pipe_name })
            .ok_or_else(|| TrayError::DaemonIpc("missing resolved Windows pipe".to_owned()))
    } else {
        resolved
            .unix_path
            .map(|path| LocalEndpointAddress::UnixSocket { path })
            .ok_or_else(|| TrayError::DaemonIpc("missing resolved Unix socket".to_owned()))
    }
}

#[cfg(unix)]
fn unix_path_expectation(profile: Profile) -> Result<PathExpectation, TrayError> {
    let (uid, gid) = grdr_peer_os::unix_peer::current_effective_ids()
        .ok_or_else(|| TrayError::DaemonIpc("unable to resolve uid".to_owned()))?;
    Ok(PathExpectation {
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
        allow_world_writable_socket_leaf: false,
    })
}

fn client_identity_policy(profile: Profile) -> Result<ClientIdentityPolicy, TrayError> {
    #[cfg(windows)]
    let expected_windows_sids = if profile == Profile::Protected {
        vec![
            "S-1-5-18".to_owned(),
            "S-1-5-19".to_owned(),
            "S-1-5-20".to_owned(),
        ]
    } else {
        vec![
            grdr_peer_os::win_peer::current_process_sid()
                .map_err(|e| TrayError::DaemonIpc(format!("unable to resolve SID: {e}")))?,
        ]
    };
    #[cfg(not(windows))]
    let expected_windows_sids = Vec::new();

    #[cfg(unix)]
    let current_uid = grdr_peer_os::unix_peer::current_effective_ids()
        .map(|ids| ids.0)
        .ok_or_else(|| TrayError::DaemonIpc("unable to resolve uid".to_owned()))?;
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
