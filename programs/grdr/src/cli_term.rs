// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};

use grdr_model::InstallProfile;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, verify_open_file_trust,
};
use grdr_schema::special_actions::{FREEZE_TARGET, SpecialActionClass, special_action_class};

pub const TERM_KEY_WIDTH: usize = 16;
pub const TERM_MAX_COL: usize = 80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitStatusCode {
    Success = 0,
    NegativeAnswer = 1,
    Usage = 2,
    ProposalCreated = 3,
    Refused = 4,
    Unreachable = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerOrigin {
    HumanTerminal,
    AgentLineage,
}

#[derive(Clone, Debug)]
pub struct TermKit {
    pub color: bool,
}

/// Why a rule mode change did not happen: the daemon could not be reached, or it answered and
/// did not apply the mode asked for.
#[derive(Debug)]
pub enum ModeApplyError {
    Unreachable(String),
    Refused(String),
}

impl CallerOrigin {
    /// Who is calling, by the one shared agent-lineage rule.
    #[must_use]
    pub fn current() -> Self {
        if crate::lineage::caller_in_agent_lineage() {
            Self::AgentLineage
        } else {
            Self::HumanTerminal
        }
    }
}

impl ExitStatusCode {
    #[must_use]
    pub fn into_exit_code(self) -> std::process::ExitCode {
        std::process::ExitCode::from(self as u8)
    }
}

impl TermKit {
    #[must_use]
    pub fn new(plain: bool) -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some();
        let is_tty = std::io::stdout().is_terminal();
        Self {
            color: !plain && !no_color && is_tty,
        }
    }

    #[must_use]
    pub fn kv(&self, label: &str, value: &str) -> String {
        let clean_val = grdr_strings::sanitize_untrusted_text(value);
        let max_val = TERM_MAX_COL.saturating_sub(TERM_KEY_WIDTH.saturating_add(1));
        let truncated: String = clean_val.chars().take(max_val).collect();
        format!("{label:<TERM_KEY_WIDTH$} {truncated}")
    }

    #[must_use]
    pub fn badge(&self, kind: &str) -> String {
        let upper = kind.to_ascii_uppercase();
        if !self.color {
            return format!("[{upper}]");
        }
        let code = match upper.as_str() {
            "ALLOW" | "OK" | "PROTECTED" => "32",
            "ASK" | "STEP_UP" | "WARN" | "PROPOSAL" => "33",
            "DENY" | "BLOCK" | "ERROR" => "31",
            _ => "36",
        };
        format!("\x1b[{code}m[{upper}]\x1b[0m")
    }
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

pub fn resolve_sibling_binary(name: &str) -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("failed locating current grdr executable: {e}"))?;
    let parent = crate::version_install::canonical_exe_bin_dir(&exe)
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
    let protected = detect_install_profile() == InstallProfile::Protected;
    verify_open_file_trust(&file, protected).map_err(|e| {
        format!(
            "sibling binary `{}` failed trust verification: {e}",
            candidate.display()
        )
    })?;
    Ok(candidate)
}

pub fn spawn_sibling_widening_prompt(
    rule_id: &str,
    canonical_call: &str,
    why: &str,
    extra_args: &[String],
) -> Result<bool, String> {
    let bin = resolve_sibling_binary("grdr-approve")?;
    let kill_switch = special_action_class(rule_id) == Some(SpecialActionClass::KillSwitch);
    let status = std::process::Command::new(bin)
        .args([
            "--kind",
            "confirm-widening",
            "--rule-id",
            rule_id,
            "--canonical-call",
            canonical_call,
            "--why",
            why,
        ])
        .args(
            kill_switch
                .then_some(["--target-pattern", FREEZE_TARGET])
                .into_iter()
                .flatten(),
        )
        .args(extra_args)
        .status()
        .map_err(|e| format!("failed launching grdr-approve: {e}"))?;
    if status.success() {
        return Ok(true);
    }
    if status.code() == Some(1) {
        return Ok(false);
    }
    Err(format!("grdr-approve exited with {status}"))
}

#[must_use]
pub fn detect_wire_profile() -> grdr_wire::peer_auth::Profile {
    match detect_install_profile() {
        InstallProfile::Protected => grdr_wire::peer_auth::Profile::Protected,
        InstallProfile::User => grdr_wire::peer_auth::Profile::User,
    }
}

/// Asks the daemon to set a rule's mode and returns the mode it reports holding afterwards. The
/// change counts as done only when that mode is the one asked for.
pub fn apply_mode_via_daemon_ipc(rule: &str, mode_label: &str) -> Result<String, ModeApplyError> {
    use grdr_wire::messages::{LocalCommandKind, RuleModeAppliedFrame, SetRuleModeFrame};

    let payload = SetRuleModeFrame::request_payload(rule, mode_label);
    let response = send_daemon_ipc(LocalCommandKind::SetRuleMode, String::new(), payload, 0)
        .map_err(ModeApplyError::Unreachable)?;
    RuleModeAppliedFrame::confirm(&response, rule, mode_label)
        .map(|applied| applied.effective_mode)
        .map_err(ModeApplyError::Refused)
}

pub fn send_daemon_ipc(
    kind: grdr_wire::messages::LocalCommandKind,
    argument: String,
    payload: Vec<u8>,
    limit: u32,
) -> Result<grdr_wire::messages::LocalResponseFrame, String> {
    use grdr_ipc_os::LocalEndpointAddress;
    use grdr_ipc_os::proto_io::ProtoIpcStream;
    use grdr_ipc_os::transport::{Connector, FixedTimestampSource, IpcDeadline, SystemConnector};
    use grdr_os_clock::{Clock, SystemClock};
    use grdr_wire::endpoint::{EndpointOverrides, PlatformKind, resolve_endpoint};
    use grdr_wire::fill_random_bytes;
    use grdr_wire::frame::{IPC_WIRE_VERSION, WireFrame, WirePayload, embedded_max_frame_bytes};
    use grdr_wire::limits::embedded_limits;
    use grdr_wire::messages::{
        ChannelProfileKind, EndpointServiceKind, HelloFrame, LocalRequestFrame,
    };
    use grdr_wire::peer_auth::{ClientIdentityPolicy, OsPeerClaims, Profile, open};

    const MAX_CREDIT_SKIPS: usize = 8;

    let profile = detect_wire_profile();
    let platform = if cfg!(target_os = "windows") {
        PlatformKind::Windows
    } else if cfg!(target_os = "macos") {
        PlatformKind::MacOs
    } else {
        PlatformKind::Linux
    };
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
    let resolved = resolve_endpoint(EndpointServiceKind::Local, profile, &overrides, platform)
        .map_err(|e| e.to_string())?;
    let addr = if cfg!(windows) {
        resolved
            .pipe_name
            .map(|pipe_name| LocalEndpointAddress::WindowsPipe { pipe_name })
            .ok_or_else(|| "missing resolved Windows pipe".to_owned())?
    } else {
        resolved
            .unix_path
            .map(|path| LocalEndpointAddress::UnixSocket { path })
            .ok_or_else(|| "missing resolved Unix socket".to_owned())?
    };

    #[cfg(windows)]
    let expected_windows_sids = if profile == Profile::Protected {
        grdr_wire::windows_identity::protected_daemon_expected_sids()?
    } else {
        vec![
            grdr_peer_os::win_peer::current_process_sid()
                .map_err(|e| format!("unable to resolve SID: {e}"))?,
        ]
    };
    #[cfg(not(windows))]
    let expected_windows_sids = Vec::new();
    #[cfg(unix)]
    let (current_uid, current_gid) = grdr_peer_os::unix_peer::current_effective_ids()
        .ok_or_else(|| "unable to resolve uid".to_owned())?;
    #[cfg(not(unix))]
    let current_uid = 0;

    let policy = ClientIdentityPolicy {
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
    };

    let limits = embedded_limits().map_err(|e| e.to_string())?;
    let max_frame_bytes = embedded_max_frame_bytes().unwrap_or(limits.max_frame_bytes);
    let clock = SystemClock::new();
    let read_timeout = std::time::Duration::from_millis(limits.read_timeout_ms);
    let deadline =
        IpcDeadline::from_millis_capped(limits.connect_timeout_ms, limits.read_timeout_ms);
    let ts = FixedTimestampSource::new(clock.now_wall().unwrap_or(jiff::Timestamp::UNIX_EPOCH));

    #[cfg(unix)]
    let (pre_facts, expectation) = match &addr {
        LocalEndpointAddress::UnixSocket { path } => {
            let exp = grdr_wire::endpoint::PathExpectation {
                profile,
                trusted_owner_uids: if profile == Profile::Protected {
                    vec![0]
                } else {
                    vec![current_uid, 0]
                },
                trusted_group_gids: if profile == Profile::Protected {
                    vec![0]
                } else {
                    vec![0, current_gid]
                },
                allow_world_writable_socket_leaf: profile == Profile::Protected,
            };
            let facts = grdr_peer_os::unix_peer::inspect_unix_path_live(path)
                .map_err(|e| format!("inspect Unix endpoint before connect: {e}"))?;
            let mut pre_check = facts.clone();
            grdr_peer_os::unix_peer::refresh_unix_path_post_connect(&mut pre_check, path)
                .map_err(|e| format!("inspect Unix endpoint before connect: {e}"))?;
            grdr_wire::endpoint::check_path(&pre_check, &exp)
                .map_err(|e| format!("unsafe Unix endpoint before connect: {e}"))?;
            (Some(facts), Some(exp))
        }
        LocalEndpointAddress::WindowsPipe { .. } => (None, None),
    };

    #[cfg(windows)]
    let scm_names = crate::brand::brand_paths()?.scm_service_names;
    #[cfg(windows)]
    let scm_refs: Vec<&str> = scm_names.iter().map(String::as_str).collect();
    #[cfg(windows)]
    let pre_scm = grdr_peer_os::win_peer::probe_scm_services(&scm_refs);
    let link = SystemConnector::default()
        .connect(&addr, deadline, &ts)
        .map_err(|e| format!("daemon offline: {e}"))?;

    #[cfg(unix)]
    if let (LocalEndpointAddress::UnixSocket { path }, Some(mut facts), Some(exp)) =
        (&addr, pre_facts, expectation)
    {
        grdr_peer_os::unix_peer::refresh_unix_path_post_connect(&mut facts, path)
            .map_err(|e| format!("inspect Unix endpoint after connect: {e}"))?;
        grdr_wire::endpoint::check_path(&facts, &exp)
            .map_err(|e| format!("Unix endpoint TOCTOU check failed: {e}"))?;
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
    fill_random_bytes(&mut nonce).map_err(|e| format!("nonce entropy failed: {e}"))?;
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
    .map_err(|e| format!("daemon peer auth failed: {e}"))?;

    let mono_ms = clock
        .boot_uptime()
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let req = LocalRequestFrame {
        request_id: format!("cli-{}-{mono_ms}", std::process::id()),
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
    .map_err(|e| format!("send local request: {e}"))?;

    for _ in 0..MAX_CREDIT_SKIPS {
        let reply = chan
            .recv_frame()
            .map_err(|e| format!("recv local response: {e}"))?;
        match reply.payload {
            Some(WirePayload::CreditGrant(_)) => continue,
            Some(WirePayload::LocalResponse(frame)) => return Ok(frame),
            Some(WirePayload::Error(err)) => {
                return Err(format!("{}: {}", err.code, err.message));
            }
            _ => return Err("unexpected IPC response frame".to_owned()),
        }
    }
    Err("too many credit frames before response".to_owned())
}

#[must_use]
pub fn detect_install_profile() -> InstallProfile {
    #[cfg(windows)]
    {
        let Ok(paths) = crate::brand::brand_paths() else {
            return InstallProfile::Protected;
        };
        let Some(dirs) = grdr_wire::data_dirs::data_dirs(grdr_wire::peer_auth::Profile::Protected)
        else {
            return InstallProfile::Protected;
        };
        let refs: Vec<&str> = paths.scm_service_names.iter().map(String::as_str).collect();
        if grdr_peer_os::win_peer::probe_scm_services(&refs)
            .into_iter()
            .any(|p| p.is_some())
            || trusted_protected_dir_exists(&dirs.data_dir)
            || trusted_protected_dir_exists(&dirs.state_dir)
        {
            return InstallProfile::Protected;
        }
    }
    #[cfg(target_os = "macos")]
    {
        let brand_hit = crate::brand::brand_paths().is_ok_and(|paths| {
            paths
                .macos_protected_dirs
                .iter()
                .any(|dir| trusted_protected_dir_exists(dir))
        });
        if brand_hit || trusted_protected_dir_exists(Path::new("/var/lib/guardrails")) {
            return InstallProfile::Protected;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let brand_hit = crate::brand::brand_paths().is_ok_and(|paths| {
            paths
                .linux_protected_dirs
                .iter()
                .any(|dir| trusted_protected_dir_exists(dir))
        });
        if brand_hit || trusted_protected_dir_exists(Path::new("/var/lib/guardrails")) {
            return InstallProfile::Protected;
        }
    }
    InstallProfile::User
}
