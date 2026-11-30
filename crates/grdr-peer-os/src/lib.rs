// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub mod decision;
pub mod fs_open;
pub mod lineage;
pub mod lineage_probe;
pub mod local_fs;
pub mod path_check;
mod scm_probe;
#[cfg(target_os = "linux")]
mod unix_adopt;
pub mod unix_path;
pub mod unix_peer;
#[cfg(windows)]
mod win_acl;
#[cfg(windows)]
mod win_cmdline;
#[cfg(windows)]
pub mod win_job;
#[cfg(windows)]
mod win_owner;
pub mod win_peer;
#[cfg(windows)]
mod win_proc;
#[cfg(windows)]
mod win_tcb;
#[cfg(windows)]
mod win_tcb_signer;
#[cfg(windows)]
mod win_tcb_sys;
#[cfg(windows)]
mod win_tcb_trust;
#[cfg(windows)]
mod win_token;
#[cfg(windows)]
mod win_toolhelp;

use std::collections::BTreeSet;
use std::path::Path;

/// The signed-in user's Windows language tag such as `de-DE`.
#[cfg(windows)]
#[must_use]
pub fn windows_user_locale_tag() -> Option<String> {
    win_tcb_sys::user_locale_name()
}

/// `powershell.exe` under the Windows system directory, opened without following links and
/// checked for a trusted owner and ACL. Call it directly before spawning the child.
#[cfg(windows)]
pub fn trusted_windows_powershell() -> Result<std::path::PathBuf, PeerError> {
    let system32 = windows_system_directory()?;
    let path = std::path::PathBuf::from(system32)
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let file = fs_open::open_nofollow_file(&path, fs_open::OpenNofollowAccess::ReadOnly, 0o600)?;
    fs_open::verify_open_file_trust(&file, true)?;
    Ok(path)
}

/// The Windows system directory from `GetSystemDirectoryW`, never from the environment.
#[cfg(windows)]
pub fn windows_system_directory() -> Result<String, PeerError> {
    win_tcb_sys::system32_directory()
}

use grdr_model::CodedError;

pub use decision::{
    ExeIdentity, HiddenProcess, MacOsAuditToken, OwnerClass, ParentChainNode, PeerAuthDecision,
    PeerAuthPolicy, PeerCredentials, PeerEvidence, PeerObservation, PeerRefusal, PrincipalPolicy,
    ProcessHold, ProcessKey, ServiceProcessCheck, TrustBasis, UnixPeerCreds, VerifiedPeer,
    WindowsPipePeer, evaluate_peer_auth,
};
pub use local_fs::OsLocalFs;
pub use path_check::{
    PathCheckOutcome, PathEntryType, PathNodeKind, PathWalkNode, inspect_filesystem_ancestors,
    verify_unix_path_nodes,
};
#[cfg(target_os = "linux")]
pub use unix_adopt::adopt_unix_listener_fd;
#[cfg(windows)]
pub use win_peer::windows_handle_is_elevated_admin;
pub use win_peer::windows_pid_is_elevated_admin;

pub const CODE_PEER_PATH_FOREIGN: &str = "GRDR-PEER-0001";
pub const CODE_PEER_PATH_UNSAFE: &str = "GRDR-PEER-0002";
pub const CODE_PEER_SERVER_FOREIGN: &str = "GRDR-PEER-0003";
pub const CODE_PEER_SERVICE_RESTARTING: &str = "GRDR-PEER-0004";
pub const CODE_PEER_UNVERIFIABLE: &str = "GRDR-PEER-0005";
pub const CODE_PEER_PID_REUSE: &str = "GRDR-PEER-0006";
pub const MAX_PARENT_CHAIN_DEPTH: usize = 256;
const PROC_STAT_STARTTIME_OFFSET_AFTER_COMM: usize = 19;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeerError {
    #[error("GRDR-PEER-0001: endpoint ancestor owned by foreign principal")]
    PathForeign,
    #[error("GRDR-PEER-0002: endpoint path traversal unsafe: {0}")]
    PathUnsafe(String),
    #[error("GRDR-PEER-0003: server principal does not match expected owner")]
    ServerForeign,
    #[error("GRDR-PEER-0004: target Windows service is restarting")]
    ServiceRestarting,
    #[error("GRDR-PEER-0005: peer identity unverifiable: {0}")]
    Unverifiable(String),
    #[error("GRDR-PEER-0006: process start time indicates PID reuse")]
    PidReuse,
    #[error("GRDR-PEER-0005: process belongs to a more privileged account and cannot be opened")]
    HiddenByPrivilegedOwner(HiddenProcess),
}

pub trait PeerReader: Send + Sync {
    fn read_peer(&self, pid: u32) -> Result<PeerObservation, PeerError>;
    fn read_exe_identity(&self, pid: u32) -> Result<ExeIdentity, PeerError>;
    fn read_parent_chain(
        &self,
        pid: u32,
        max_depth: usize,
    ) -> Result<Vec<ParentChainNode>, PeerError>;
    fn check_endpoint_path(
        &self,
        socket_path: &Path,
        expected_uid: u32,
        trusted_groups: &[u32],
    ) -> PathCheckOutcome;
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OsProcessSnapshotEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_name: String,
    pub executable_path: Option<String>,
    pub session_id: Option<u32>,
    pub started_100ns: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct OsPeerReader;

impl From<PeerError> for CodedError {
    fn from(err: PeerError) -> Self {
        let code = match &err {
            PeerError::PathForeign => CODE_PEER_PATH_FOREIGN,
            PeerError::PathUnsafe(_) => CODE_PEER_PATH_UNSAFE,
            PeerError::ServerForeign => CODE_PEER_SERVER_FOREIGN,
            PeerError::ServiceRestarting => CODE_PEER_SERVICE_RESTARTING,
            PeerError::Unverifiable(_) | PeerError::HiddenByPrivilegedOwner(_) => {
                CODE_PEER_UNVERIFIABLE
            }
            PeerError::PidReuse => CODE_PEER_PID_REUSE,
        };
        CodedError::new(
            code,
            err.to_string(),
            "Verify endpoint directory ownership and peer kernel credentials.",
        )
    }
}

impl PeerReader for OsPeerReader {
    fn read_peer(&self, pid: u32) -> Result<PeerObservation, PeerError> {
        read_os_peer_observation(pid)
    }

    fn read_exe_identity(&self, pid: u32) -> Result<ExeIdentity, PeerError> {
        read_os_exe_identity(pid)
    }

    fn read_parent_chain(
        &self,
        pid: u32,
        max_depth: usize,
    ) -> Result<Vec<ParentChainNode>, PeerError> {
        collect_parent_chain(self, pid, max_depth)
    }

    fn check_endpoint_path(
        &self,
        socket_path: &Path,
        expected_uid: u32,
        trusted_groups: &[u32],
    ) -> PathCheckOutcome {
        #[cfg(unix)]
        {
            match inspect_filesystem_ancestors(socket_path) {
                Ok(nodes) => verify_unix_path_nodes(&nodes, expected_uid, None, trusted_groups),
                Err(err) => PathCheckOutcome::Unsafe {
                    node: PathNodeKind::Socket,
                    reason: err.to_string(),
                },
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (socket_path, expected_uid, trusted_groups);
            PathCheckOutcome::NoPath
        }
    }
}

#[cfg(windows)]
pub fn enumerate_windows_processes() -> Result<Vec<OsProcessSnapshotEntry>, PeerError> {
    win_toolhelp::enumerate_windows_processes_native()
}

#[cfg(not(windows))]
pub fn enumerate_windows_processes() -> Result<Vec<OsProcessSnapshotEntry>, PeerError> {
    Err(PeerError::Unverifiable(
        "native Windows process snapshot is only available on Windows hosts".to_owned(),
    ))
}

/// One step of the parent walk, however the reader came by it.
struct SeenProcess {
    parent_pid: u32,
    started_at_ticks: u64,
    exe_path: Option<String>,
    trust_basis: TrustBasis,
}

impl SeenProcess {
    /// A Windows observation says how it was established. On Unix, a process whose image cannot be
    /// read and whose owner is root is owned by a more privileged account: the caller is not root
    /// (else it could read it). Any other unreadable image stays `Readable` and unidentified, which
    /// the lineage rule distrusts.
    fn from_observation(obs: PeerObservation) -> Self {
        let exe_path = obs.exe.and_then(|e| e.exe_path);
        let trust_basis = match obs.credentials {
            PeerCredentials::Windows(win) => win.trust_basis,
            PeerCredentials::Linux(UnixPeerCreds { uid: 0, .. })
            | PeerCredentials::MacOs(MacOsAuditToken { uid: 0, .. })
                if exe_path.is_none() =>
            {
                TrustBasis::HiddenByServiceOwner
            }
            PeerCredentials::Linux(_) | PeerCredentials::MacOs(_) => TrustBasis::Readable,
        };
        Self {
            parent_pid: obs.parent_pid,
            started_at_ticks: obs.started_at_ticks,
            exe_path,
            trust_basis,
        }
    }

    fn from_hidden(hidden: HiddenProcess) -> Self {
        Self {
            parent_pid: hidden.parent_pid,
            started_at_ticks: hidden.started_at_ticks,
            exe_path: hidden.exe_path,
            trust_basis: TrustBasis::HiddenByServiceOwner,
        }
    }
}

pub fn collect_parent_chain(
    reader: &dyn PeerReader,
    pid: u32,
    max_depth: usize,
) -> Result<Vec<ParentChainNode>, PeerError> {
    if max_depth == 0 || max_depth > MAX_PARENT_CHAIN_DEPTH {
        return Err(PeerError::Unverifiable(format!(
            "parent chain max_depth {max_depth} must be in 1..={MAX_PARENT_CHAIN_DEPTH}"
        )));
    }
    let mut chain = Vec::new();
    let mut seen_pids = BTreeSet::new();
    let mut current = pid;
    let mut child_started_at: Option<u64> = None;

    for _ in 0..max_depth {
        if current == 0 {
            break;
        }
        if !seen_pids.insert(current) {
            return Err(PeerError::PidReuse);
        }
        let seen = match reader.read_peer(current) {
            Ok(obs) => SeenProcess::from_observation(obs),
            Err(PeerError::HiddenByPrivilegedOwner(hidden)) => SeenProcess::from_hidden(hidden),
            Err(other) => return Err(other),
        };
        if let Some(child_start) = child_started_at
            && seen.started_at_ticks > child_start
        {
            return Err(PeerError::PidReuse);
        }
        let parent_pid = seen.parent_pid;
        chain.push(ParentChainNode {
            pid: current,
            ppid: parent_pid,
            exe_path: seen.exe_path,
            started_at_ticks: seen.started_at_ticks,
            trust_basis: seen.trust_basis,
        });
        child_started_at = Some(seen.started_at_ticks);
        if parent_pid == 0 {
            break;
        }
        if parent_pid == current {
            if current == 1 {
                break;
            }
            return Err(PeerError::PidReuse);
        }
        current = parent_pid;
    }
    Ok(chain)
}

#[cfg(target_os = "linux")]
fn read_os_peer_observation(pid: u32) -> Result<PeerObservation, PeerError> {
    let dir = Path::new("/proc").join(pid.to_string());
    let stat_before = std::fs::read_to_string(dir.join("stat"))
        .map_err(|e| PeerError::Unverifiable(format!("cannot read /proc/{pid}/stat: {e}")))?;
    let start_before = parse_proc_stat_starttime(&stat_before).ok_or_else(|| {
        PeerError::Unverifiable(format!("missing or invalid starttime in /proc/{pid}/stat"))
    })?;
    let status = std::fs::read_to_string(dir.join("status"))
        .map_err(|e| PeerError::Unverifiable(format!("cannot read /proc/{pid}/status: {e}")))?;
    let exe_path = match std::fs::read_link(dir.join("exe")) {
        Ok(path) => Some(path.display().to_string()),
        Err(err) if exe_hidden_across_trust_boundary(&err, pid, &status) => None,
        Err(err) => {
            return Err(PeerError::Unverifiable(format!(
                "cannot read /proc/{pid}/exe: {err}"
            )));
        }
    };
    let stat_after = std::fs::read_to_string(dir.join("stat"))
        .map_err(|e| PeerError::Unverifiable(format!("cannot re-read /proc/{pid}/stat: {e}")))?;
    if parse_proc_stat_starttime(&stat_after) != Some(start_before) {
        return Err(PeerError::PidReuse);
    }
    parse_linux_proc_observation(pid, &status, &stat_after, exe_path)
}

#[cfg(target_os = "linux")]
fn exe_hidden_across_trust_boundary(err: &std::io::Error, pid: u32, status: &str) -> bool {
    match err.kind() {
        std::io::ErrorKind::NotFound => pid <= lineage::UNIX_OS_ROOT_PID_MAX,
        std::io::ErrorKind::PermissionDenied => {
            pid <= lineage::UNIX_OS_ROOT_PID_MAX || peer_runs_as_other_principal(status)
        }
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn peer_runs_as_other_principal(peer_status: &str) -> bool {
    let own_status = std::fs::read_to_string("/proc/self/status").ok();
    let own = own_status.as_deref().and_then(status_effective_uid);
    matches!((status_effective_uid(peer_status), own), (Some(peer), Some(own)) if peer != own)
}

#[cfg(target_os = "linux")]
fn status_effective_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|uid| uid.parse().ok())
}

#[cfg(target_os = "linux")]
fn read_os_exe_identity(pid: u32) -> Result<ExeIdentity, PeerError> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map_err(|e| PeerError::Unverifiable(format!("cannot read /proc/{pid}/exe: {e}")))?;
    Ok(ExeIdentity {
        exe_path: Some(exe.display().to_string()),
        signer_team_id: None,
        signing_id: None,
    })
}

#[cfg(target_os = "macos")]
fn read_os_peer_observation(pid: u32) -> Result<PeerObservation, PeerError> {
    unix_peer::read_macos_peer_observation(pid)
}

#[cfg(target_os = "macos")]
fn read_os_exe_identity(pid: u32) -> Result<ExeIdentity, PeerError> {
    unix_peer::read_macos_exe_identity(pid)
}

#[cfg(target_os = "windows")]
fn read_os_peer_observation(pid: u32) -> Result<PeerObservation, PeerError> {
    win_proc::read_windows_peer_observation(pid)
}

#[cfg(target_os = "windows")]
fn read_os_exe_identity(pid: u32) -> Result<ExeIdentity, PeerError> {
    win_proc::read_windows_exe_identity(pid)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn read_os_peer_observation(pid: u32) -> Result<PeerObservation, PeerError> {
    Err(PeerError::Unverifiable(format!(
        "kernel peer handle reader for pid {pid} requires a Tier-1 OS backend"
    )))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn read_os_exe_identity(pid: u32) -> Result<ExeIdentity, PeerError> {
    Err(PeerError::Unverifiable(format!(
        "executable identity lookup for pid {pid} requires a Tier-1 OS backend"
    )))
}

pub fn parse_linux_proc_observation(
    pid: u32,
    status_raw: &str,
    stat_raw: &str,
    exe_path: Option<String>,
) -> Result<PeerObservation, PeerError> {
    if pid == 0 {
        return Err(PeerError::Unverifiable(
            "pid 0 is invalid for peer inspection".into(),
        ));
    }
    let mut ppid: Option<u32> = None;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    for line in status_raw.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            let parsed = rest.trim().parse::<u32>().map_err(|e| {
                PeerError::Unverifiable(format!("invalid PPid in /proc/{pid}/status: {e}"))
            })?;
            ppid = Some(parsed);
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            // /proc/<pid>/status lists real, effective, saved-set, fs UID; use effective UID (index 1).
            let effective = rest.split_whitespace().nth(1).ok_or_else(|| {
                PeerError::Unverifiable(format!("missing effective Uid in /proc/{pid}/status"))
            })?;
            let parsed = effective.parse::<u32>().map_err(|e| {
                PeerError::Unverifiable(format!("invalid Uid in /proc/{pid}/status: {e}"))
            })?;
            uid = Some(parsed);
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            let effective = rest.split_whitespace().nth(1).ok_or_else(|| {
                PeerError::Unverifiable(format!("missing effective Gid in /proc/{pid}/status"))
            })?;
            let parsed = effective.parse::<u32>().map_err(|e| {
                PeerError::Unverifiable(format!("invalid Gid in /proc/{pid}/status: {e}"))
            })?;
            gid = Some(parsed);
        }
    }

    let ppid =
        ppid.ok_or_else(|| PeerError::Unverifiable(format!("missing PPid in /proc/{pid}/status")))?;
    let uid =
        uid.ok_or_else(|| PeerError::Unverifiable(format!("missing Uid in /proc/{pid}/status")))?;
    let gid =
        gid.ok_or_else(|| PeerError::Unverifiable(format!("missing Gid in /proc/{pid}/status")))?;
    let started_at_ticks = parse_proc_stat_starttime(stat_raw).ok_or_else(|| {
        PeerError::Unverifiable(format!("missing or invalid starttime in /proc/{pid}/stat"))
    })?;

    Ok(PeerObservation {
        credentials: PeerCredentials::Linux(UnixPeerCreds {
            uid,
            gid,
            pid,
            pidfd_verified: false,
        }),
        hold: ProcessHold::Unheld,
        parent_pid: ppid,
        started_at_ticks,
        exe: Some(ExeIdentity {
            exe_path,
            signer_team_id: None,
            signing_id: None,
        }),
    })
}

fn parse_proc_stat_starttime(stat_raw: &str) -> Option<u64> {
    let rparen = stat_raw.rfind(')')?;
    let after = stat_raw.get(rparen.saturating_add(1)..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    fields
        .get(PROC_STAT_STARTTIME_OFFSET_AFTER_COMM)?
        .parse::<u64>()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct MockProcChainReader {
        entries: BTreeMap<u32, PeerObservation>,
        hidden: BTreeMap<u32, HiddenProcess>,
    }

    impl PeerReader for MockProcChainReader {
        fn read_peer(&self, pid: u32) -> Result<PeerObservation, PeerError> {
            if let Some(hidden) = self.hidden.get(&pid) {
                return Err(PeerError::HiddenByPrivilegedOwner(hidden.clone()));
            }
            self.entries
                .get(&pid)
                .cloned()
                .ok_or_else(|| PeerError::Unverifiable("missing pid".into()))
        }

        fn read_exe_identity(&self, _pid: u32) -> Result<ExeIdentity, PeerError> {
            Err(PeerError::Unverifiable("unused".into()))
        }

        fn read_parent_chain(
            &self,
            pid: u32,
            max_depth: usize,
        ) -> Result<Vec<ParentChainNode>, PeerError> {
            collect_parent_chain(self, pid, max_depth)
        }

        fn check_endpoint_path(
            &self,
            _socket_path: &Path,
            _expected_uid: u32,
            _trusted_groups: &[u32],
        ) -> PathCheckOutcome {
            PathCheckOutcome::NoPath
        }
    }

    #[test]
    fn parses_linux_proc_fail_closed_without_root_default_or_unheld_escalation() {
        let status =
            "Name:\tclaude\nPPid:\t1200\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        let stat = "2048 (claude) S 1200 2048 2048 0 -1 4194304 100 0 0 0 1 0 0 0 20 0 1 0 987654 1024 100";
        let obs =
            parse_linux_proc_observation(2048, status, stat, Some("/usr/local/bin/claude".into()))
                .unwrap();
        assert_eq!(obs.parent_pid, 1200);
        assert_eq!(obs.started_at_ticks, 987_654);
        assert_eq!(obs.hold, ProcessHold::Unheld);
        assert!(matches!(
            obs.credentials,
            PeerCredentials::Linux(UnixPeerCreds {
                uid: 0,
                pidfd_verified: false,
                ..
            })
        ));

        let missing_uid = "Name:\tclaude\nPPid:\t1200\nGid:\t1000\n";
        assert!(matches!(
            parse_linux_proc_observation(2048, missing_uid, stat, None),
            Err(PeerError::Unverifiable(_))
        ));

        let truncated_stat = "2048 (claude) S 1200";
        assert!(matches!(
            parse_linux_proc_observation(2048, status, truncated_stat, None),
            Err(PeerError::Unverifiable(_))
        ));
    }

    #[test]
    fn detects_parent_chain_cycles_and_parent_pid_reuse() {
        let mut entries = BTreeMap::new();
        entries.insert(
            200,
            PeerObservation {
                credentials: PeerCredentials::Linux(UnixPeerCreds {
                    uid: 1000,
                    gid: 1000,
                    pid: 200,
                    pidfd_verified: true,
                }),
                hold: ProcessHold::Unheld,
                parent_pid: 100,
                started_at_ticks: 500,
                exe: None,
            },
        );
        entries.insert(
            100,
            PeerObservation {
                credentials: PeerCredentials::Linux(UnixPeerCreds {
                    uid: 1000,
                    gid: 1000,
                    pid: 100,
                    pidfd_verified: true,
                }),
                hold: ProcessHold::Unheld,
                parent_pid: 200,
                started_at_ticks: 900,
                exe: None,
            },
        );
        let reader = MockProcChainReader {
            entries,
            hidden: BTreeMap::new(),
        };
        assert_eq!(
            collect_parent_chain(&reader, 200, 8),
            Err(PeerError::PidReuse)
        );

        let mut equal_start_cycle = BTreeMap::new();
        equal_start_cycle.insert(
            300,
            PeerObservation {
                credentials: PeerCredentials::Linux(UnixPeerCreds {
                    uid: 1000,
                    gid: 1000,
                    pid: 300,
                    pidfd_verified: true,
                }),
                hold: ProcessHold::Unheld,
                parent_pid: 300,
                started_at_ticks: 500,
                exe: None,
            },
        );
        let reader2 = MockProcChainReader {
            entries: equal_start_cycle,
            hidden: BTreeMap::new(),
        };
        assert_eq!(
            collect_parent_chain(&reader2, 300, 8),
            Err(PeerError::PidReuse)
        );
        assert!(matches!(
            collect_parent_chain(&reader2, 300, MAX_PARENT_CHAIN_DEPTH.saturating_add(1)),
            Err(PeerError::Unverifiable(_))
        ));
    }

    fn unix_observation(
        pid: u32,
        uid: u32,
        parent_pid: u32,
        started_at_ticks: u64,
        exe: Option<&str>,
    ) -> PeerObservation {
        PeerObservation {
            credentials: PeerCredentials::Linux(UnixPeerCreds {
                uid,
                gid: uid,
                pid,
                pidfd_verified: false,
            }),
            hold: ProcessHold::Unheld,
            parent_pid,
            started_at_ticks,
            exe: Some(ExeIdentity {
                exe_path: exe.map(str::to_owned),
                signer_team_id: None,
                signing_id: None,
            }),
        }
    }

    fn windows_observation(
        pid: u32,
        parent_pid: u32,
        started_at_ticks: u64,
        exe: &str,
        trust_basis: TrustBasis,
        owner_sid: &str,
    ) -> PeerObservation {
        PeerObservation {
            credentials: PeerCredentials::Windows(WindowsPipePeer {
                client_pid: pid,
                pipe_owner_sid: owner_sid.to_owned(),
                expected_service_sid: None,
                pipe_server_pid: None,
                scm_pid_sample_1: None,
                scm_pid_sample_2: None,
                message_identity_sid: None,
                integrity_rid: None,
                open_as_self_verified: false,
                trust_basis,
                process_created_ns: 0,
                connected_at_ns: 0,
            }),
            hold: ProcessHold::Unheld,
            parent_pid,
            started_at_ticks,
            exe: Some(ExeIdentity {
                exe_path: Some(exe.to_owned()),
                signer_team_id: None,
                signing_id: None,
            }),
        }
    }

    #[test]
    fn a_windows_observation_carries_how_it_was_established_into_the_walk() {
        let reader = reader_with(
            vec![
                (
                    30,
                    windows_observation(30, 20, 300, r"C:\app\tool.exe", TrustBasis::Readable, ""),
                ),
                (
                    20,
                    windows_observation(
                        20,
                        0,
                        200,
                        r"C:\Windows\System32\svchost.exe",
                        TrustBasis::VerifiedSystemProcess,
                        "",
                    ),
                ),
            ],
            Vec::new(),
        );
        let chain = collect_parent_chain(&reader, 30, 8).expect("complete walk");
        assert_eq!(chain[0].trust_basis, TrustBasis::Readable);
        assert_eq!(chain[1].trust_basis, TrustBasis::VerifiedSystemProcess);
    }

    #[test]
    fn an_ordinary_windows_process_with_an_unreadable_token_is_not_taken_for_a_system_process() {
        let reader = reader_with(
            vec![(
                30,
                windows_observation(30, 0, 300, r"C:\app\tool.exe", TrustBasis::Readable, ""),
            )],
            Vec::new(),
        );
        let chain = collect_parent_chain(&reader, 30, 8).expect("walk");
        assert_eq!(chain[0].trust_basis, TrustBasis::Readable);
    }

    fn reader_with(
        entries: Vec<(u32, PeerObservation)>,
        hidden: Vec<(u32, HiddenProcess)>,
    ) -> MockProcChainReader {
        MockProcChainReader {
            entries: entries.into_iter().collect(),
            hidden: hidden.into_iter().collect(),
        }
    }

    #[test]
    fn an_unreadable_image_owned_by_root_is_hidden_by_a_privileged_owner() {
        let reader = reader_with(
            vec![
                (
                    30,
                    unix_observation(30, 1000, 20, 300, Some("/usr/bin/bash")),
                ),
                (20, unix_observation(20, 0, 1, 200, None)),
                (1, unix_observation(1, 0, 0, 100, None)),
            ],
            Vec::new(),
        );
        let chain = collect_parent_chain(&reader, 30, 8).expect("complete walk");
        let trust_basis: Vec<TrustBasis> = chain.iter().map(|n| n.trust_basis).collect();
        assert_eq!(
            trust_basis,
            vec![
                TrustBasis::Readable,
                TrustBasis::HiddenByServiceOwner,
                TrustBasis::HiddenByServiceOwner
            ]
        );
    }

    #[test]
    fn an_unreadable_image_owned_by_another_user_is_not_hidden_by_a_privileged_owner() {
        let reader = reader_with(
            vec![
                (
                    30,
                    unix_observation(30, 1000, 20, 300, Some("/usr/bin/bash")),
                ),
                (20, unix_observation(20, 1001, 1, 200, None)),
                (1, unix_observation(1, 0, 0, 100, None)),
            ],
            Vec::new(),
        );
        let chain = collect_parent_chain(&reader, 30, 8).expect("complete walk");
        assert_eq!(chain[1].trust_basis, TrustBasis::Readable);
        assert_eq!(chain[1].exe_path, None);
    }

    #[test]
    fn the_walk_goes_on_past_a_hidden_process_and_still_checks_its_start_time() {
        let hidden = |parent_pid, started_at_ticks| HiddenProcess {
            parent_pid,
            started_at_ticks,
            exe_path: None,
        };
        let tree = |hidden_started: u64| {
            reader_with(
                vec![
                    (
                        30,
                        unix_observation(30, 1000, 20, 300, Some("/usr/bin/bash")),
                    ),
                    (10, unix_observation(10, 1000, 0, 100, Some("/usr/bin/zsh"))),
                ],
                vec![(20, hidden(10, hidden_started))],
            )
        };
        let chain = collect_parent_chain(&tree(200), 30, 8).expect("walk past the hidden node");
        let pids: Vec<u32> = chain.iter().map(|n| n.pid).collect();
        assert_eq!(pids, vec![30, 20, 10]);
        assert_eq!(chain[1].trust_basis, TrustBasis::HiddenByServiceOwner);
        assert_eq!(
            collect_parent_chain(&tree(900), 30, 8),
            Err(PeerError::PidReuse),
            "a hidden process that started after its child is a reused pid"
        );
    }

    #[test]
    fn a_process_that_cannot_be_read_for_any_other_reason_stops_the_walk() {
        let reader = reader_with(
            vec![(
                30,
                unix_observation(30, 1000, 20, 300, Some("/usr/bin/bash")),
            )],
            Vec::new(),
        );
        assert!(matches!(
            collect_parent_chain(&reader, 30, 8),
            Err(PeerError::Unverifiable(_))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hides_unreadable_exe_only_across_a_trust_boundary() {
        use std::io::{Error, ErrorKind};

        let denied = Error::from(ErrorKind::PermissionDenied);
        let own_uid = std::fs::read_to_string("/proc/self/status")
            .ok()
            .as_deref()
            .and_then(status_effective_uid)
            .expect("own effective uid");
        let other = format!(
            "Uid:	0	{}	0	0
",
            own_uid.saturating_add(1)
        );
        let same = format!(
            "Uid:	0	{own_uid}	0	0
"
        );

        assert!(exe_hidden_across_trust_boundary(&denied, 4242, &other));
        assert!(!exe_hidden_across_trust_boundary(&denied, 4242, &same));
        assert!(!exe_hidden_across_trust_boundary(
            &denied,
            4242,
            "no uid line"
        ));
        assert!(exe_hidden_across_trust_boundary(&denied, 1, &same));
        assert!(!exe_hidden_across_trust_boundary(
            &Error::from(ErrorKind::NotFound),
            4242,
            &other
        ));
    }

    #[test]
    fn reads_current_process_observation_and_rejects_missing_non_root_pid() {
        let reader = OsPeerReader;
        let current = reader
            .read_peer(std::process::id())
            .expect("read own process observation");
        assert!(
            current
                .exe
                .as_ref()
                .and_then(|e| e.exe_path.as_ref())
                .is_some()
        );
        assert!(matches!(
            reader.read_peer(u32::MAX),
            Err(PeerError::Unverifiable(_))
        ));
        assert!(windows_pid_is_elevated_admin(0).is_ok());
    }
}
