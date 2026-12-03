// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Win32 live process observation and parent-chain inspection (`CreateToolhelp32Snapshot`,
//! `OpenProcess`, `GetProcessTimes`, and `QueryFullProcessImageNameW`).

#[cfg(windows)]
use std::collections::BTreeMap;
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
#[cfg(windows)]
use std::ptr::null_mut;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
    STILL_ACTIVE,
};
#[cfg(windows)]
use windows_sys::Win32::Security::TOKEN_QUERY;
#[cfg(windows)]
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
#[cfg(windows)]
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessId, GetProcessTimes, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

#[cfg(windows)]
use crate::win_token::{
    ScopedWinHandle, read_token_integrity_rid, read_token_is_app_container, read_token_user_sid,
};
#[cfg(windows)]
use crate::{
    ExeIdentity, PeerCredentials, PeerError, PeerObservation, ProcessHold, TrustBasis,
    WindowsPipePeer,
};

#[cfg(windows)]
const KERNEL_SYSTEM_PID: u32 = 4;
#[cfg(windows)]
static SNAPSHOT_PROCESS_CAP: std::sync::OnceLock<Result<usize, String>> =
    std::sync::OnceLock::new();

#[cfg(windows)]
pub(crate) struct SnapshotProcEntry {
    pub(crate) ppid: u32,
    pub(crate) exe_name: String,
}

#[cfg(windows)]
pub(crate) fn read_windows_peer_observation(pid: u32) -> Result<PeerObservation, PeerError> {
    if pid == 0 {
        return Err(PeerError::Unverifiable(
            "pid 0 is invalid for Windows peer inspection".to_string(),
        ));
    }
    let snap = snapshot_process_map()?;
    let snap_entry = snap.get(&pid);

    if pid == KERNEL_SYSTEM_PID {
        if let Some(entry) = snap_entry
            && entry.ppid == 0
            && entry.exe_name.eq_ignore_ascii_case("System")
        {
            return Ok(tcb_root_observation(pid, 1, None));
        }
        return Err(PeerError::Unverifiable(
            "unexpected metadata for Windows System PID 4".to_string(),
        ));
    }

    match open_limited_query(pid) {
        Ok(proc_owned) => {
            let proc_raw = proc_owned.as_raw_handle() as HANDLE;
            let Some(entry) = snap_entry else {
                return Err(PeerError::ProcessExited(pid));
            };
            if held_process_exited(read_process_exit_code(proc_raw)?) {
                return Err(PeerError::ProcessExited(pid));
            }
            let actual_pid = read_process_id(proc_raw)?;
            if actual_pid != pid {
                return Err(PeerError::PidReuse);
            }
            let started_100ns = read_process_start_time_100ns(proc_raw)?;
            if started_100ns == 0 {
                return Err(PeerError::Unverifiable(format!(
                    "zero creation time for pid {pid}"
                )));
            }
            let exe_path = query_process_image_path(proc_raw)?;
            let (sid, integrity_rid) = read_optional_process_token(proc_raw);
            let mut parent_pid = entry.ppid;
            if parent_pid != 0
                && is_trusted_win_root_exe(&exe_path)
                && parent_missing_or_newer(&snap, parent_pid, started_100ns)
            {
                parent_pid = 0;
            }
            Ok(PeerObservation {
                credentials: PeerCredentials::Windows(WindowsPipePeer {
                    client_pid: pid,
                    pipe_owner_sid: sid,
                    expected_service_sid: None,
                    pipe_server_pid: None,
                    scm_pid_sample_1: None,
                    scm_pid_sample_2: None,
                    message_identity_sid: None,
                    integrity_rid,
                    open_as_self_verified: false,
                    trust_basis: TrustBasis::Readable,
                    process_created_ns: started_100ns.saturating_mul(100),
                    connected_at_ns: 0,
                }),
                hold: ProcessHold::Unheld,
                parent_pid,
                started_at_ticks: started_100ns,
                exe: Some(ExeIdentity {
                    exe_path: Some(exe_path),
                    signer_team_id: None,
                    signing_id: None,
                }),
            })
        }
        Err((Some(err_code), _)) if err_code == ERROR_ACCESS_DENIED => {
            match crate::win_tcb::verify_tcb_process_on_access_denied(&snap, pid) {
                Ok((verified_exe, started_100ns)) => {
                    Ok(tcb_root_observation(pid, started_100ns, Some(verified_exe)))
                }
                Err(unverified) => Err(hidden_by_service_owner(pid, unverified)),
            }
        }
        Err((code, err)) => {
            // A process can exit after the snapshot but before OpenProcess.
            let in_snapshot = if code == Some(ERROR_INVALID_PARAMETER) && snap_entry.is_some() {
                snapshot_process_map()?.contains_key(&pid)
            } else {
                snap_entry.is_some()
            };
            Err(open_failure_error(pid, code, in_snapshot, err))
        }
    }
}

/// A process the caller cannot open for a query is passed over only when its owner can be read and
/// is a service account. The kernel list is read before and after the owner so a reused pid is not
/// taken for the process that was asked about.
#[cfg(windows)]
fn hidden_by_service_owner(pid: u32, unverified: PeerError) -> PeerError {
    let Ok(process) = crate::win_tcb_sys::kernel_process(pid) else {
        return unverified;
    };
    let owner_sid = crate::win_owner::read_process_owner_sid(pid);
    let same_process = crate::win_tcb_sys::kernel_process(pid)
        .is_ok_and(|again| again.created_100ns == process.created_100ns);
    if !same_process {
        return PeerError::PidReuse;
    }
    let parent_created_100ns = crate::win_tcb_sys::kernel_process(process.parent_pid)
        .ok()
        .map(|parent| parent.created_100ns);
    let exe_path = crate::win_tcb_sys::query_kernel_process_image_path(pid).ok();
    match crate::win_tcb::hidden_by_privileged_owner(
        &process,
        owner_sid.as_deref(),
        parent_created_100ns,
        exe_path,
    ) {
        Ok(hidden) => PeerError::HiddenByPrivilegedOwner(hidden),
        Err(PeerError::Unverifiable(reason)) => {
            PeerError::Unverifiable(format!("{reason}; system process check: {unverified}"))
        }
        Err(refused) => refused,
    }
}

/// `OpenProcess` reports a pid that names no process as `ERROR_INVALID_PARAMETER`; only a pid
/// also missing from the snapshot is read as exited.
#[cfg(windows)]
fn open_failure_error(pid: u32, code: Option<u32>, in_snapshot: bool, err: PeerError) -> PeerError {
    if code == Some(ERROR_INVALID_PARAMETER) && !in_snapshot {
        PeerError::ProcessExited(pid)
    } else {
        err
    }
}

/// Another process can hold an exited process's handle open, so `OpenProcess` still succeeds;
/// a set exit code (or a pid missing from the snapshot) shows the process is gone.
#[cfg(windows)]
pub(crate) fn held_process_exited(exit_code: u32) -> bool {
    u32::try_from(STILL_ACTIVE).ok() != Some(exit_code)
}

#[cfg(windows)]
pub(crate) fn read_windows_exe_identity(pid: u32) -> Result<ExeIdentity, PeerError> {
    if pid == 0 {
        return Err(PeerError::Unverifiable(
            "pid 0 is invalid for executable lookup".to_string(),
        ));
    }
    let proc_owned = match open_limited_query(pid) {
        Ok(handle) => handle,
        Err((Some(err_code), _)) if err_code == ERROR_ACCESS_DENIED => {
            let snap = snapshot_process_map()?;
            let (verified_exe, _) =
                crate::win_tcb::verify_tcb_process_on_access_denied(&snap, pid)?;
            return Ok(ExeIdentity {
                exe_path: Some(verified_exe),
                signer_team_id: None,
                signing_id: None,
            });
        }
        Err((_, e)) => return Err(e),
    };
    let proc_raw = proc_owned.as_raw_handle() as HANDLE;
    if read_process_id(proc_raw)? != pid {
        return Err(PeerError::PidReuse);
    }
    let exe_path = query_process_image_path(proc_raw)?;
    Ok(ExeIdentity {
        exe_path: Some(exe_path),
        signer_team_id: None,
        signing_id: None,
    })
}

#[cfg(windows)]
fn tcb_root_observation(
    pid: u32,
    started_100ns: u64,
    verified_exe: Option<String>,
) -> PeerObservation {
    PeerObservation {
        credentials: PeerCredentials::Windows(WindowsPipePeer {
            client_pid: pid,
            pipe_owner_sid: String::new(),
            expected_service_sid: None,
            pipe_server_pid: None,
            scm_pid_sample_1: None,
            scm_pid_sample_2: None,
            message_identity_sid: None,
            integrity_rid: None,
            open_as_self_verified: false,
            trust_basis: TrustBasis::VerifiedSystemProcess,
            process_created_ns: started_100ns.saturating_mul(100),
            connected_at_ns: 0,
        }),
        hold: ProcessHold::Unheld,
        parent_pid: 0,
        started_at_ticks: started_100ns,
        exe: Some(ExeIdentity {
            exe_path: verified_exe,
            signer_team_id: None,
            signing_id: None,
        }),
    }
}

#[cfg(windows)]
fn parent_missing_or_newer(
    snap: &BTreeMap<u32, SnapshotProcEntry>,
    parent_pid: u32,
    child_started_100ns: u64,
) -> bool {
    if !snap.contains_key(&parent_pid) {
        return true;
    }
    let Ok(parent_handle) = open_limited_query(parent_pid) else {
        return false;
    };
    let raw = parent_handle.as_raw_handle() as HANDLE;
    match read_process_start_time_100ns(raw) {
        Ok(parent_start) => parent_start > child_started_100ns,
        Err(_) => true,
    }
}

#[cfg(windows)]
pub(crate) fn is_trusted_win_root_exe(exe_path: &str) -> bool {
    let Some(win_dir) = windows_system_directory() else {
        return false;
    };
    let root = win_dir.trim_end_matches(['\\', '/']);
    let explorer = format!("{root}\\explorer.exe");
    let wininit = format!("{root}\\System32\\wininit.exe");
    let services = format!("{root}\\System32\\services.exe");
    let winlogon = format!("{root}\\System32\\winlogon.exe");
    let smss = format!("{root}\\System32\\smss.exe");
    exe_path.eq_ignore_ascii_case(&explorer)
        || exe_path.eq_ignore_ascii_case(&wininit)
        || exe_path.eq_ignore_ascii_case(&services)
        || exe_path.eq_ignore_ascii_case(&winlogon)
        || exe_path.eq_ignore_ascii_case(&smss)
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "Win32 GetWindowsDirectoryW stack buffer lookup")]
fn windows_system_directory() -> Option<String> {
    let mut buf = [0u16; 260];
    let buf_cap = u32::try_from(buf.len()).unwrap_or(260);
    // SAFETY: `buf` is a stack UTF-16 buffer of exact capacity `buf_cap`.
    let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf_cap) };
    let len_usize = usize::try_from(len).ok()?;
    if len_usize == 0 || len_usize >= buf.len() {
        return None;
    }
    Some(String::from_utf16_lossy(buf.get(..len_usize)?))
}

#[cfg(windows)]
fn snapshot_process_cap() -> Result<usize, PeerError> {
    SNAPSHOT_PROCESS_CAP
        .get_or_init(|| {
            grdr_schema::limits::load_embedded_limits()
                .map(|limits| limits.endpoint.windows_sensor.process_snapshot_max)
                .map_err(|err| err.to_string())
        })
        .clone()
        .map_err(PeerError::Unverifiable)
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Win32 CreateToolhelp32Snapshot / Process32FirstW / Process32NextW table walk"
)]
fn snapshot_process_map() -> Result<BTreeMap<u32, SnapshotProcEntry>, PeerError> {
    let process_cap = snapshot_process_cap()?;
    // SAFETY: `TH32CS_SNAPPROCESS` with pid 0 captures system process snapshot into RAII handle.
    let snap_raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap_raw.is_null() || snap_raw == INVALID_HANDLE_VALUE {
        return Err(PeerError::Unverifiable(format!(
            "CreateToolhelp32Snapshot failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let _snap_guard = ScopedWinHandle(snap_raw);

    // SAFETY: `PROCESSENTRY32W` is POD and requires `dwSize` set to struct byte size.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = u32::try_from(std::mem::size_of::<PROCESSENTRY32W>())
        .map_err(|_| PeerError::Unverifiable("PROCESSENTRY32W size overflow".to_string()))?;

    // SAFETY: `snap_raw` is valid process snapshot and `entry.dwSize` is initialized.
    let mut has_next = unsafe { Process32FirstW(snap_raw, &mut entry) };
    let mut map = BTreeMap::new();
    let mut count = 0usize;
    while has_next != 0 && count < process_cap {
        let nul = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let exe_name = entry
            .szExeFile
            .get(..nul)
            .map(String::from_utf16_lossy)
            .unwrap_or_default();
        map.insert(
            entry.th32ProcessID,
            SnapshotProcEntry {
                ppid: entry.th32ParentProcessID,
                exe_name,
            },
        );
        count = count.saturating_add(1);
        // SAFETY: `snap_raw` remains open and `entry.dwSize` stays valid.
        has_next = unsafe { Process32NextW(snap_raw, &mut entry) };
    }
    Ok(map)
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Win32 OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) wrapped in OwnedHandle"
)]
pub(crate) fn open_limited_query(pid: u32) -> Result<OwnedHandle, (Option<u32>, PeerError)> {
    // SAFETY: opens target PID with limited query access and checks validity before wrapping.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        let os_err = std::io::Error::last_os_error();
        let code = os_err.raw_os_error().and_then(|c| u32::try_from(c).ok());
        return Err((
            code,
            PeerError::Unverifiable(format!("OpenProcess({pid}) failed: {os_err}")),
        ));
    }
    // SAFETY: `raw` checked non-null and not INVALID_HANDLE_VALUE above.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "Win32 GetProcessId on held process handle")]
pub(crate) fn read_process_id(proc_raw: HANDLE) -> Result<u32, PeerError> {
    // SAFETY: `proc_raw` is an open valid process handle.
    let pid = unsafe { GetProcessId(proc_raw) };
    if pid == 0 {
        return Err(PeerError::Unverifiable(format!(
            "GetProcessId failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(pid)
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Win32 GetExitCodeProcess on held process handle"
)]
pub(crate) fn read_process_exit_code(proc_raw: HANDLE) -> Result<u32, PeerError> {
    let mut exit_code = 0u32;
    // SAFETY: `proc_raw` is a valid open process handle and `exit_code` is stack-local.
    let ok = unsafe { GetExitCodeProcess(proc_raw, &raw mut exit_code) };
    if ok == 0 {
        return Err(PeerError::Unverifiable(format!(
            "GetExitCodeProcess failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(exit_code)
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "Win32 GetProcessTimes on held process handle")]
pub(crate) fn read_process_start_time_100ns(proc_raw: HANDLE) -> Result<u64, PeerError> {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut created = zero;
    let mut exited = zero;
    let mut kernel = zero;
    let mut user = zero;
    let ok = {
        // SAFETY: `proc_raw` is a valid open process handle and all FILETIME pointers are stack-local.
        unsafe { GetProcessTimes(proc_raw, &mut created, &mut exited, &mut kernel, &mut user) }
    };
    if ok == 0 {
        return Err(PeerError::Unverifiable(format!(
            "GetProcessTimes failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Win32 QueryFullProcessImageNameW bounded stack UTF-16 buffer"
)]
fn query_process_image_path(proc_raw: HANDLE) -> Result<String, PeerError> {
    let mut buf = [0u16; 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(1024);
    // SAFETY: `proc_raw` is an open handle and `buf`/`len` follow `QueryFullProcessImageNameW`.
    let ok = unsafe { QueryFullProcessImageNameW(proc_raw, 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return Err(PeerError::Unverifiable(format!(
            "QueryFullProcessImageNameW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let used = usize::try_from(len)
        .ok()
        .filter(|&n| n > 0 && n <= buf.len())
        .ok_or_else(|| PeerError::Unverifiable("invalid process image path length".to_string()))?;
    Ok(buf
        .get(..used)
        .map(String::from_utf16_lossy)
        .unwrap_or_default())
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Best-effort ancestor token query under OpenProcessToken(TOKEN_QUERY)"
)]
fn read_optional_process_token(proc_raw: HANDLE) -> (String, Option<u32>) {
    let mut tok_raw: HANDLE = null_mut();
    // SAFETY: `proc_raw` is open for `PROCESS_QUERY_LIMITED_INFORMATION`.
    let ok = unsafe { OpenProcessToken(proc_raw, TOKEN_QUERY, &mut tok_raw) };
    if ok == 0 || tok_raw.is_null() {
        return (String::new(), None);
    }
    let _tok_guard = ScopedWinHandle(tok_raw);
    let _ = read_token_is_app_container(tok_raw);
    let sid = read_token_user_sid(tok_raw).unwrap_or_default();
    let rid = read_token_integrity_rid(tok_raw).ok();
    (sid, rid)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn trust_basis_of(observation: &PeerObservation) -> Option<TrustBasis> {
        match &observation.credentials {
            PeerCredentials::Windows(win) => Some(win.trust_basis),
            _ => None,
        }
    }

    #[test]
    fn a_process_the_caller_can_open_is_readable() {
        let own = read_windows_peer_observation(std::process::id()).expect("own process");
        assert_eq!(trust_basis_of(&own), Some(TrustBasis::Readable));
    }

    #[test]
    fn only_a_verified_system_process_or_a_hidden_service_owner_is_not_readable() {
        let processes = crate::enumerate_windows_processes().expect("process list");
        let mut violations = Vec::new();
        let (mut readable, mut verified, mut hidden, mut refused) = (0, 0, 0, 0);
        for entry in processes.iter().filter(|e| e.pid != 0) {
            let name = &entry.image_name;
            match read_windows_peer_observation(entry.pid) {
                Ok(observation) => match trust_basis_of(&observation) {
                    Some(TrustBasis::Readable) => readable += 1,
                    Some(TrustBasis::VerifiedSystemProcess) => {
                        verified += 1;
                        let in_system32 =
                            |exe: &str| exe.to_ascii_lowercase().contains("\\system32\\");
                        let image = observation.exe.and_then(|e| e.exe_path);
                        let allowed = match (entry.pid, image.as_deref()) {
                            (KERNEL_SYSTEM_PID, None) => true,
                            (_, Some(exe)) => in_system32(exe),
                            (_, None) => false,
                        };
                        if !allowed || observation.parent_pid != 0 {
                            violations.push(format!(
                                "{name} ({}) verified without a System32 image",
                                entry.pid
                            ));
                        }
                    }
                    other => {
                        violations.push(format!("{name} ({}) observed as {other:?}", entry.pid))
                    }
                },
                Err(PeerError::HiddenByPrivilegedOwner(_)) => hidden += 1,
                Err(_) => refused += 1,
            }
        }
        assert!(violations.is_empty(), "{violations:?}");
        assert!(
            readable > 0,
            "no readable process among {} listed",
            processes.len()
        );
        eprintln!("readable={readable} verified={verified} hidden={hidden} refused={refused}");
    }

    #[test]
    fn the_system_process_observation_is_the_only_one_built_as_verified() {
        let image = r"C:\Windows\System32\svchost.exe".to_owned();
        let observation = tcb_root_observation(4242, 7, Some(image));
        assert_eq!(
            trust_basis_of(&observation),
            Some(TrustBasis::VerifiedSystemProcess)
        );
        assert_eq!(observation.parent_pid, 0);
    }

    #[test]
    fn only_a_pid_missing_from_the_snapshot_reads_as_exited() {
        let other = || PeerError::Unverifiable("open failed".to_owned());
        assert_eq!(
            open_failure_error(42, Some(ERROR_INVALID_PARAMETER), false, other()),
            PeerError::ProcessExited(42)
        );
        assert_eq!(
            open_failure_error(42, Some(ERROR_INVALID_PARAMETER), true, other()),
            other()
        );
        assert_eq!(open_failure_error(42, None, false, other()), other());
        assert_eq!(
            open_failure_error(42, Some(ERROR_ACCESS_DENIED), false, other()),
            other()
        );
    }

    #[test]
    fn a_held_handle_with_an_exit_code_reads_as_exited() {
        assert!(!held_process_exited(259));
        assert!(held_process_exited(0));
        assert!(held_process_exited(1));
    }
}
