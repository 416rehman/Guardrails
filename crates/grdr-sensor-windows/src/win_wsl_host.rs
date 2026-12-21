// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

#[cfg(windows)]
use std::time::{Duration, Instant};

use grdr_windows_wire::wsl_frame::decode_wsl_frame;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

#[cfg(windows)]
use grdr_os_service::{
    NamedPipeAccessRight, NamedPipeDaclSpec, PipeMandatoryLabel, PipeSecurityProfile,
    build_named_pipe_dacl,
};

use crate::WindowsSensorError;
use crate::brand_config::load_windows_brand_config;
#[cfg(windows)]
use crate::sensor_limits::windows_sensor_limits;

pub use grdr_windows_wire::wsl_frame::{
    MAX_WSL_ENROLL_TOKEN_BYTES, MAX_WSL_FRAME_BYTES as MAX_WSL_STREAM_FRAME_BYTES,
    WSL_FRAME_MAGIC as WSL_GUEST_STREAM_MAGIC,
};
#[cfg(windows)]
const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

mod zeroizing_bytes {
    use super::*;

    pub(crate) fn serialize<S>(bytes: &Zeroizing<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        bytes.as_slice().serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Vec::<u8>::deserialize(deserializer).map(Zeroizing::new)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslGuestStreamRecord {
    pub session_id: u32,
    /// Hyper-V id of the VM the connection came from, read by the host from the socket.
    pub vm_id: String,
    pub pid_namespace: u32,
    pub distro_name: String,
    #[serde(with = "zeroizing_bytes")]
    pub payload: Zeroizing<Vec<u8>>,
}

#[cfg(windows)]
pub struct WslEnrollPipeServer {
    dacl_spec: NamedPipeDaclSpec,
    pipe: std::os::windows::io::OwnedHandle,
}

#[cfg(windows)]
impl WslEnrollPipeServer {
    pub fn bind_default_system_pipe() -> Result<Self, WindowsSensorError> {
        let brand = load_windows_brand_config()?;
        let mut spec = build_named_pipe_dacl(
            &brand.wsl_enroll_pipe_name,
            &PipeSecurityProfile::UserSession {
                user_sid: LOCAL_SYSTEM_SID.to_string(),
            },
            &[
                NamedPipeAccessRight::FileReadData,
                NamedPipeAccessRight::FileWriteData,
                NamedPipeAccessRight::Synchronize,
            ],
        )
        .map_err(|e| WindowsSensorError::Containment(e.to_string()))?;
        spec.sddl = format!(
            "O:{LOCAL_SYSTEM_SID}D:P(A;;GA;;;{LOCAL_SYSTEM_SID})S:(ML;;NW;;;{})",
            PipeMandatoryLabel::High.sddl_code()
        );
        Self::bind_with_spec(spec)
    }

    pub fn bind_user_pipe(pipe_name: &str, owner_sid: &str) -> Result<Self, WindowsSensorError> {
        let spec = build_named_pipe_dacl(
            pipe_name,
            &PipeSecurityProfile::UserSession {
                user_sid: owner_sid.to_string(),
            },
            &[
                NamedPipeAccessRight::FileReadData,
                NamedPipeAccessRight::FileWriteData,
                NamedPipeAccessRight::Synchronize,
            ],
        )
        .map_err(|e| WindowsSensorError::Containment(e.to_string()))?;
        Self::bind_with_spec(spec)
    }

    pub fn bind_with_spec(dacl_spec: NamedPipeDaclSpec) -> Result<Self, WindowsSensorError> {
        use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
        use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
        };
        use windows_sys::Win32::System::Pipes::{
            CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
            PIPE_WAIT,
        };

        let name_w = encode_utf16_nul(&dacl_spec.pipe_name)?;
        let sddl_w = encode_utf16_nul(&dacl_spec.sddl)?;
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        #[allow(
            unsafe_code,
            reason = "Parse SDDL into Win32 SECURITY_DESCRIPTOR for WSL enroll pipe."
        )]
        // SAFETY: sddl_w is NUL-terminated UTF-16 and sd receives LocalAlloc buffer freed below.
        let sd_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if sd_ok == 0 || sd.is_null() {
            return Err(WindowsSensorError::Containment(format!(
                "invalid SDDL for WSL enroll pipe `{}`",
                dacl_spec.pipe_name
            )));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let buf_sz = u32::try_from(MAX_WSL_ENROLL_TOKEN_BYTES).unwrap_or(256);
        let request_sz = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
        #[allow(
            unsafe_code,
            reason = "Create hardened duplex named pipe dispensing single-use WSL enroll tokens."
        )]
        // SAFETY: name_w is NUL-terminated UTF-16 and sa references valid security descriptor sd.
        let raw_pipe = unsafe {
            CreateNamedPipeW(
                name_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                buf_sz,
                request_sz,
                500,
                &sa,
            )
        };
        #[allow(
            unsafe_code,
            reason = "Free SDDL SECURITY_DESCRIPTOR allocated by Win32."
        )]
        // SAFETY: sd was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe {
            let _ = LocalFree(sd);
        }
        if raw_pipe.is_null() || raw_pipe == INVALID_HANDLE_VALUE {
            return Err(WindowsSensorError::Containment(format!(
                "CreateNamedPipeW failed for `{}` ({})",
                dacl_spec.pipe_name,
                std::io::Error::last_os_error()
            )));
        }
        #[allow(unsafe_code, reason = "Wrap WSL pipe HANDLE in RAII OwnedHandle.")]
        // SAFETY: raw_pipe was verified valid immediately above.
        let pipe = unsafe { OwnedHandle::from_raw_handle(raw_pipe as RawHandle) };
        Ok(Self { dacl_spec, pipe })
    }

    pub fn dacl_spec(&self) -> &NamedPipeDaclSpec {
        &self.dacl_spec
    }

    /// Serves one plug-in request and returns the WSL session it handed a token to, if any.
    pub fn dispense_one(
        &self,
        store: &crate::wsl_tokens::WslEnrollmentTokenStore,
    ) -> Result<Option<u32>, WindowsSensorError> {
        self.dispense_one_with_hook(store, |_| {})
    }

    /// Serves one plug-in request, invoking `on_before_write` with the session id after a token
    /// is bound to it and before the token bytes are written to the pipe.
    pub fn dispense_one_with_hook(
        &self,
        store: &crate::wsl_tokens::WslEnrollmentTokenStore,
        on_before_write: impl FnOnce(u32),
    ) -> Result<Option<u32>, WindowsSensorError> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{ERROR_PIPE_CONNECTED, GetLastError, HANDLE};
        use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, WriteFile};
        use windows_sys::Win32::System::Pipes::{
            ConnectNamedPipe, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        };

        let h = self.pipe.as_raw_handle() as HANDLE;
        #[allow(
            unsafe_code,
            reason = "Wait for wslservice plugin connect on enroll pipe."
        )]
        // SAFETY: h is an open named pipe server HANDLE owned by self.
        let conn_ok = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) };
        if conn_ok == 0 {
            #[allow(unsafe_code, reason = "Inspect GetLastError after ConnectNamedPipe.")]
            // SAFETY: Immediate same-thread error check.
            let err = unsafe { GetLastError() };
            if err != ERROR_PIPE_CONNECTED {
                return Err(WindowsSensorError::Containment(format!(
                    "ConnectNamedPipe failed on `{}` ({err})",
                    self.dacl_spec.pipe_name
                )));
            }
        }

        let mut client_pid: u32 = 0;
        #[allow(unsafe_code, reason = "Verify connected WSL pipe client process ID.")]
        // SAFETY: h is connected named pipe server HANDLE and client_pid is a stack u32.
        let got_pid = unsafe { GetNamedPipeClientProcessId(h, &mut client_pid) };
        let caller_ok = got_pid != 0
            && client_pid != 0
            && if self.dacl_spec.owner_sid == LOCAL_SYSTEM_SID {
                verify_pid_is_local_system(client_pid)
            } else {
                verify_pid_matches_sid(client_pid, &self.dacl_spec.owner_sid)
            };
        if !caller_ok {
            #[allow(
                unsafe_code,
                reason = "Disconnect unauthorized WSL enroll pipe client."
            )]
            // SAFETY: h is connected pipe handle owned by self.
            unsafe {
                let _ = DisconnectNamedPipe(h);
            }
            return Err(WindowsSensorError::Containment(
                "WSL enroll pipe client failed LocalSystem token SID check".to_string(),
            ));
        }

        let limits = windows_sensor_limits()?;
        let session = read_session_request(
            h,
            Duration::from_millis(u64::from(limits.wsl_guest_io_timeout_ms)),
            Duration::from_millis(u64::from(limits.wsl_pipe_poll_ms)),
        );
        let dispensed = if let Some((id, tok)) =
            session.and_then(|id| store.dispense_token(id).map(|tok| (id, tok)))
        {
            on_before_write(id);
            let bytes = tok.as_bytes();
            let mut written: u32 = 0;
            #[allow(
                unsafe_code,
                reason = "Write single-use WSL enrollment token once to pipe."
            )]
            // SAFETY: bytes is bounded <= 255 bytes and h is a connected outbound pipe.
            let ok = unsafe {
                WriteFile(
                    h,
                    bytes.as_ptr(),
                    u32::try_from(bytes.len()).unwrap_or(0),
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            (ok != 0 && written == u32::try_from(bytes.len()).unwrap_or(0)).then_some(id)
        } else {
            None
        };
        #[allow(
            unsafe_code,
            reason = "Flush and close client view after token transfer."
        )]
        // SAFETY: h is connected pipe handle owned by self.
        unsafe {
            let _ = FlushFileBuffers(h);
            let _ = DisconnectNamedPipe(h);
        }
        Ok(dispensed)
    }
}

/// Reads the 4-byte WSL session id the plug-in sends first, polling until `timeout` so a
/// plug-in that never sends it cannot hold the pipe.
#[cfg(windows)]
fn read_session_request(
    pipe: windows_sys::Win32::Foundation::HANDLE,
    timeout: Duration,
    poll: Duration,
) -> Option<u32> {
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;

    let wanted = u32::try_from(std::mem::size_of::<u32>()).ok()?;
    let deadline = Instant::now().checked_add(timeout)?;
    loop {
        let mut available: u32 = 0;
        #[allow(unsafe_code, reason = "Count the bytes the plug-in has sent.")]
        // SAFETY: pipe is a connected pipe handle and available is a stack u32.
        let peeked = unsafe {
            PeekNamedPipe(
                pipe,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if peeked == 0 {
            return None;
        }
        if available >= wanted {
            let mut bytes = [0u8; 4];
            let mut read: u32 = 0;
            #[allow(unsafe_code, reason = "Read the 4-byte session id request.")]
            // SAFETY: bytes holds wanted bytes and read is a stack u32.
            let ok = unsafe {
                ReadFile(
                    pipe,
                    bytes.as_mut_ptr(),
                    wanted,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            return (ok != 0 && read == wanted).then(|| u32::from_le_bytes(bytes));
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(poll);
    }
}

#[cfg(windows)]
fn verify_pid_is_local_system(pid: u32) -> bool {
    verify_pid_matches_sid(pid, LOCAL_SYSTEM_SID)
}

#[cfg(windows)]
fn verify_pid_matches_sid(pid: u32, expected_sid: &str) -> bool {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    #[allow(
        unsafe_code,
        reason = "Open client process to inspect its primary token SID."
    )]
    // SAFETY: OpenProcess returns null on denial or nonexistent pid.
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw_proc.is_null() {
        return false;
    }
    #[allow(
        unsafe_code,
        reason = "Wrap client process HANDLE in RAII OwnedHandle."
    )]
    // SAFETY: raw_proc was verified non-null immediately above.
    let proc_guard = unsafe { OwnedHandle::from_raw_handle(raw_proc as RawHandle) };
    let mut raw_tok: HANDLE = std::ptr::null_mut();
    #[allow(
        unsafe_code,
        reason = "Open client process primary token for SID check."
    )]
    // SAFETY: proc_guard holds live process handle and raw_tok receives token handle.
    let tok_ok = unsafe {
        OpenProcessToken(
            proc_guard.as_raw_handle() as HANDLE,
            TOKEN_QUERY,
            &mut raw_tok,
        )
    };
    if tok_ok == 0 || raw_tok.is_null() {
        return false;
    }
    #[allow(unsafe_code, reason = "Wrap client token HANDLE in RAII OwnedHandle.")]
    // SAFETY: raw_tok was verified non-null immediately above.
    let tok_guard = unsafe { OwnedHandle::from_raw_handle(raw_tok as RawHandle) };
    let mut buf =
        vec![0u8; std::mem::size_of::<TOKEN_USER>().saturating_add(SECURITY_MAX_SID_SIZE as usize)];
    let mut ret_len: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Read client TokenUser SID for pipe authorization check."
    )]
    // SAFETY: tok_guard holds live TOKEN_QUERY handle and buf fits TOKEN_USER + max SID.
    let info_ok = unsafe {
        GetTokenInformation(
            tok_guard.as_raw_handle() as HANDLE,
            TokenUser,
            buf.as_mut_ptr().cast(),
            u32::try_from(buf.len()).unwrap_or(0),
            &mut ret_len,
        )
    };
    if info_ok == 0 {
        return false;
    }
    #[allow(
        unsafe_code,
        reason = "Read TOKEN_USER prefix initialized by GetTokenInformation."
    )]
    // SAFETY: GetTokenInformation succeeded and buf is sized for TOKEN_USER.
    let sid_ptr = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let mut sid_w: windows_sys::core::PWSTR = std::ptr::null_mut();
    #[allow(unsafe_code, reason = "Convert client binary SID to SDDL string.")]
    // SAFETY: sid_ptr points inside initialized buf and sid_w is freed below.
    let fmt_ok = unsafe { ConvertSidToStringSidW(sid_ptr, &mut sid_w) };
    if fmt_ok == 0 || sid_w.is_null() {
        return false;
    }
    let mut len = 0usize;
    while len < 128 {
        #[allow(unsafe_code, reason = "Measure NUL-terminated SID string length.")]
        // SAFETY: sid_w came from ConvertSidToStringSidW.
        let ch = unsafe { *sid_w.add(len) };
        if ch == 0 {
            break;
        }
        len = len.saturating_add(1);
    }
    #[allow(
        unsafe_code,
        reason = "Read formatted client SID slice before LocalFree."
    )]
    // SAFETY: Verified NUL-terminated UTF-16 length <= 128.
    let actual_sid = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(sid_w, len)) };
    #[allow(
        unsafe_code,
        reason = "Free SID string allocated by ConvertSidToStringSidW."
    )]
    // SAFETY: sid_w came from ConvertSidToStringSidW and is freed once.
    unsafe {
        let _ = LocalFree(sid_w.cast());
    }
    actual_sid == expected_sid
}

pub fn decode_wsl_guest_vsock_frame(
    frame: &[u8],
    vm_id: &str,
) -> Result<WslGuestStreamRecord, WindowsSensorError> {
    let decoded =
        decode_wsl_frame(frame).map_err(|err| WindowsSensorError::Enroll(err.to_string()))?;
    Ok(WslGuestStreamRecord {
        session_id: decoded.session_id,
        vm_id: vm_id.to_string(),
        pid_namespace: decoded.pid_namespace,
        distro_name: decoded.distro.to_string(),
        payload: Zeroizing::new(decoded.payload.to_vec()),
    })
}

pub fn brand_wsl_guest_path() -> Result<String, WindowsSensorError> {
    Ok(load_windows_brand_config()?.wsl_guest_layout.guest_path())
}

#[cfg(windows)]
fn encode_utf16_nul(value: &str) -> Result<Vec<u16>, WindowsSensorError> {
    if value.trim().is_empty() || value.chars().any(|c| c == '\0') {
        return Err(WindowsSensorError::Containment(
            "WSL pipe name must be non-empty and NUL-free".to_string(),
        ));
    }
    Ok(value.encode_utf16().chain(std::iter::once(0)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_wsl_guest_vsock_frame_with_host_read_vm_id_and_rejects_bad_frames() {
        let frame = grdr_windows_wire::wsl_frame::encode_wsl_frame(
            &grdr_windows_wire::wsl_frame::WslFrame {
                session_id: 7,
                pid_namespace: 4_026_531_836,
                distro: "Ubuntu",
                payload: b"event",
            },
        )
        .unwrap();
        let rec = decode_wsl_guest_vsock_frame(&frame, "vm-guid").unwrap();
        assert_eq!(rec.session_id, 7);
        assert_eq!(rec.vm_id, "vm-guid");
        assert_eq!(rec.distro_name, "Ubuntu");
        assert_eq!(rec.payload.as_slice(), b"event");

        let mut trailing = frame.clone();
        trailing.push(0);
        assert!(decode_wsl_guest_vsock_frame(&trailing, "vm-guid").is_err());
    }

    #[cfg(windows)]
    fn pipe_fixture(tag: &str) -> (WslEnrollPipeServer, String) {
        let name = format!(
            r"\\.\pipe\grdr-wsl-enroll-test-{tag}-{}",
            std::process::id()
        );
        let sid = crate::win_amsi_lineage::current_process_owner_sid().expect("owner sid");
        (
            WslEnrollPipeServer::bind_user_pipe(&name, &sid).expect("bind test pipe"),
            name,
        )
    }

    #[cfg(windows)]
    #[test]
    fn the_session_id_the_plugin_sends_binds_the_dispensed_token() {
        use std::io::{Read, Write};

        let (server, name) = pipe_fixture("bound");
        let store =
            crate::wsl_tokens::WslEnrollmentTokenStore::with_budget(Duration::from_secs(60), 4);
        store
            .register_token(b"tok-pipe".to_vec())
            .expect("register");
        let client = std::thread::spawn(move || {
            let mut pipe = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(name)
                .expect("open pipe");
            pipe.write_all(&9u32.to_le_bytes()).expect("send session");
            let mut buf = [0u8; 64];
            let read = pipe.read(&mut buf).expect("read token");
            buf[..read].to_vec()
        });
        assert_eq!(server.dispense_one(&store).expect("dispense"), Some(9));
        assert_eq!(client.join().expect("client"), b"tok-pipe");
        assert_eq!(
            store.redeem(b"tok-pipe", 8),
            crate::wsl_tokens::TokenRedemption::Rejected
        );
        assert_eq!(
            store.redeem(b"tok-pipe", 9),
            crate::wsl_tokens::TokenRedemption::Accepted
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_plugin_that_sends_no_session_id_gets_no_token() {
        let (server, name) = pipe_fixture("silent");
        let store =
            crate::wsl_tokens::WslEnrollmentTokenStore::with_budget(Duration::from_secs(60), 4);
        store
            .register_token(b"tok-silent".to_vec())
            .expect("register");
        let client = std::thread::spawn(move || {
            let pipe = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(name)
                .expect("open pipe");
            std::thread::sleep(Duration::from_secs(4));
            drop(pipe);
        });
        assert_eq!(server.dispense_one(&store).expect("dispense"), None);
        assert_eq!(store.pending_count(), 1, "the token was not handed out");
        client.join().expect("client");
    }
}
