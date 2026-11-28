// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::VecDeque;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

#[cfg(windows)]
use grdr_os_service::{
    NamedPipeAccessRight, NamedPipeDaclSpec, PipeMandatoryLabel, PipeSecurityProfile,
    build_named_pipe_dacl,
};

use crate::WindowsSensorError;
use crate::brand_config::load_windows_brand_config;

pub const WSL_GUEST_STREAM_MAGIC: &[u8; 4] = b"GWSL";
pub const MAX_WSL_ENROLL_TOKEN_BYTES: usize = 256;
pub const MAX_WSL_STREAM_FRAME_BYTES: usize = 64 * 1024;
#[cfg(windows)]
const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslGuestStreamRecord {
    pub session_id: u32,
    pub vm_id: u32,
    pub pid_namespace: u32,
    pub distro_name: String,
    pub host_correlation_tag: String,
    pub payload: Vec<u8>,
}

pub struct SingleUseWslToken {
    bytes: Vec<u8>,
}

#[derive(Default)]
pub struct WslEnrollmentTokenStore {
    tokens: Mutex<VecDeque<SingleUseWslToken>>,
}

#[cfg(windows)]
pub struct WslEnrollPipeServer {
    dacl_spec: NamedPipeDaclSpec,
    pipe: std::os::windows::io::OwnedHandle,
}

impl Drop for SingleUseWslToken {
    fn drop(&mut self) {
        zeroize_slice(&mut self.bytes);
    }
}

impl SingleUseWslToken {
    pub fn new(raw: Vec<u8>) -> Result<Self, WindowsSensorError> {
        if raw.is_empty() || raw.len() >= MAX_WSL_ENROLL_TOKEN_BYTES {
            return Err(WindowsSensorError::Containment(format!(
                "WSL enrollment token len {} must be 1..{}",
                raw.len(),
                MAX_WSL_ENROLL_TOKEN_BYTES
            )));
        }
        Ok(Self { bytes: raw })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl WslEnrollmentTokenStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_token(&self, token: Vec<u8>) -> Result<(), WindowsSensorError> {
        let checked = SingleUseWslToken::new(token)?;
        let mut guard = self
            .tokens
            .lock()
            .map_err(|_| WindowsSensorError::Containment("WSL token store poisoned".to_string()))?;
        guard.push_back(checked);
        Ok(())
    }

    pub fn take_single_use_token(&self) -> Option<SingleUseWslToken> {
        let mut guard = self.tokens.lock().ok()?;
        guard.pop_front()
    }

    pub fn pending_count(&self) -> usize {
        self.tokens.lock().map(|g| g.len()).unwrap_or(0)
    }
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
            FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_OUTBOUND,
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
        #[allow(
            unsafe_code,
            reason = "Create hardened outbound named pipe dispensing single-use WSL enroll tokens."
        )]
        // SAFETY: name_w is NUL-terminated UTF-16 and sa references valid security descriptor sd.
        let raw_pipe = unsafe {
            CreateNamedPipeW(
                name_w.as_ptr(),
                PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                buf_sz,
                0,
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

    pub fn dispense_one(
        &self,
        store: &WslEnrollmentTokenStore,
    ) -> Result<bool, WindowsSensorError> {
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

        let dispensed = if let Some(tok) = store.take_single_use_token() {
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
            ok != 0 && written == u32::try_from(bytes.len()).unwrap_or(0)
        } else {
            false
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
) -> Result<WslGuestStreamRecord, WindowsSensorError> {
    if frame.len() < 20 || frame.len() > MAX_WSL_STREAM_FRAME_BYTES {
        return Err(WindowsSensorError::Containment(format!(
            "WSL guest frame size {} out of range",
            frame.len()
        )));
    }
    if !frame.starts_with(WSL_GUEST_STREAM_MAGIC) {
        return Err(WindowsSensorError::Containment(
            "invalid WSL guest stream magic".to_string(),
        ));
    }
    let session_id = read_u32_le(frame, 4)
        .ok_or_else(|| WindowsSensorError::Containment("truncated WSL frame header".to_string()))?;
    let vm_id = read_u32_le(frame, 8)
        .ok_or_else(|| WindowsSensorError::Containment("truncated WSL frame header".to_string()))?;
    let pid_namespace = read_u32_le(frame, 12)
        .ok_or_else(|| WindowsSensorError::Containment("truncated WSL frame header".to_string()))?;
    let distro_len = usize::from(read_u16_le(frame, 16).ok_or_else(|| {
        WindowsSensorError::Containment("truncated WSL frame header".to_string())
    })?);
    let payload_len = usize::from(read_u16_le(frame, 18).ok_or_else(|| {
        WindowsSensorError::Containment("truncated WSL frame header".to_string())
    })?);
    let distro_end = 20usize.saturating_add(distro_len);
    let total_end = distro_end.saturating_add(payload_len);
    if total_end != frame.len() {
        return Err(WindowsSensorError::Containment(
            "WSL guest vsock frame length mismatch or trailing bytes".to_string(),
        ));
    }
    let distro_raw = frame.get(20..distro_end).ok_or_else(|| {
        WindowsSensorError::Containment("WSL distro slice out of bounds".to_string())
    })?;
    let distro_str = std::str::from_utf8(distro_raw).map_err(|_| {
        WindowsSensorError::Containment("WSL distro name must be valid UTF-8".to_string())
    })?;
    if distro_str.chars().any(|c| c.is_control()) || distro_str.trim().is_empty() {
        return Err(WindowsSensorError::Containment(
            "WSL distro name must be non-empty without control characters".to_string(),
        ));
    }
    let payload = frame.get(distro_end..total_end).ok_or_else(|| {
        WindowsSensorError::Containment("WSL payload slice out of bounds".to_string())
    })?;
    Ok(WslGuestStreamRecord {
        session_id,
        vm_id,
        pid_namespace,
        distro_name: distro_str.trim().to_string(),
        host_correlation_tag: "wsl-host".to_string(),
        payload: payload.to_vec(),
    })
}

pub fn brand_wsl_guest_path() -> Result<String, WindowsSensorError> {
    Ok(load_windows_brand_config()?.wsl_guest_rel_path)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.saturating_add(4))?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.saturating_add(2))?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn zeroize_slice(bytes: &mut [u8]) {
    for slot in bytes.iter_mut() {
        #[allow(
            unsafe_code,
            reason = "Volatile byte write prevents dead-store elimination on token wipe."
        )]
        // SAFETY: slot is a valid exclusive &mut u8 reference.
        unsafe {
            std::ptr::write_volatile(slot, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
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
    fn single_use_token_store_consumes_once_and_zeroizes() {
        let store = WslEnrollmentTokenStore::new();
        assert!(store.register_token(vec![]).is_err());
        store
            .register_token(b"tok-single-use-xyz".to_vec())
            .unwrap();
        assert_eq!(store.pending_count(), 1);
        let first = store.take_single_use_token().expect("first consume");
        assert_eq!(first.as_bytes(), b"tok-single-use-xyz");
        assert_eq!(store.pending_count(), 0);
        assert!(store.take_single_use_token().is_none());
    }

    #[test]
    fn decodes_wsl_guest_vsock_frame_with_host_correlation_and_rejects_bad_frames() {
        let mut frame = WSL_GUEST_STREAM_MAGIC.to_vec();
        frame.extend_from_slice(&7u32.to_le_bytes());
        frame.extend_from_slice(&99u32.to_le_bytes());
        frame.extend_from_slice(&4026531836u32.to_le_bytes());
        frame.extend_from_slice(&6u16.to_le_bytes());
        frame.extend_from_slice(&5u16.to_le_bytes());
        frame.extend_from_slice(b"Ubuntu");
        frame.extend_from_slice(b"event");
        let rec = decode_wsl_guest_vsock_frame(&frame).unwrap();
        assert_eq!(rec.session_id, 7);
        assert_eq!(rec.vm_id, 99);
        assert_eq!(rec.distro_name, "Ubuntu");
        assert_eq!(rec.host_correlation_tag, "wsl-host");
        assert_eq!(rec.payload, b"event");

        let mut trailing = frame.clone();
        trailing.push(0);
        assert!(decode_wsl_guest_vsock_frame(&trailing).is_err());

        let mut ctrl = WSL_GUEST_STREAM_MAGIC.to_vec();
        ctrl.extend_from_slice(&7u32.to_le_bytes());
        ctrl.extend_from_slice(&99u32.to_le_bytes());
        ctrl.extend_from_slice(&4026531836u32.to_le_bytes());
        ctrl.extend_from_slice(&4u16.to_le_bytes());
        ctrl.extend_from_slice(&1u16.to_le_bytes());
        ctrl.extend_from_slice(b"Ub\n1");
        ctrl.extend_from_slice(b"x");
        assert!(decode_wsl_guest_vsock_frame(&ctrl).is_err());
    }
}
