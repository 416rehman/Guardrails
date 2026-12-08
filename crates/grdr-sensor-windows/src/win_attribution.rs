// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Windows local process attribution metadata (`SID`, integrity/AppContainer containment,
//! and bounded PE image SHA-256) for sensor observations (`#566`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use grdr_crypto::{Sha256Hasher, encode_lower_hex};
use grdr_ports::SensorProcessMetadata;

const MAX_HASH_CACHE_ENTRIES: usize = 512;
const MAX_HASH_FILE_BYTES: u64 = 64 * 1024 * 1024;
const HASH_READ_CHUNK_BYTES: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WindowsProcessAttribution {
    pub creation_time_100ns: u64,
    pub image_path: Option<String>,
    pub user_sid: Option<String>,
    pub is_contained: Option<bool>,
    pub image_sha256: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedWinFileHash {
    len: u64,
    modified: Option<SystemTime>,
    sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct WinFileHashCache {
    entries: BTreeMap<PathBuf, CachedWinFileHash>,
}

impl WinFileHashCache {
    pub fn sha256_file(&mut self, path: &Path) -> Option<String> {
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return None;
        }
        let len = meta.len();
        if len == 0 || len > MAX_HASH_FILE_BYTES {
            return None;
        }
        let modified = meta.modified().ok();
        if let Some(hit) = self.entries.get(path)
            && hit.len == len
            && hit.modified == modified
        {
            return Some(hit.sha256.clone());
        }
        let digest = hash_regular_file_bounded(path, len)?;
        if self.entries.len() >= MAX_HASH_CACHE_ENTRIES
            && let Some(oldest_key) = self.entries.keys().next().cloned()
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            path.to_path_buf(),
            CachedWinFileHash {
                len,
                modified,
                sha256: digest.clone(),
            },
        );
        Some(digest)
    }

    pub fn enrich_sensor_meta(&mut self, meta: &mut SensorProcessMetadata) {
        if (meta.windows_sid.is_none() || meta.contained.is_none())
            && let Some(pid) = meta.pid
        {
            let live = query_process_attribution_fields(pid);
            if meta.windows_sid.is_none() {
                meta.windows_sid = live.user_sid;
            }
            if meta.contained.is_none() {
                meta.contained = live.is_contained;
            }
            if meta.executable_path.is_none() {
                meta.executable_path = live.image_path;
            }
            if meta.start_time.is_none() && live.creation_time_100ns != 0 {
                meta.start_time = Some(live.creation_time_100ns);
            }
        }
        if meta.sha256.is_none()
            && let Some(image) = meta.executable_path.as_deref()
        {
            meta.sha256 = self.sha256_file(Path::new(image));
        }
    }
}

pub(crate) fn sysmon_process_meta(
    system_pid: u32,
    data: &BTreeMap<String, String>,
) -> SensorProcessMetadata {
    let pid = data
        .get("ProcessId")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .or((system_pid != 0).then_some(system_pid));
    let ppid = data
        .get("ParentProcessId")
        .and_then(|v| v.trim().parse::<u32>().ok());
    let windows_sid = data
        .get("UserSid")
        .or_else(|| data.get("User"))
        .filter(|v| v.trim().starts_with("S-1-"))
        .map(|v| v.trim().to_string());
    let executable_path = data.get("Image").cloned();
    let cwd = data.get("CurrentDirectory").cloned();
    let sha256 = data
        .get("Hashes")
        .and_then(|h| extract_sha256_from_hashes(h));
    SensorProcessMetadata {
        pid,
        ppid,
        windows_sid,
        executable_path,
        cwd,
        sha256,
        ..SensorProcessMetadata::default()
    }
}

fn hash_regular_file_bounded(path: &Path, expected_len: u64) -> Option<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let file: File = opts.open(path).ok()?;
    let opened = file.metadata().ok()?;
    if opened.file_type().is_symlink() || !opened.is_file() || opened.len() != expected_len {
        return None;
    }

    let mut hasher = Sha256Hasher::new();
    let mut reader = file.take(MAX_HASH_FILE_BYTES.saturating_add(1));
    let mut buf = [0u8; HASH_READ_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let read_n = reader.read(&mut buf).ok()?;
        if read_n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(read_n).unwrap_or(u64::MAX));
        if total > MAX_HASH_FILE_BYTES {
            return None;
        }
        if let Some(chunk) = buf.get(..read_n) {
            hasher.update(chunk);
        }
    }
    Some(encode_lower_hex(&hasher.finalize_digest()))
}

pub fn extract_sha256_from_hashes(raw: &str) -> Option<String> {
    for part in raw.split([',', ';', ' ']) {
        let trimmed = part.trim();
        let candidate = trimmed
            .strip_prefix("SHA256=")
            .or_else(|| trimmed.strip_prefix("sha256="))
            .unwrap_or(trimmed);
        if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(candidate.to_ascii_lowercase());
        }
    }
    None
}

#[cfg(windows)]
struct LocalAllocGuard(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for LocalAllocGuard {
    #[allow(unsafe_code, reason = "Frees Win32 ConvertSidToStringSidW buffer.")]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Pointer returned by ConvertSidToStringSidW.
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.0);
            }
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "Query process token information safely.")]
fn query_token(
    tok: windows_sys::Win32::Foundation::HANDLE,
    class: i32,
) -> Option<(Vec<u64>, usize)> {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
    use windows_sys::Win32::Security::GetTokenInformation;

    let mut needed: u32 = 0;
    // SAFETY: Probe buffer length cleanly.
    let _ = unsafe { GetTokenInformation(tok, class, std::ptr::null_mut(), 0, &mut needed) };
    // SAFETY: GetLastError has no safety preconditions.
    if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    let alloc_len = usize::try_from(needed).ok()?;
    if alloc_len == 0 || alloc_len > 64 * 1024 {
        return None;
    }
    let words = alloc_len.div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    let buf_bytes = words.saturating_mul(std::mem::size_of::<u64>());
    let buf_u32 = u32::try_from(buf_bytes).unwrap_or(u32::MAX);
    let mut written: u32 = 0;
    // SAFETY: `buf` is 8-byte aligned with `buf_bytes` capacity.
    let ok = unsafe {
        GetTokenInformation(
            tok,
            class,
            buf.as_mut_ptr().cast::<c_void>(),
            buf_u32,
            &mut written,
        )
    };
    let written_usize = usize::try_from(written).ok()?;
    (ok != 0 && written_usize > 0 && written_usize <= buf_bytes).then_some((buf, written_usize))
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "Convert Win32 PSID into UTF-8 SID string.")]
fn psid_to_string(psid: windows_sys::Win32::Security::PSID) -> Option<String> {
    use core::ffi::c_void;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    if psid.is_null() {
        return None;
    }
    let mut wide: *mut u16 = std::ptr::null_mut();
    // SAFETY: Allocates NUL-terminated UTF-16 string freed by LocalAllocGuard.
    let ok = unsafe { ConvertSidToStringSidW(psid, &mut wide) };
    let _guard = LocalAllocGuard(wide.cast::<c_void>());
    if ok == 0 || wide.is_null() {
        return None;
    }
    let mut units = Vec::with_capacity(64);
    for offset in 0..256isize {
        // SAFETY: Bounded scan inside NUL-terminated buffer returned by ConvertSidToStringSidW.
        let ch = unsafe { *wide.offset(offset) };
        if ch == 0 {
            return String::from_utf16(&units).ok();
        }
        units.push(ch);
    }
    None
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "Read integrity level subauthority RID safely.")]
fn integrity_is_low(tok_handle: windows_sys::Win32::Foundation::HANDLE) -> Option<bool> {
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, TOKEN_MANDATORY_LABEL, TokenIntegrityLevel,
    };

    let (il_buf, written) = query_token(tok_handle, TokenIntegrityLevel)?;
    if written < std::mem::size_of::<TOKEN_MANDATORY_LABEL>() {
        return None;
    }
    // SAFETY: il_buf is 8-byte aligned and sized >= TOKEN_MANDATORY_LABEL.
    let label = unsafe { il_buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>().read() };
    let psid = label.Label.Sid;
    if psid.is_null() {
        return None;
    }
    // SAFETY: Non-null kernel SID returned by GetTokenInformation.
    let count_ptr = unsafe { GetSidSubAuthorityCount(psid) };
    if count_ptr.is_null() {
        return None;
    }
    // SAFETY: Non-null count pointer.
    let count = unsafe { *count_ptr };
    if count == 0 {
        return None;
    }
    // SAFETY: Index < count verified.
    let rid_ptr = unsafe { GetSidSubAuthority(psid, u32::from(count.saturating_sub(1))) };
    if rid_ptr.is_null() {
        return None;
    }
    // SAFETY: Valid RID pointer.
    Some(unsafe { *rid_ptr } < 0x2000)
}

#[cfg(windows)]
pub(crate) fn query_process_attribution_fields(pid: u32) -> WindowsProcessAttribution {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenIsAppContainer, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    if pid <= 4 || pid == std::process::id() {
        return WindowsProcessAttribution::default();
    }

    #[allow(unsafe_code, reason = "Open process for limited query attribution.")]
    // SAFETY: OpenProcess returns null on access denial or exit.
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw_proc.is_null() {
        return WindowsProcessAttribution::default();
    }
    #[allow(unsafe_code, reason = "Wrap non-null process HANDLE.")]
    // SAFETY: Verified non-null immediately above.
    let proc_guard = unsafe { OwnedHandle::from_raw_handle(raw_proc as RawHandle) };
    let proc_handle = proc_guard.as_raw_handle() as HANDLE;

    let creation_time_100ns = crate::win_process::read_process_creation_100ns(proc_handle);
    let mut buf = vec![0u16; 1_024];
    let mut len = u32::try_from(buf.len()).unwrap_or(1_024);
    #[allow(unsafe_code, reason = "Query process executable path.")]
    // SAFETY: proc_handle is valid and buf holds len UTF-16 units.
    let path_ok = unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) };
    let image_path = if path_ok != 0 && len > 0 {
        usize::try_from(len)
            .ok()
            .and_then(|n| buf.get(..n))
            .map(String::from_utf16_lossy)
    } else {
        None
    };

    let mut tok_raw: HANDLE = std::ptr::null_mut();
    #[allow(unsafe_code, reason = "Open process token for SID and containment.")]
    // SAFETY: Valid process handle and writable HANDLE output pointer.
    let tok_ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut tok_raw) };
    if tok_ok == 0 || tok_raw.is_null() {
        return WindowsProcessAttribution {
            creation_time_100ns,
            image_path,
            ..WindowsProcessAttribution::default()
        };
    }
    #[allow(unsafe_code, reason = "Wrap non-null token HANDLE.")]
    // SAFETY: Verified non-null immediately above.
    let tok_guard = unsafe { OwnedHandle::from_raw_handle(tok_raw as RawHandle) };
    let tok_handle = tok_guard.as_raw_handle() as HANDLE;

    let user_sid = query_token(tok_handle, TokenUser).and_then(|(u_buf, written)| {
        if written < std::mem::size_of::<TOKEN_USER>() {
            return None;
        }
        #[allow(unsafe_code, reason = "Read aligned TOKEN_USER from u64 storage.")]
        // SAFETY: u_buf is 8-byte aligned and sized >= TOKEN_USER.
        let user = unsafe { u_buf.as_ptr().cast::<TOKEN_USER>().read() };
        psid_to_string(user.User.Sid)
    });

    let mut app_container: u32 = 0;
    let mut ac_len: u32 = 0;
    #[allow(unsafe_code, reason = "Query TokenIsAppContainer DWORD.")]
    // SAFETY: Stack u32 storage matches TokenIsAppContainer output size.
    let ac_ok = unsafe {
        GetTokenInformation(
            tok_handle,
            TokenIsAppContainer,
            (&raw mut app_container).cast::<c_void>(),
            u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4),
            &mut ac_len,
        )
    };
    let in_app_container = ac_ok != 0 && app_container != 0;

    let low_il = integrity_is_low(tok_handle);

    let is_contained = Some(in_app_container || low_il.unwrap_or(false));
    WindowsProcessAttribution {
        creation_time_100ns,
        image_path,
        user_sid,
        is_contained,
        image_sha256: None,
    }
}

#[cfg(not(windows))]
pub(crate) fn query_process_attribution_fields(_pid: u32) -> WindowsProcessAttribution {
    WindowsProcessAttribution::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sha256_from_sysmon_hashes_and_caches_file_digest() {
        let digest = "a".repeat(64);
        assert_eq!(
            extract_sha256_from_hashes(&format!("MD5=1234,SHA256={}", digest.to_ascii_uppercase())),
            Some(digest.clone())
        );
        assert!(extract_sha256_from_hashes("MD5=1234").is_none());

        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "grdr-win-attr-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        let bin = dir.join("tool.exe");
        fs::write(&bin, b"pe-image-bytes").expect("write pe");
        let expected = grdr_crypto::sha256_hex(b"pe-image-bytes");
        let mut cache = WinFileHashCache::default();
        assert_eq!(cache.sha256_file(&bin).as_deref(), Some(expected.as_str()));
        assert_eq!(cache.sha256_file(&bin).as_deref(), Some(expected.as_str()));
        let _ = fs::remove_dir_all(&dir);
    }
}
