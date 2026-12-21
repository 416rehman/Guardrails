// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Windows protected owner-only DACL creation and handle-based verification for key files.

use std::ffi::OsStr;
use std::fs;
use std::io::Read as _;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::{FromRawHandle as _, RawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS,
    ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    EqualSid, IsValidSid, IsWellKnownSid, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING, MoveFileExW,
    OPEN_ALWAYS, OPEN_EXISTING, READ_CONTROL,
};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::key_file_acl::{KeyFileScope, MAX_KEY_FILE_BYTES, WriteOutcome, unique_temp_path};
use crate::key_file_acl_rw::PrivateFileCreate;
use crate::key_file_acl_win_sec::{
    TokenPrincipal, current_token_principal, verify_handle_security,
};

const MAX_SID_CHARS: usize = 256;
const REPLACE_MAX_ATTEMPTS: usize = 9;
const REPLACE_INITIAL_BACKOFF_MS: u64 = 5;
const REPLACE_MAX_BACKOFF_MS: u64 = 160;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MoveAttempt {
    Moved,
    AlreadyExists,
    Retryable(u32),
    Fatal(u32),
}

pub(crate) struct LocalFreeGuard(pub(crate) HLOCAL);

pub(crate) struct HandleGuard(pub(crate) HANDLE);

struct TempFileGuard<'a>(&'a Path);

pub(crate) struct Win32OpenSpec<'a> {
    pub(crate) access: u32,
    pub(crate) share_mode: u32,
    pub(crate) sa: Option<&'a SECURITY_ATTRIBUTES>,
    pub(crate) disposition: u32,
    pub(crate) flags: u32,
    pub(crate) missing_returns_none: bool,
    pub(crate) access_denied_msg: &'static str,
}

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[allow(
                unsafe_code,
                reason = "LocalFree releases Win32 security buffers once."
            )]
            // SAFETY: self.0 was returned by a Win32 allocation API and has not yet been freed.
            unsafe {
                let _ = LocalFree(self.0);
            }
            self.0 = null_mut();
        }
    }
}

impl HandleGuard {
    pub(crate) fn from_raw(handle: HANDLE) -> Result<Self, CryptoError> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(CryptoError::Io("invalid Windows file handle".into()));
        }
        Ok(Self(handle))
    }

    pub(crate) fn into_raw(mut self) -> HANDLE {
        let raw = self.0;
        self.0 = INVALID_HANDLE_VALUE;
        raw
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            #[allow(
                unsafe_code,
                reason = "CloseHandle releases an owned Win32 HANDLE once."
            )]
            // SAFETY: self.0 is a valid open Win32 HANDLE owned solely by HandleGuard.
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = INVALID_HANDLE_VALUE;
        }
    }
}

impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

pub(crate) fn open_win32_handle(
    path: &Path,
    spec: Win32OpenSpec<'_>,
) -> Result<Option<HandleGuard>, CryptoError> {
    let wide = encode_wide_nul(path.as_os_str())?;
    let sa_ptr = spec.sa.map_or(null(), std::ptr::from_ref);
    #[allow(
        unsafe_code,
        reason = "Open path via CreateFileW with caller-verified reparse flags and attributes."
    )]
    // SAFETY: wide is NUL-terminated UTF-16 valid for the call duration and sa_ptr is null or a valid SECURITY_ATTRIBUTES reference.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            spec.access,
            spec.share_mode,
            sa_ptr,
            spec.disposition,
            spec.flags,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        #[allow(
            unsafe_code,
            reason = "Read thread-local Win32 error code immediately after CreateFileW."
        )]
        // SAFETY: GetLastError takes no pointers and reads the calling thread error slot.
        let code = unsafe { GetLastError() };
        if spec.missing_returns_none
            && (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND)
        {
            return Ok(None);
        }
        if code == ERROR_ACCESS_DENIED {
            return Err(CryptoError::InsecurePermissions(format!(
                "{} {}",
                spec.access_denied_msg,
                path.display()
            )));
        }
        return Err(CryptoError::Io(format!(
            "open {}: win32 error {code}",
            path.display()
        )));
    }
    HandleGuard::from_raw(raw).map(Some)
}

pub(crate) fn read_verified_windows(
    path: &Path,
    max_bytes: usize,
    scope: KeyFileScope,
) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
    let Some(guard) = open_win32_handle(
        path,
        Win32OpenSpec {
            access: GENERIC_READ | READ_CONTROL,
            share_mode: FILE_SHARE_READ,
            sa: None,
            disposition: OPEN_EXISTING,
            flags: FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            missing_returns_none: true,
            access_denied_msg: "access denied opening key file",
        },
    )?
    else {
        return Ok(None);
    };
    let size = verify_handle_security(guard.0, path, max_bytes, scope)?;
    #[allow(
        unsafe_code,
        reason = "Transfer verified HANDLE ownership from HandleGuard into std::fs::File."
    )]
    // SAFETY: guard.into_raw() transfers unique handle ownership cleanly with no double-close.
    let file = unsafe { fs::File::from_raw_handle(guard.into_raw() as RawHandle) };
    let read_cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Zeroizing::new(Vec::with_capacity(size.min(max_bytes)));
    file.take(read_cap)
        .read_to_end(&mut buf)
        .map_err(|e| CryptoError::Io(format!("read {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(CryptoError::Io(format!(
            "key file {} exceeds max size {} bytes",
            path.display(),
            max_bytes
        )));
    }
    Ok(Some(buf))
}

fn scoped_security_attributes(
    scope: KeyFileScope,
) -> Result<(LocalFreeGuard, SECURITY_ATTRIBUTES), CryptoError> {
    let principal = current_token_principal()?;
    let sddl = build_scope_sddl(scope, &principal);
    let guard = parse_sddl_descriptor(&sddl)?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
        lpSecurityDescriptor: guard.0 as PSECURITY_DESCRIPTOR,
        bInheritHandle: 0,
    };
    Ok((guard, attrs))
}

pub(crate) fn open_private_rw_windows(
    path: &Path,
    scope: KeyFileScope,
    create: PrivateFileCreate,
) -> Result<Option<fs::File>, CryptoError> {
    let _sd_guard;
    let sa = if create == PrivateFileCreate::CreateIfMissing {
        let (guard, attrs) = scoped_security_attributes(scope)?;
        _sd_guard = Some(guard);
        Some(attrs)
    } else {
        _sd_guard = None;
        None
    };
    let disposition = match create {
        PrivateFileCreate::ExistingOnly => OPEN_EXISTING,
        PrivateFileCreate::CreateIfMissing => OPEN_ALWAYS,
    };
    let Some(guard) = open_win32_handle(
        path,
        Win32OpenSpec {
            access: GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            share_mode: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            sa: sa.as_ref(),
            disposition,
            flags: FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            missing_returns_none: create == PrivateFileCreate::ExistingOnly,
            access_denied_msg: "access denied opening file",
        },
    )?
    else {
        return Ok(None);
    };
    let _ = verify_handle_security(guard.0, path, MAX_KEY_FILE_BYTES, scope)?;
    #[allow(
        unsafe_code,
        reason = "Transfer verified HANDLE ownership from HandleGuard into std::fs::File."
    )]
    // SAFETY: guard.into_raw() transfers unique handle ownership cleanly with no double-close.
    Ok(Some(unsafe {
        fs::File::from_raw_handle(guard.into_raw() as RawHandle)
    }))
}

pub(crate) fn create_scoped_dir_windows(
    dir: &Path,
    scope: KeyFileScope,
) -> Result<std::io::Result<()>, CryptoError> {
    let (_sd_guard, sa) = scoped_security_attributes(scope)?;
    let wide_dir = encode_wide_nul(dir.as_os_str())?;
    #[allow(
        unsafe_code,
        reason = "Create missing private key ancestor directory with explicit owner-only DACL."
    )]
    // SAFETY: wide_dir is NUL-terminated UTF-16 and sa references a valid SDDL descriptor.
    let created = unsafe { CreateDirectoryW(wide_dir.as_ptr(), &sa) };
    if created != 0 {
        return Ok(Ok(()));
    }
    #[allow(unsafe_code, reason = "Read GetLastError after CreateDirectoryW.")]
    // SAFETY: GetLastError has no pointer arguments.
    let code = unsafe { GetLastError() };
    if code == ERROR_ALREADY_EXISTS {
        Ok(Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)))
    } else {
        Ok(Err(std::io::Error::from_raw_os_error(code as i32)))
    }
}

pub(crate) fn write_private_windows(
    path: &Path,
    content: &[u8],
    scope: KeyFileScope,
    overwrite: bool,
    parent_policy: crate::key_file_acl::ParentDirPolicy,
) -> Result<WriteOutcome, CryptoError> {
    if parent_policy == crate::key_file_acl::ParentDirPolicy::Ensure
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        crate::key_file_acl::ensure_private_parent_dir(parent, scope)?;
    }
    let (_sd_guard, sa) = scoped_security_attributes(scope)?;
    let tmp = unique_temp_path(path)?;
    let _cleanup = TempFileGuard(&tmp);
    let Some(handle_guard) = open_win32_handle(
        &tmp,
        Win32OpenSpec {
            access: GENERIC_WRITE,
            share_mode: 0,
            sa: Some(&sa),
            disposition: CREATE_NEW,
            flags: FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            missing_returns_none: false,
            access_denied_msg: "access denied creating temporary key file",
        },
    )?
    else {
        return Err(CryptoError::Io(format!(
            "temporary file handle missing for {}",
            tmp.display()
        )));
    };
    #[allow(
        unsafe_code,
        reason = "Transfer owned file handle to std::fs::File for buffered write."
    )]
    // SAFETY: handle_guard holds a unique valid Win32 handle.
    let mut file = unsafe { fs::File::from_raw_handle(handle_guard.into_raw() as RawHandle) };
    std::io::Write::write_all(&mut file, content)
        .map_err(|e| CryptoError::Io(format!("write {}: {e}", tmp.display())))?;
    std::io::Write::flush(&mut file)
        .map_err(|e| CryptoError::Io(format!("flush {}: {e}", tmp.display())))?;
    file.sync_all()
        .map_err(|e| CryptoError::Io(format!("sync {}: {e}", tmp.display())))?;
    drop(file);

    let wide_tmp = encode_wide_nul(tmp.as_os_str())?;
    let wide_dst = encode_wide_nul(path.as_os_str())?;
    let flags = if overwrite {
        MOVEFILE_REPLACE_EXISTING
    } else {
        0
    };
    let outcome = move_file_with_retry(
        &tmp,
        path,
        || {
            #[allow(
                unsafe_code,
                reason = "Install private key file onto final destination path."
            )]
            // SAFETY: wide_tmp and wide_dst are valid NUL-terminated UTF-16 paths.
            let moved = unsafe { MoveFileExW(wide_tmp.as_ptr(), wide_dst.as_ptr(), flags) };
            if moved != 0 {
                return MoveAttempt::Moved;
            }
            #[allow(
                unsafe_code,
                reason = "Read Win32 error code immediately after MoveFileExW."
            )]
            // SAFETY: GetLastError takes no pointers.
            let code = unsafe { GetLastError() };
            classify_move_error(overwrite, code)
        },
        std::thread::sleep,
    )?;
    if outcome == WriteOutcome::AlreadyExists {
        return Ok(WriteOutcome::AlreadyExists);
    }
    let max_bytes = content.len().max(crate::key_file_acl::MAX_KEY_FILE_BYTES);
    if read_verified_windows(path, max_bytes, scope)?.is_none() {
        return Err(CryptoError::Io(format!(
            "installed key file missing at {}",
            path.display()
        )));
    }
    Ok(WriteOutcome::Written)
}

fn classify_move_error(overwrite: bool, code: u32) -> MoveAttempt {
    if !overwrite && (code == ERROR_ALREADY_EXISTS || code == ERROR_FILE_EXISTS) {
        return MoveAttempt::AlreadyExists;
    }
    if overwrite && (code == ERROR_ACCESS_DENIED || code == ERROR_SHARING_VIOLATION) {
        return MoveAttempt::Retryable(code);
    }
    MoveAttempt::Fatal(code)
}

fn move_io_error(tmp: &Path, dst: &Path, code: u32) -> CryptoError {
    CryptoError::Io(format!(
        "move {} -> {}: win32 error {code}",
        tmp.display(),
        dst.display()
    ))
}

fn move_file_with_retry<M, S>(
    tmp: &Path,
    dst: &Path,
    mut attempt_move: M,
    mut sleep: S,
) -> Result<WriteOutcome, CryptoError>
where
    M: FnMut() -> MoveAttempt,
    S: FnMut(std::time::Duration),
{
    let mut delay_ms = REPLACE_INITIAL_BACKOFF_MS;
    for attempt in 0..REPLACE_MAX_ATTEMPTS {
        match attempt_move() {
            MoveAttempt::Moved => return Ok(WriteOutcome::Written),
            MoveAttempt::AlreadyExists => return Ok(WriteOutcome::AlreadyExists),
            MoveAttempt::Retryable(code) => {
                if attempt.saturating_add(1) >= REPLACE_MAX_ATTEMPTS {
                    return Err(move_io_error(tmp, dst, code));
                }
                sleep(std::time::Duration::from_millis(delay_ms));
                delay_ms = delay_ms.saturating_mul(2).min(REPLACE_MAX_BACKOFF_MS);
            }
            MoveAttempt::Fatal(code) => return Err(move_io_error(tmp, dst, code)),
        }
    }
    Err(move_io_error(tmp, dst, ERROR_ACCESS_DENIED))
}

pub(crate) fn sid_to_string(sid: PSID) -> Result<String, CryptoError> {
    let mut wide_ptr: *mut u16 = null_mut();
    #[allow(
        unsafe_code,
        reason = "Convert validated SID bytes to canonical SDDL SID string."
    )]
    // SAFETY: sid points to a validated SID and wide_ptr is freed by LocalFreeGuard.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide_ptr) };
    if ok == 0 || wide_ptr.is_null() {
        return Err(CryptoError::Io("ConvertSidToStringSidW failed".into()));
    }
    let _guard = LocalFreeGuard(wide_ptr as HLOCAL);
    let mut len: usize = 0;
    while len < MAX_SID_CHARS {
        #[allow(
            unsafe_code,
            reason = "Scan NUL-terminated UTF-16 SID string within fixed cap."
        )]
        // SAFETY: wide_ptr points to NUL-terminated buffer allocated by ConvertSidToStringSidW.
        let ch = unsafe { *wide_ptr.add(len) };
        if ch == 0 {
            #[allow(
                unsafe_code,
                reason = "Slice exact validated prefix before NUL terminator."
            )]
            // SAFETY: len <= index of NUL terminator inside valid ConvertSidToStringSidW allocation.
            let slice = unsafe { std::slice::from_raw_parts(wide_ptr, len) };
            return String::from_utf16(slice)
                .map_err(|e| CryptoError::Io(format!("invalid UTF-16 SID: {e}")));
        }
        len = len.saturating_add(1);
    }
    Err(CryptoError::Io("SID string exceeded max length".into()))
}

pub(crate) fn equal_sid(a: PSID, b: PSID) -> bool {
    if a.is_null() || b.is_null() {
        return false;
    }
    #[allow(unsafe_code, reason = "Compare two validated Win32 SIDs via EqualSid.")]
    // SAFETY: IsValidSid is checked before EqualSid.
    unsafe {
        IsValidSid(a) != 0 && IsValidSid(b) != 0 && EqualSid(a, b) != 0
    }
}

pub(crate) fn is_well_known(sid: PSID, kind: WELL_KNOWN_SID_TYPE) -> bool {
    if sid.is_null() {
        return false;
    }
    #[allow(
        unsafe_code,
        reason = "Check SID against Win32 well-known SID constant."
    )]
    // SAFETY: IsValidSid is checked before IsWellKnownSid.
    unsafe {
        IsValidSid(sid) != 0 && IsWellKnownSid(sid, kind) != 0
    }
}

pub(crate) fn verify_owner_sid(
    owner_sid: PSID,
    path: &Path,
    scope: KeyFileScope,
    principal: &TokenPrincipal,
) -> Result<(), CryptoError> {
    let valid_owner = match scope {
        KeyFileScope::User => {
            equal_sid(owner_sid, principal.user_sid_ptr())
                || (principal.in_admins && is_well_known(owner_sid, WinBuiltinAdministratorsSid))
                || principal
                    .owner_sid
                    .as_ref()
                    .is_some_and(|tok_owner| equal_sid(owner_sid, tok_owner.as_ptr() as PSID))
        }
        KeyFileScope::Protected => {
            is_well_known(owner_sid, WinLocalSystemSid)
                || is_well_known(owner_sid, WinBuiltinAdministratorsSid)
        }
    };
    if !valid_owner {
        return Err(CryptoError::InsecurePermissions(format!(
            "key file {} owner SID is not permitted for scope {:?}",
            path.display(),
            scope
        )));
    }
    Ok(())
}

fn build_scope_sddl(scope: KeyFileScope, principal: &TokenPrincipal) -> String {
    match scope {
        KeyFileScope::User => format!("D:P(A;;FA;;;{})", principal.user_sid_str),
        KeyFileScope::Protected => "D:P(A;;FA;;;SY)(A;;FA;;;BA)".to_string(),
    }
}

pub(crate) fn encode_wide_nul(s: &OsStr) -> Result<Vec<u16>, CryptoError> {
    let mut out: Vec<u16> = s.encode_wide().collect();
    if out.contains(&0) {
        return Err(CryptoError::InvalidKey(
            "key file path contains NUL byte".into(),
        ));
    }
    out.push(0);
    Ok(out)
}

pub(crate) fn parse_sddl_descriptor(sddl: &str) -> Result<LocalFreeGuard, CryptoError> {
    let wide = encode_wide_nul(OsStr::new(sddl))?;
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    #[allow(
        unsafe_code,
        reason = "Convert literal scope SDDL to Win32 security descriptor."
    )]
    // SAFETY: wide is NUL-terminated and sd is a valid stack out-pointer freed by LocalFreeGuard.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(CryptoError::Io(
            "failed building protected owner-only DACL security descriptor".into(),
        ));
    }
    Ok(LocalFreeGuard(sd as HLOCAL))
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
    };

    use crate::{load_or_create_keypair, load_or_create_keypair_with_scope};

    use super::*;

    fn test_dir(label: &str) -> std::path::PathBuf {
        let nonce = crate::random_bytes_16().unwrap_or([9u8; 16]);
        let hex = crate::encode_lower_hex(&nonce);
        std::env::temp_dir().join(format!("grdr-win-acl-{label}-{hex}"))
    }

    fn expect_crypto_err<T>(res: Result<T, CryptoError>) -> CryptoError {
        match res {
            Ok(_) => panic!("expected insecure permission refusal"),
            Err(err) => err,
        }
    }

    fn apply_sddl(path: &Path, sddl: &str) {
        let wide_path = encode_wide_nul(path.as_os_str()).unwrap();
        let sd_guard = parse_sddl_descriptor(sddl).unwrap();
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut ACL = null_mut();
        #[allow(
            unsafe_code,
            reason = "Extract test DACL pointer from self-relative descriptor."
        )]
        // SAFETY: sd_guard holds a valid Win32 security descriptor from parse_sddl_descriptor.
        let ok = unsafe {
            windows_sys::Win32::Security::GetSecurityDescriptorDacl(
                sd_guard.0 as PSECURITY_DESCRIPTOR,
                &mut present,
                &mut dacl,
                &mut defaulted,
            )
        };
        assert_ne!(ok, 0);
        let prot = if sddl.starts_with("D:P") {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        #[allow(
            unsafe_code,
            reason = "Apply intentionally wide or unprotected test DACL to verify refusal."
        )]
        // SAFETY: wide_path is NUL-terminated UTF-16 and dacl is valid for the call duration.
        let err = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | prot,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        assert_eq!(err, ERROR_SUCCESS, "SetNamedSecurityInfoW failed: {err}");
    }

    #[test]
    fn windows_key_file_creates_owner_only_dacl_and_refuses_wider_acl() {
        let dir = test_dir("dacls");
        fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("device.key");

        let kp1 = load_or_create_keypair(&key_path).unwrap();
        let kp2 = load_or_create_keypair(&key_path).unwrap();
        assert_eq!(kp1.key_id(), kp2.key_id());

        let principal = current_token_principal().unwrap();
        let user_sid = &principal.user_sid_str;

        for bad_sddl in [
            format!("D:P(A;;FA;;;{user_sid})(A;;FR;;;BU)"),
            format!("D:P(A;;FA;;;{user_sid})(A;;FR;;;WD)"),
            format!("D:P(A;;FA;;;{user_sid})(A;;FR;;;AU)"),
            format!("D:P(A;;FA;;;{user_sid})(A;;FR;;;AN)"),
            format!("D:(A;;FA;;;{user_sid})"),
        ] {
            apply_sddl(&key_path, &bad_sddl);
            let err = expect_crypto_err(load_or_create_keypair(&key_path));
            assert_eq!(
                err.code(),
                crate::CODE_CRYPTO_INSECURE_PERMISSIONS,
                "expected refusal for SDDL {bad_sddl}, got {err}"
            );
        }

        // NULL DACL grants Everyone access and must be rejected.
        let wide_path = encode_wide_nul(key_path.as_os_str()).unwrap();
        #[allow(
            unsafe_code,
            reason = "Apply NULL DACL in negative test to verify refusal."
        )]
        // SAFETY: wide_path is NUL-terminated UTF-16.
        let null_err = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        assert_eq!(null_err, ERROR_SUCCESS);
        let null_load_err = expect_crypto_err(load_or_create_keypair(&key_path));
        assert_eq!(
            null_load_err.code(),
            crate::CODE_CRYPTO_INSECURE_PERMISSIONS
        );

        // User-only file must be rejected under Protected scope unless user is SYSTEM.
        apply_sddl(&key_path, &format!("D:P(A;;FA;;;{user_sid})"));
        if !principal.is_system {
            let scope_err = expect_crypto_err(load_or_create_keypair_with_scope(
                &key_path,
                KeyFileScope::Protected,
            ));
            assert_eq!(scope_err.code(), crate::CODE_CRYPTO_INSECURE_PERMISSIONS);
        }

        // Passing a directory instead of a regular key file must be rejected.
        let dir_as_key = dir.join("not_a_file.key");
        fs::create_dir_all(&dir_as_key).unwrap();
        let dir_err = expect_crypto_err(load_or_create_keypair(&dir_as_key));
        assert_eq!(dir_err.code(), crate::CODE_CRYPTO_INSECURE_PERMISSIONS);

        let nested_dir = dir.join("nested");
        let inner_dir = nested_dir.join("child");
        let nested_key = inner_dir.join("nested.key");
        assert!(
            crate::write_private_key_bytes_no_clobber(&nested_key, b"secret", KeyFileScope::User)
                .unwrap()
        );
        crate::key_file_acl_win_sec::tests::verify_dir_dacl_for_test(
            &nested_dir,
            KeyFileScope::User,
        )
        .unwrap();
        crate::key_file_acl_win_sec::tests::verify_dir_dacl_for_test(
            &inner_dir,
            KeyFileScope::User,
        )
        .unwrap();

        let kp3 = load_or_create_keypair(&key_path).unwrap();
        assert_eq!(kp1.key_id(), kp3.key_id());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn move_file_with_retry_recovers_within_bound_with_jitterless_backoff() {
        let tmp = Path::new("deployment-keys.json.tmp");
        let dst = Path::new("deployment-keys.json");

        let mut sleeps = Vec::new();
        let mut attempts = 0usize;
        let outcome = move_file_with_retry(
            tmp,
            dst,
            || {
                attempts += 1;
                if attempts <= 3 {
                    classify_move_error(true, ERROR_ACCESS_DENIED)
                } else {
                    MoveAttempt::Moved
                }
            },
            |d| sleeps.push(d.as_millis()),
        )
        .unwrap();
        assert_eq!(outcome, WriteOutcome::Written);
        assert_eq!(attempts, 4);
        assert_eq!(sleeps, vec![5, 10, 20]);

        let mut sharing_sleeps = Vec::new();
        let mut sharing_attempts = 0usize;
        let outcome = move_file_with_retry(
            tmp,
            dst,
            || {
                sharing_attempts += 1;
                if sharing_attempts < REPLACE_MAX_ATTEMPTS {
                    let code = if sharing_attempts.is_multiple_of(2) {
                        ERROR_ACCESS_DENIED
                    } else {
                        ERROR_SHARING_VIOLATION
                    };
                    classify_move_error(true, code)
                } else {
                    MoveAttempt::Moved
                }
            },
            |d| sharing_sleeps.push(d.as_millis()),
        )
        .unwrap();
        assert_eq!(outcome, WriteOutcome::Written);
        assert_eq!(sharing_attempts, REPLACE_MAX_ATTEMPTS);
        assert_eq!(sharing_sleeps, vec![5, 10, 20, 40, 80, 160, 160, 160]);
    }

    #[test]
    fn move_file_with_retry_exhausts_and_skips_non_transient_or_no_clobber() {
        let tmp = Path::new("deployment-keys.json.tmp");
        let dst = Path::new("deployment-keys.json");

        for code in [ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION] {
            let mut sleeps = Vec::new();
            let mut attempts = 0usize;
            let err = move_file_with_retry(
                tmp,
                dst,
                || {
                    attempts += 1;
                    classify_move_error(true, code)
                },
                |d| sleeps.push(d.as_millis()),
            )
            .unwrap_err();
            assert_eq!(err.code(), crate::CODE_CRYPTO_IO);
            assert!(err.to_string().contains(&format!("win32 error {code}")));
            assert_eq!(attempts, REPLACE_MAX_ATTEMPTS);
            assert_eq!(sleeps.len(), REPLACE_MAX_ATTEMPTS - 1);
        }

        let mut fatal_sleeps = Vec::new();
        let mut fatal_attempts = 0usize;
        let fatal_err = move_file_with_retry(
            tmp,
            dst,
            || {
                fatal_attempts += 1;
                classify_move_error(true, ERROR_FILE_NOT_FOUND)
            },
            |d| fatal_sleeps.push(d.as_millis()),
        )
        .unwrap_err();
        assert_eq!(fatal_err.code(), crate::CODE_CRYPTO_IO);
        assert_eq!(fatal_attempts, 1);
        assert!(fatal_sleeps.is_empty());

        for no_clobber_code in [ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION] {
            let mut sleeps = Vec::new();
            let mut attempts = 0usize;
            let err = move_file_with_retry(
                tmp,
                dst,
                || {
                    attempts += 1;
                    classify_move_error(false, no_clobber_code)
                },
                |d| sleeps.push(d.as_millis()),
            )
            .unwrap_err();
            assert_eq!(err.code(), crate::CODE_CRYPTO_IO);
            assert_eq!(attempts, 1);
            assert!(sleeps.is_empty());
        }

        for exists_code in [ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS] {
            let mut sleeps = Vec::new();
            let outcome = move_file_with_retry(
                tmp,
                dst,
                || classify_move_error(false, exists_code),
                |d| sleeps.push(d.as_millis()),
            )
            .unwrap();
            assert_eq!(outcome, WriteOutcome::AlreadyExists);
            assert!(sleeps.is_empty());
        }
    }
}
