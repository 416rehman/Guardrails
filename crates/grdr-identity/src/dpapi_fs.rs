// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, FALSE, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING, READ_CONTROL,
    WRITE_DAC,
};

use crate::IdentityError;
use crate::dpapi::MAX_DPAPI_CIPHER_BYTES;
use crate::dpapi_sid::{
    create_vault_parent_dirs_secure, current_user_sid_string, encode_utf16_nul,
    parse_sddl_descriptor, verify_dpapi_handle_security,
};

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn check_parent_ancestors_no_reparse(dir: &Path) -> Result<(), IdentityError> {
    let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    for anc in parent.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(anc) {
            Ok(m) => {
                if m.file_type().is_symlink()
                    || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(IdentityError::SecretStore(
                        "DPAPI parent path traverses a symlink or reparse point".to_string(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(IdentityError::SecretStore(format!(
                    "cannot stat DPAPI parent ancestor: {e}"
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn ensure_real_vault_dir(dir: &Path) -> Result<(), IdentityError> {
    check_parent_ancestors_no_reparse(dir)?;
    let user_sid = current_user_sid_string()?;
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_vault_parent_dirs_secure(parent, &user_sid)?;
    }

    let dir_sddl = format!("D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)");
    let sd_guard = parse_sddl_descriptor(&dir_sddl)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
        lpSecurityDescriptor: sd_guard.0,
        bInheritHandle: FALSE,
    };
    let wide_dir = encode_utf16_nul(&dir.to_string_lossy())?;
    #[allow(
        unsafe_code,
        reason = "Create DPAPI vault directory atomically with protected owner-only DACL."
    )]
    // SAFETY: wide_dir is NUL-terminated UTF-16 and sa references live sd_guard descriptor.
    let created = unsafe { CreateDirectoryW(wide_dir.as_ptr(), &sa) };
    if created == 0 {
        let last_err = std::io::Error::last_os_error();
        let already_exists = last_err
            .raw_os_error()
            .and_then(|code| u32::try_from(code).ok())
            == Some(ERROR_ALREADY_EXISTS);
        if !already_exists {
            return Err(IdentityError::SecretStore(format!(
                "cannot create DPAPI vault dir: {last_err}"
            )));
        }
    }

    #[allow(
        unsafe_code,
        reason = "Open DPAPI vault directory without traversing reparse points."
    )]
    // SAFETY: wide_dir is NUL-terminated UTF-16 path.
    let raw_dir = unsafe {
        CreateFileW(
            wide_dir.as_ptr(),
            READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw_dir == INVALID_HANDLE_VALUE || raw_dir.is_null() {
        return Err(IdentityError::SecretStore(format!(
            "cannot open DPAPI vault dir handle: {}",
            std::io::Error::last_os_error()
        )));
    }
    #[allow(
        unsafe_code,
        reason = "Transfer CreateFileW directory handle ownership to OwnedHandle."
    )]
    // SAFETY: raw_dir was verified valid immediately above.
    let dir_handle = unsafe { OwnedHandle::from_raw_handle(raw_dir as RawHandle) };

    let mut info: BY_HANDLE_FILE_INFORMATION = {
        #[allow(
            unsafe_code,
            reason = "Zero-initialize Win32 file info struct for GetFileInformationByHandle."
        )]
        // SAFETY: BY_HANDLE_FILE_INFORMATION is plain old data where zero-init is valid.
        unsafe {
            core::mem::zeroed()
        }
    };
    let info_ok = {
        #[allow(
            unsafe_code,
            reason = "Query opened DPAPI vault handle attributes to reject reparse points."
        )]
        // SAFETY: dir_handle is a valid open handle and info is initialized.
        unsafe {
            GetFileInformationByHandle(dir_handle.as_raw_handle() as HANDLE, &mut info)
        }
    };
    if info_ok == 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(IdentityError::SecretStore(
            "DPAPI vault root must be a real non-reparse directory".to_string(),
        ));
    }

    let mut dacl_present = FALSE;
    let mut dacl_defaulted = FALSE;
    let mut dacl: *mut ACL = null_mut();
    #[allow(
        unsafe_code,
        reason = "Extract parsed DACL from protected SDDL descriptor."
    )]
    // SAFETY: sd_guard.0 is a valid initialized self-relative security descriptor.
    let dacl_ok = unsafe {
        GetSecurityDescriptorDacl(
            sd_guard.0,
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        )
    };
    if dacl_ok == 0 || dacl_present == 0 || dacl.is_null() {
        return Err(IdentityError::SecretStore(
            "parsed DPAPI directory descriptor missing DACL".to_string(),
        ));
    }
    #[allow(
        unsafe_code,
        reason = "Enforce protected owner-only DACL on opened DPAPI vault directory handle."
    )]
    // SAFETY: dir_handle and dacl are valid and non-null for this call.
    let sec_err = unsafe {
        SetSecurityInfo(
            dir_handle.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if sec_err != 0 {
        return Err(IdentityError::SecretStore(format!(
            "failed enforcing protected DACL on DPAPI vault dir (Win32 {sec_err})"
        )));
    }
    verify_dpapi_handle_security(dir_handle.as_raw_handle(), "DPAPI vault dir")
}

pub(crate) fn write_dpapi_file_secure(
    root_dir: &Path,
    target_path: &Path,
    sealed: &[u8],
) -> Result<(), IdentityError> {
    ensure_real_vault_dir(root_dir)?;
    if let Ok(meta) = fs::symlink_metadata(target_path)
        && (meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || !meta.is_file())
    {
        return Err(IdentityError::SecretStore(
            "DPAPI target path is a symlink, reparse point, or non-regular file".to_string(),
        ));
    }

    let user_sid = current_user_sid_string()?;
    let sddl = format!("D:P(A;;FA;;;{user_sid})(A;;FA;;;SY)");
    let sd_guard = parse_sddl_descriptor(&sddl)?;

    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".grdr-dpapi-{}-{seq}.tmp", std::process::id());
    let tmp_path = root_dir.join(tmp_name);
    let wide_tmp = encode_utf16_nul(&tmp_path.to_string_lossy())?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
        lpSecurityDescriptor: sd_guard.0,
        bInheritHandle: FALSE,
    };
    #[allow(
        unsafe_code,
        reason = "Create DPAPI staging file atomically with owner-only DACL and no reparse."
    )]
    // SAFETY: wide_tmp is NUL-terminated UTF-16 and sa references live sd_guard descriptor.
    let raw_handle = unsafe {
        CreateFileW(
            wide_tmp.as_ptr(),
            GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
        return Err(IdentityError::SecretStore(format!(
            "cannot create DPAPI staging file: {}",
            std::io::Error::last_os_error()
        )));
    }
    #[allow(
        unsafe_code,
        reason = "Transfer CreateFileW handle ownership to std::fs::File."
    )]
    // SAFETY: raw_handle was just created and verified valid immediately above.
    let mut file = unsafe { File::from_raw_handle(raw_handle as RawHandle) };

    if let Err(e) = file.write_all(sealed).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(IdentityError::SecretStore(format!(
            "failed writing DPAPI staging file: {e}"
        )));
    }
    drop(file);

    let wide_dst = encode_utf16_nul(&target_path.to_string_lossy())?;
    #[allow(unsafe_code, reason = "Atomically replace DPAPI secret file.")]
    // SAFETY: wide_tmp and wide_dst are NUL-terminated UTF-16 paths; tmp is local staging file.
    let moved = unsafe {
        MoveFileExW(
            wide_tmp.as_ptr(),
            wide_dst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(&tmp_path);
        return Err(IdentityError::SecretStore(format!(
            "failed replacing DPAPI secret file: {err}"
        )));
    }
    Ok(())
}

pub(crate) fn read_dpapi_file_secure(
    root_dir: &Path,
    target_path: &Path,
) -> Result<Option<Vec<u8>>, IdentityError> {
    read_dpapi_file_inner(root_dir, target_path, false)
}

pub(crate) fn read_dpapi_file_readonly(
    root_dir: &Path,
    target_path: &Path,
) -> Result<Option<Vec<u8>>, IdentityError> {
    read_dpapi_file_inner(root_dir, target_path, true)
}

fn verify_vault_dir_readonly(dir: &Path) -> Result<bool, IdentityError> {
    check_parent_ancestors_no_reparse(dir)?;
    let dir_file = match OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(IdentityError::SecretStore(format!(
                "open DPAPI vault dir: {e}"
            )));
        }
    };
    let meta = dir_file
        .metadata()
        .map_err(|e| IdentityError::SecretStore(format!("stat DPAPI dir: {e}")))?;
    if !meta.is_dir() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(IdentityError::SecretStore(
            "DPAPI vault root must be a real non-reparse directory".to_string(),
        ));
    }
    verify_dpapi_handle_security(dir_file.as_raw_handle(), "DPAPI vault dir")?;
    Ok(true)
}

fn stat_regular_nofollow_dpapi_file(
    target_path: &Path,
    not_regular_msg: &str,
) -> Result<bool, IdentityError> {
    let meta = match fs::symlink_metadata(target_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(IdentityError::SecretStore(format!(
                "cannot stat DPAPI secret file: {e}"
            )));
        }
    };
    if meta.file_type().is_symlink()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || !meta.is_file()
    {
        return Err(IdentityError::SecretStore(not_regular_msg.to_string()));
    }
    Ok(true)
}

fn read_dpapi_file_inner(
    root_dir: &Path,
    target_path: &Path,
    read_only: bool,
) -> Result<Option<Vec<u8>>, IdentityError> {
    if read_only {
        if !verify_vault_dir_readonly(root_dir)? {
            return Ok(None);
        }
    } else {
        ensure_real_vault_dir(root_dir)?;
    }
    if !stat_regular_nofollow_dpapi_file(
        target_path,
        "DPAPI secret path is a symlink, reparse point, or non-regular file",
    )? {
        return Ok(None);
    }

    let file = match OpenOptions::new()
        .access_mode(GENERIC_READ | READ_CONTROL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(target_path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(IdentityError::SecretStore(format!(
                "cannot open DPAPI secret file: {e}"
            )));
        }
    };
    let handle_meta = file.metadata().map_err(|e| {
        IdentityError::SecretStore(format!("cannot query open DPAPI handle metadata: {e}"))
    })?;
    if !handle_meta.is_file() || (handle_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(IdentityError::SecretStore(
            "opened DPAPI secret file is not a regular file".to_string(),
        ));
    }
    verify_dpapi_handle_security(file.as_raw_handle(), "DPAPI secret file")?;
    let cap = u64::try_from(MAX_DPAPI_CIPHER_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    let mut sealed = Vec::new();
    file.take(cap).read_to_end(&mut sealed).map_err(|e| {
        IdentityError::SecretStore(format!("failed reading DPAPI secret file: {e}"))
    })?;
    if sealed.len() > MAX_DPAPI_CIPHER_BYTES {
        return Err(IdentityError::SecretStore(
            "DPAPI secret file exceeds bounded maximum ciphertext size".to_string(),
        ));
    }
    Ok(Some(sealed))
}

pub(crate) fn delete_dpapi_file_secure(
    root_dir: &Path,
    target_path: &Path,
) -> Result<(), IdentityError> {
    ensure_real_vault_dir(root_dir)?;
    if !stat_regular_nofollow_dpapi_file(
        target_path,
        "refusing to delete non-regular or reparse DPAPI entry",
    )? {
        return Ok(());
    }
    fs::remove_file(target_path)
        .map_err(|e| IdentityError::SecretStore(format!("failed deleting DPAPI secret: {e}")))
}
