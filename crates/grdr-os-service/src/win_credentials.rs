// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::{self, ErrorKind};
use std::ptr::{NonNull, null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_SESSION, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use windows_sys::Win32::Security::Cryptography::{
    CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory, CryptUnprotectMemory,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_BINARY, REG_OPTION_NON_VOLATILE,
    RRF_RT_REG_BINARY, RRF_SUBKEY_WOW6464KEY, RegCloseKey, RegCreateKeyExW, RegGetValueW,
    RegSetValueExW,
};

const WIN_SECRET_BYTES: u32 = 32;
const SECRET_BYTES: usize = WIN_SECRET_BYTES as usize;

/// A session credential whose contents can only be unsealed by this process.
pub struct ProcessCredential {
    name: Vec<u16>,
}

struct CredentialBuffer(NonNull<CREDENTIALW>);

impl ProcessCredential {
    /// Seal the input in place before storing it in Credential Manager.
    #[allow(
        unsafe_code,
        reason = "Seal and store a secret with the Windows credential APIs"
    )]
    pub fn store(name: &str, secret: &mut [u8; SECRET_BYTES]) -> io::Result<Self> {
        let mut name = wide(name)?;
        // SAFETY: the writable buffer is a multiple of the DPAPI block size.
        if unsafe {
            CryptProtectMemory(
                secret.as_mut_ptr().cast(),
                WIN_SECRET_BYTES,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let cred = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: name.as_mut_ptr(),
            CredentialBlobSize: WIN_SECRET_BYTES,
            CredentialBlob: secret.as_mut_ptr(),
            Persist: CRED_PERSIST_SESSION,
            ..CREDENTIALW::default()
        };
        // SAFETY: name and the sealed buffer are live for CredWriteW.
        if unsafe { CredWriteW(&cred, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { name })
    }

    #[allow(unsafe_code, reason = "Read and unseal a Windows process credential")]
    pub fn load(&self, secret: &mut [u8; SECRET_BYTES]) -> io::Result<()> {
        let mut ptr = null_mut();
        // SAFETY: name is NUL-terminated and ptr receives a CredFree allocation.
        if unsafe { CredReadW(self.name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let buffer = CredentialBuffer(NonNull::new(ptr).ok_or(ErrorKind::InvalidData)?);
        // SAFETY: CredReadW returned a live CREDENTIALW managed by buffer.
        let cred = unsafe { buffer.0.as_ref() };
        if cred.CredentialBlobSize != WIN_SECRET_BYTES || cred.CredentialBlob.is_null() {
            return Err(ErrorKind::InvalidData.into());
        }
        // SAFETY: both buffers have SECRET_BYTES bytes in disjoint storage.
        unsafe {
            std::ptr::copy_nonoverlapping(cred.CredentialBlob, secret.as_mut_ptr(), SECRET_BYTES)
        };
        // SAFETY: secret is writable and has the same size used for sealing.
        if unsafe {
            CryptUnprotectMemory(
                secret.as_mut_ptr().cast(),
                WIN_SECRET_BYTES,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for ProcessCredential {
    #[allow(unsafe_code, reason = "Delete the session credential on normal exit")]
    fn drop(&mut self) {
        // SAFETY: name is the NUL-terminated name passed to CredWriteW.
        let _ = unsafe { CredDeleteW(self.name.as_ptr(), CRED_TYPE_GENERIC, 0) };
    }
}

impl Drop for CredentialBuffer {
    #[allow(unsafe_code, reason = "Free the allocation returned by CredReadW")]
    fn drop(&mut self) {
        // SAFETY: the non-null pointer came from CredReadW and is freed once.
        unsafe { CredFree(self.0.as_ptr().cast()) };
    }
}

#[allow(unsafe_code, reason = "Read a size-bounded HKLM registry value")]
pub fn read_machine_binary(key: &str, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let key = wide(key)?;
    let mut size = u32::try_from(limit).map_err(|_| ErrorKind::InvalidInput)?;
    let mut bytes = vec![0; limit];
    // SAFETY: key is NUL-terminated and bytes owns size writable bytes.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            null(),
            RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY,
            null_mut(),
            bytes.as_mut_ptr().cast(),
            &mut size,
        )
    };
    match status {
        ERROR_FILE_NOT_FOUND => Ok(None),
        ERROR_SUCCESS => {
            bytes.truncate(usize::try_from(size).map_err(|_| ErrorKind::InvalidData)?);
            Ok(Some(bytes))
        }
        status => Err(registry_error(status)),
    }
}

#[allow(unsafe_code, reason = "Write a binary HKLM registry value")]
pub fn write_machine_binary(key: &str, bytes: &[u8]) -> io::Result<()> {
    let key = wide(key)?;
    let size = u32::try_from(bytes.len()).map_err(|_| ErrorKind::InvalidInput)?;
    let mut handle: HKEY = null_mut();
    // SAFETY: key is NUL-terminated and handle receives the opened registry key.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            null(),
            &mut handle,
            null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(registry_error(status));
    }
    // SAFETY: handle was opened above and bytes owns size readable bytes.
    let status = unsafe {
        let status = RegSetValueExW(handle, null(), 0, REG_BINARY, bytes.as_ptr(), size);
        RegCloseKey(handle);
        status
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(registry_error(status))
    }
}

fn wide(value: &str) -> io::Result<Vec<u16>> {
    if value.is_empty() || value.contains('\0') {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(value.encode_utf16().chain([0]).collect())
}

fn registry_error(status: u32) -> io::Error {
    i32::try_from(status).map_or_else(
        |_| io::Error::other("Windows registry returned an invalid status"),
        io::Error::from_raw_os_error,
    )
}
