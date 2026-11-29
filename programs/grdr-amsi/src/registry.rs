// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_BINARY, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_QWORD,
    REG_SZ, RRF_RT_REG_BINARY, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW,
    RegGetValueW, RegSetValueExW,
};

const MAX_STRING_VALUE_UNITS: usize = 512;
const MAX_BINARY_VALUE_BYTES: usize = 256;

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn read_string(subkey: &str, name: &str) -> Option<String> {
    let subkey_w = wide(subkey);
    let name_w = wide(name);
    let mut buf = vec![0u16; MAX_STRING_VALUE_UNITS];
    let mut bytes = u32::try_from(buf.len().saturating_mul(2)).ok()?;
    #[allow(unsafe_code, reason = "Read a REG_SZ value from HKLM.")]
    // SAFETY: names are NUL-terminated UTF-16 and buf holds `bytes` writable bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            name_w.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let units = usize::try_from(bytes).ok()?.checked_div(2)?;
    let text = buf.get(..units)?;
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    let value = String::from_utf16(text.get(..end)?).ok()?;
    (!value.is_empty()).then_some(value)
}

pub(crate) fn read_binary(subkey: &str, name: &str) -> Option<Vec<u8>> {
    let subkey_w = wide(subkey);
    let name_w = wide(name);
    let mut buf = vec![0u8; MAX_BINARY_VALUE_BYTES];
    let mut len = u32::try_from(buf.len()).ok()?;
    #[allow(unsafe_code, reason = "Read a REG_BINARY value from HKLM.")]
    // SAFETY: names are NUL-terminated UTF-16 and buf holds `len` writable bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            name_w.as_ptr(),
            RRF_RT_REG_BINARY,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    buf.truncate(usize::try_from(len).ok()?);
    Some(buf)
}

struct OpenKey(HKEY);

impl OpenKey {
    fn create(subkey: &str) -> Result<Self, u32> {
        let subkey_w = wide(subkey);
        let mut key: HKEY = null_mut();
        #[allow(unsafe_code, reason = "Create or open a writable HKLM key.")]
        // SAFETY: subkey_w is NUL-terminated UTF-16 and key receives the opened handle.
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null(),
                &mut key,
                null_mut(),
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(Self(key))
        } else {
            Err(rc)
        }
    }

    fn set(&self, name: Option<&str>, kind: u32, data: &[u8]) -> Result<(), u32> {
        let name_w = name.map(wide);
        let name_ptr = name_w.as_ref().map_or(null(), |w| w.as_ptr());
        let len = u32::try_from(data.len()).map_err(|_| ERROR_FILE_NOT_FOUND)?;
        #[allow(unsafe_code, reason = "Write one registry value.")]
        // SAFETY: self.0 is an open key, name_ptr is null or NUL-terminated UTF-16 and data holds len bytes.
        let rc = unsafe { RegSetValueExW(self.0, name_ptr, 0, kind, data.as_ptr(), len) };
        if rc == ERROR_SUCCESS { Ok(()) } else { Err(rc) }
    }
}

impl Drop for OpenKey {
    fn drop(&mut self) {
        #[allow(unsafe_code, reason = "Close the registry key once.")]
        // SAFETY: self.0 came from RegCreateKeyExW and is closed once.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

fn wide_bytes(text: &str) -> Vec<u8> {
    wide(text).into_iter().flat_map(u16::to_le_bytes).collect()
}

pub(crate) fn set_string(subkey: &str, name: Option<&str>, value: &str) -> Result<(), u32> {
    OpenKey::create(subkey)?.set(name, REG_SZ, &wide_bytes(value))
}

pub(crate) fn set_binary(subkey: &str, name: &str, value: &[u8]) -> Result<(), u32> {
    OpenKey::create(subkey)?.set(Some(name), REG_BINARY, value)
}

pub(crate) fn set_dword(subkey: &str, name: &str, value: u32) -> Result<(), u32> {
    OpenKey::create(subkey)?.set(Some(name), REG_DWORD, &value.to_le_bytes())
}

pub(crate) fn set_qword(subkey: &str, name: &str, value: u64) -> Result<(), u32> {
    OpenKey::create(subkey)?.set(Some(name), REG_QWORD, &value.to_le_bytes())
}

/// Removes a key tree; an already absent key counts as removed.
pub(crate) fn delete_tree(subkey: &str) -> Result<(), u32> {
    let subkey_w = wide(subkey);
    #[allow(unsafe_code, reason = "Delete a registry key tree under HKLM.")]
    // SAFETY: subkey_w is NUL-terminated UTF-16.
    let rc = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr()) };
    if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(rc)
    }
}
