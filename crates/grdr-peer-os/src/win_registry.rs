// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Reads OS-managed MSI installer settings (`HKLM\SOFTWARE\GuardrailsADR\UpdateAuthority`) on Windows.

use grdr_model::UpdateAuthority;

#[cfg(windows)]
struct RegKeyGuard(windows_sys::Win32::System::Registry::HKEY);

#[cfg(windows)]
impl Drop for RegKeyGuard {
    #[allow(unsafe_code, reason = "Closes Win32 HKEY opened by RegOpenKeyExW")]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was opened via `RegOpenKeyExW` and is closed once on drop.
            unsafe {
                let _ = windows_sys::Win32::System::Registry::RegCloseKey(self.0);
            }
        }
    }
}

/// Reads `UpdateAuthority` from the Windows MSI registry key when present and valid.
#[must_use]
pub fn read_windows_update_authority() -> Option<UpdateAuthority> {
    #[cfg(windows)]
    {
        read_hklm_update_authority()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Reads optional HKLM product UpdateAuthority MSI registry setting"
)]
fn read_hklm_update_authority() -> Option<UpdateAuthority> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RegOpenKeyExW, RegQueryValueExW,
    };

    let brand = grdr_schema::brand::embedded().ok()?;
    let subkey_path = brand.windows_product_registry_subkey()?;
    let subkey: Vec<u16> = subkey_path
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val_name: Vec<u16> = "UpdateAuthority\0".encode_utf16().collect();
    let mut hkey: HKEY = null_mut();
    // SAFETY: `subkey` is null-terminated UTF-16 and `hkey` receives the opened handle.
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }
    let _guard = RegKeyGuard(hkey);
    let mut buf = [0u8; 256];
    let mut buf_len = u32::try_from(buf.len()).unwrap_or(256);
    let mut kind = 0u32;
    // SAFETY: `hkey` is open, `val_name` is null-terminated UTF-16, and `buf` holds `buf_len` bytes.
    let q_rc = unsafe {
        RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            null(),
            &mut kind,
            buf.as_mut_ptr(),
            &mut buf_len,
        )
    };
    if q_rc != ERROR_SUCCESS || kind != REG_SZ {
        return None;
    }
    let used = usize::try_from(buf_len).unwrap_or(0).min(buf.len());
    let (chunks, _) = buf.get(..used).unwrap_or(&[]).as_chunks::<2>();
    let u16s: Vec<u16> = chunks
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    let decoded = String::from_utf16_lossy(u16s.get(..end).unwrap_or(&[]));
    parse_authority_value(&decoded)
}

#[cfg(any(windows, test))]
pub(crate) fn parse_authority_value(raw: &str) -> Option<UpdateAuthority> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') {
        return None;
    }
    trimmed.parse::<UpdateAuthority>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_registry_authority_and_ignores_unexpanded_msi_tokens() {
        assert_eq!(
            parse_authority_value("self"),
            Some(UpdateAuthority::SelfManaged)
        );
        assert_eq!(
            parse_authority_value("managed"),
            Some(UpdateAuthority::Managed)
        );
        assert_eq!(parse_authority_value("image"), Some(UpdateAuthority::Image));
        assert_eq!(parse_authority_value("[GRDR_UPDATE_AUTHORITY]"), None);
        assert_eq!(parse_authority_value(""), None);
    }
}
