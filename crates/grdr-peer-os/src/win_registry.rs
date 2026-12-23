// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Reads OS-managed settings on Windows: the MSI installer's `UpdateAuthority` under
//! `HKLM\SOFTWARE\<product>` and the administrator's policy under
//! `HKLM\SOFTWARE\Policies\<product>` (Group Policy, Intune, or any registry-based manager).

use grdr_model::UpdateAuthority;

#[cfg(any(windows, test))]
const POLICY_UPDATE_AUTHORITY: &str = "UpdateAuthority";

/// One registry value as the policy reader sees it.
#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RegistryValue {
    Text(String),
    Number(u32),
}

/// What an administrator's policy sets. Every field is `None` when the policy leaves it unset.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsPolicy {
    pub update_authority: Option<UpdateAuthority>,
}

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
        let brand = grdr_schema::brand::embedded().ok()?;
        let subkey = brand.windows_product_registry_subkey()?;
        match read_hklm_values(&subkey, &["UpdateAuthority"])
            .into_iter()
            .next()?
        {
            Some(RegistryValue::Text(text)) => parse_authority_value(&text),
            _ => None,
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Reads the administrator's policy from `HKLM\SOFTWARE\Policies\<product>`; empty off Windows.
#[must_use]
pub fn read_windows_policy() -> WindowsPolicy {
    #[cfg(windows)]
    {
        let Some(subkey) = grdr_schema::brand::embedded()
            .ok()
            .and_then(|brand| brand.windows_policy_registry_subkey())
        else {
            return WindowsPolicy::default();
        };
        let names = [POLICY_UPDATE_AUTHORITY];
        let values = read_hklm_values(&subkey, &names);
        policy_from_values(|name| {
            names
                .iter()
                .position(|candidate| *candidate == name)
                .and_then(|index| values.get(index).cloned().flatten())
        })
    }
    #[cfg(not(windows))]
    {
        WindowsPolicy::default()
    }
}

#[cfg(any(windows, test))]
fn policy_from_values(read: impl Fn(&str) -> Option<RegistryValue>) -> WindowsPolicy {
    WindowsPolicy {
        update_authority: match read(POLICY_UPDATE_AUTHORITY) {
            Some(RegistryValue::Text(text)) => parse_authority_value(&text),
            _ => None,
        },
    }
}

/// Validates an OS-sourced `ProgramData` directory candidate without trusting env vars.
#[must_use]
pub fn validate_program_data_candidate(raw: &str) -> Option<std::path::PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('%')
        || trimmed.contains("..")
        || trimmed.chars().any(|c| c == '\0' || c.is_control())
    {
        return None;
    }
    let path = std::path::PathBuf::from(trimmed);
    let is_win_drive_abs = {
        let bytes = trimmed.as_bytes();
        bytes.len() >= 3
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
            && matches!(bytes.get(2), Some(b'\\' | b'/'))
    };
    if !is_win_drive_abs || !grdr_ports::is_local_non_network_path(&path) {
        return None;
    }
    Some(path)
}

/// Resolves the OS-authoritative Windows `ProgramData` directory from `HKLM` (never from the
/// mutable `ProgramData` environment variable). Returns `None` off Windows or if validation fails.
#[must_use]
pub fn os_program_data_dir() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        use grdr_ports::{LocalFsPort, RegularEntryKind};
        let raw = read_hklm_values(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
            &["ProgramData"],
        )
        .into_iter()
        .next()
        .flatten();
        let sys_drive = windows_system_drive();
        let candidate = match raw {
            Some(RegistryValue::Text(text)) => {
                let expanded = if let (Some(rest), Some(drive)) = (
                    text.strip_prefix("%SystemDrive%\\")
                        .or_else(|| text.strip_prefix("%SystemDrive%/")),
                    sys_drive.as_deref(),
                ) {
                    format!("{drive}\\{rest}")
                } else {
                    text
                };
                validate_program_data_candidate(&expanded)
            }
            _ => sys_drive.as_deref().and_then(|drive| {
                validate_program_data_candidate(&format!("{drive}\\ProgramData"))
            }),
        }?;
        match crate::local_fs::OsLocalFs.inspect_nofollow(&candidate) {
            Ok(RegularEntryKind::Dir) => Some(candidate),
            _ => None,
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Reads OS-authoritative Windows directory via GetSystemWindowsDirectoryW"
)]
fn windows_system_drive() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = [0u16; 260];
    let len = u32::try_from(buf.len()).unwrap_or(260);
    // SAFETY: `buf` is writable for `len` UTF-16 code units.
    let written = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), len) };
    if written == 0 || usize::try_from(written).unwrap_or(usize::MAX) >= buf.len() {
        return None;
    }
    let slice = buf.get(..usize::try_from(written).ok()?)?;
    let text = String::from_utf16_lossy(slice);
    let drive = text.get(..2)?;
    let bytes = drive.as_bytes();
    (bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':'))
        .then(|| drive.to_owned())
}

/// One entry per name, in order: the value, or `None` when the key or the value is absent or of
/// an unsupported type.
#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Reads optional HKLM registry values through the Win32 registry API"
)]
fn read_hklm_values(subkey_path: &str, names: &[&str]) -> Vec<Option<RegistryValue>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegOpenKeyExW,
        RegQueryValueExW,
    };

    let subkey: Vec<u16> = subkey_path
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut hkey: HKEY = null_mut();
    // SAFETY: `subkey` is null-terminated UTF-16 and `hkey` receives the opened handle.
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return names.iter().map(|_| None).collect();
    }
    let _guard = RegKeyGuard(hkey);
    names
        .iter()
        .map(|name| {
            let value_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut buf = [0u8; 256];
            let mut buf_len = u32::try_from(buf.len()).unwrap_or(256);
            let mut kind = 0u32;
            // SAFETY: `hkey` is open, `value_name` is null-terminated UTF-16, and `buf` holds
            // `buf_len` bytes.
            let q_rc = unsafe {
                RegQueryValueExW(
                    hkey,
                    value_name.as_ptr(),
                    null(),
                    &mut kind,
                    buf.as_mut_ptr(),
                    &mut buf_len,
                )
            };
            if q_rc != ERROR_SUCCESS {
                return None;
            }
            let used = usize::try_from(buf_len).unwrap_or(0).min(buf.len());
            let bytes = buf.get(..used).unwrap_or(&[]);
            match kind {
                REG_SZ | REG_EXPAND_SZ => Some(RegistryValue::Text(decode_utf16_text(bytes))),
                REG_DWORD => bytes
                    .first_chunk::<4>()
                    .map(|word| RegistryValue::Number(u32::from_le_bytes(*word))),
                _ => None,
            }
        })
        .collect()
}

#[cfg(windows)]
fn decode_utf16_text(bytes: &[u8]) -> String {
    let (chunks, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = chunks
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(units.get(..end).unwrap_or(&[]))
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
    fn validate_program_data_rejects_unc_env_and_traversal() {
        assert_eq!(
            validate_program_data_candidate(r"C:\ProgramData"),
            Some(std::path::PathBuf::from(r"C:\ProgramData"))
        );
        assert!(validate_program_data_candidate(r"\\server\share\ProgramData").is_none());
        assert!(validate_program_data_candidate(r"%ProgramData%\Guardrails").is_none());
        assert!(validate_program_data_candidate(r"C:\ProgramData\..\Windows").is_none());
        assert!(validate_program_data_candidate("ProgramData").is_none());
    }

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

    #[test]
    fn a_policy_value_of_the_wrong_type_or_an_unknown_authority_stays_unset() {
        let read = |value: Option<RegistryValue>| policy_from_values(move |_| value.clone());
        assert_eq!(
            read(Some(RegistryValue::Text(" Managed ".into()))).update_authority,
            Some(UpdateAuthority::Managed)
        );
        for unset in [
            None,
            Some(RegistryValue::Number(1)),
            Some(RegistryValue::Text("sometimes".into())),
            Some(RegistryValue::Text(String::new())),
        ] {
            assert_eq!(read(unset), WindowsPolicy::default());
        }
    }

    /// The value names the daemon reads are the ones the administrative template offers.
    #[test]
    fn every_value_the_reader_reads_is_declared_in_the_administrative_template() {
        let admx = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../deploy/packaging/windows/guardrails.admx"),
        )
        .expect("administrative template");
        #[cfg(windows)]
        {
            let subkey = grdr_schema::brand::embedded()
                .expect("brand manifest")
                .windows_policy_registry_subkey()
                .expect("policy registry subkey");
            assert!(admx.contains(&format!("key=\"{subkey}\"")), "key {subkey}");
        }
        assert!(
            admx.contains(&format!("valueName=\"{POLICY_UPDATE_AUTHORITY}\"")),
            "value {POLICY_UPDATE_AUTHORITY}"
        );
    }
}
