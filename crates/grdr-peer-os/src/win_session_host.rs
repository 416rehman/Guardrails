// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Whether this Windows host serves several people at once (Terminal Server, RDSH, AVD). The rule
//! is the one of the MSI launch condition in `deploy/packaging/wix/Package.wxs`, so the installer
//! and the daemon refuse the same hosts (`docs/design/08` R14).

use thiserror::Error;

/// Edition id Windows reports for the multi-session SKUs (Windows Enterprise multi-session, AVD).
const MULTI_SESSION_EDITION_ID: &str = "ServerRdsh";

/// The Terminal Services role of the host, from its suite flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalServicesMode {
    Absent,
    RemoteAdministration,
    ApplicationServer,
}

/// What the multi-session rule reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsSessionHost {
    pub terminal_services: TerminalServicesMode,
    pub edition_id: Option<String>,
}

/// Why a host counts as multi-session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultiSessionReason {
    TerminalServer,
    MultiSessionEdition,
}

#[derive(Debug, Error)]
pub enum SessionHostError {
    #[error("GRDR-PEER-0009: the Windows session host could not be read: {0}")]
    Query(String),
}

impl MultiSessionReason {
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::TerminalServer => "Terminal Server with the Remote Desktop Session Host role",
            Self::MultiSessionEdition => "a multi-session Windows edition (AVD, Windows 365)",
        }
    }
}

/// `Some` when the host is multi-session: Terminal Server in application mode, or a multi-session edition.
#[must_use]
pub fn multi_session_reason(host: &WindowsSessionHost) -> Option<MultiSessionReason> {
    if host.terminal_services == TerminalServicesMode::ApplicationServer {
        return Some(MultiSessionReason::TerminalServer);
    }
    host.edition_id
        .as_deref()
        .is_some_and(|edition| edition.eq_ignore_ascii_case(MULTI_SESSION_EDITION_ID))
        .then_some(MultiSessionReason::MultiSessionEdition)
}

/// Reads this host and applies the rule. Hosts that are not Windows are never multi-session in this sense.
pub fn detect_multi_session_host() -> Result<Option<MultiSessionReason>, SessionHostError> {
    #[cfg(windows)]
    {
        read_windows_session_host().map(|host| multi_session_reason(&host))
    }
    #[cfg(not(windows))]
    {
        Ok(None)
    }
}

#[cfg(windows)]
fn read_windows_session_host() -> Result<WindowsSessionHost, SessionHostError> {
    use windows_sys::Win32::System::SystemServices::{VER_SUITE_SINGLEUSERTS, VER_SUITE_TERMINAL};

    let terminal = suite_present(VER_SUITE_TERMINAL)?;
    let single_user = suite_present(VER_SUITE_SINGLEUSERTS)?;
    let terminal_services = match (terminal, single_user) {
        (false, _) => TerminalServicesMode::Absent,
        (true, true) => TerminalServicesMode::RemoteAdministration,
        (true, false) => TerminalServicesMode::ApplicationServer,
    };
    Ok(WindowsSessionHost {
        terminal_services,
        edition_id: read_edition_id()?,
    })
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "VerifyVersionInfoW asks whether the OS suite flags include one suite"
)]
fn suite_present(suite: u32) -> Result<bool, SessionHostError> {
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::{ERROR_OLD_WIN_VERSION, GetLastError};
    use windows_sys::Win32::System::SystemInformation::{
        OSVERSIONINFOEXW, VER_SUITENAME, VerSetConditionMask, VerifyVersionInfoW,
    };
    use windows_sys::Win32::System::SystemServices::VER_AND;

    let query_error = |what: &str| SessionHostError::Query(what.to_owned());
    let mut info = OSVERSIONINFOEXW {
        dwOSVersionInfoSize: u32::try_from(size_of::<OSVERSIONINFOEXW>())
            .map_err(|_| query_error("structure size"))?,
        wSuiteMask: u16::try_from(suite).map_err(|_| query_error("suite flag"))?,
        ..OSVERSIONINFOEXW::default()
    };
    let condition = u8::try_from(VER_AND).map_err(|_| query_error("condition flag"))?;
    // SAFETY: pure computation on a plain integer mask.
    let mask = unsafe { VerSetConditionMask(0, VER_SUITENAME, condition) };
    // SAFETY: `info` is a live, fully initialised OSVERSIONINFOEXW with its size field set.
    let matched = unsafe { VerifyVersionInfoW(&mut info, VER_SUITENAME, mask) } != 0;
    if matched {
        return Ok(true);
    }
    // SAFETY: reads the calling thread's last error, set by the failed call above.
    let last_error = unsafe { GetLastError() };
    if last_error == ERROR_OLD_WIN_VERSION {
        Ok(false)
    } else {
        Err(SessionHostError::Query(format!(
            "VerifyVersionInfoW failed with Win32 status {last_error}"
        )))
    }
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "RegGetValueW reads the Windows EditionID string from HKLM"
)]
fn read_edition_id() -> Result<Option<String>, SessionHostError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW,
    };

    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain(std::iter::once(0)).collect() };
    let subkey = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let value = wide("EditionID");
    let mut buf = [0u16; 64];
    let mut bytes = u32::try_from(std::mem::size_of_val(&buf))
        .map_err(|_| SessionHostError::Query("EditionID buffer size overflow".to_owned()))?;
    // SAFETY: both names are NUL-terminated UTF-16 and `buf` holds `bytes` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS {
        return Err(SessionHostError::Query(format!(
            "RegGetValueW(EditionID) failed with Win32 status {rc}"
        )));
    }
    let text = decode_registry_sz_bytes(&buf, bytes)
        .ok_or_else(|| SessionHostError::Query("EditionID is not valid UTF-16".to_owned()))?;
    Ok(Some(text))
}

#[cfg(any(windows, test))]
fn decode_registry_sz_bytes(buf: &[u16], bytes: u32) -> Option<String> {
    let used_units = usize::try_from(bytes).ok()?.checked_div(2)?;
    let bounded = buf.get(..used_units.min(buf.len()))?;
    let end = bounded
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(bounded.len());
    String::from_utf16(bounded.get(..end)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(terminal_services: TerminalServicesMode, edition: Option<&str>) -> WindowsSessionHost {
        WindowsSessionHost {
            terminal_services,
            edition_id: edition.map(str::to_owned),
        }
    }

    #[test]
    fn workstations_and_remote_administration_hosts_are_single_session() {
        for (mode, edition) in [
            (TerminalServicesMode::Absent, Some("Professional")),
            (TerminalServicesMode::Absent, None),
            (
                TerminalServicesMode::RemoteAdministration,
                Some("ServerStandard"),
            ),
        ] {
            assert_eq!(
                multi_session_reason(&host(mode, edition)),
                None,
                "{mode:?} {edition:?}"
            );
        }
    }

    #[test]
    fn terminal_server_in_application_mode_is_multi_session() {
        assert_eq!(
            multi_session_reason(&host(
                TerminalServicesMode::ApplicationServer,
                Some("ServerStandard")
            )),
            Some(MultiSessionReason::TerminalServer)
        );
    }

    #[test]
    fn the_multi_session_edition_is_refused_whatever_its_terminal_role_and_case() {
        for mode in [
            TerminalServicesMode::Absent,
            TerminalServicesMode::RemoteAdministration,
        ] {
            for edition in ["ServerRdsh", "serverrdsh"] {
                assert_eq!(
                    multi_session_reason(&host(mode, Some(edition))),
                    Some(MultiSessionReason::MultiSessionEdition)
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn this_windows_test_host_is_single_session() {
        assert!(matches!(detect_multi_session_host(), Ok(None)));
    }

    #[cfg(not(windows))]
    #[test]
    fn other_hosts_are_never_multi_session() {
        assert!(matches!(detect_multi_session_host(), Ok(None)));
    }

    #[test]
    fn registry_edition_decoding_is_bounded_by_returned_bytes() {
        let mut buf = [b'X' as u16; 8];
        for (slot, unit) in buf.iter_mut().zip("Pro\0".encode_utf16()) {
            *slot = unit;
        }
        assert_eq!(decode_registry_sz_bytes(&buf, 8).as_deref(), Some("Pro"));
        assert_eq!(decode_registry_sz_bytes(&buf, 4).as_deref(), Some("Pr"));
        assert_eq!(decode_registry_sz_bytes(&buf, 0).as_deref(), Some(""));
    }
}
