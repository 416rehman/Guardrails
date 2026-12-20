// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Service configuration verification (`QueryServiceConfigW`) before SCM demand-start.

use std::path::Path;

#[cfg(any(windows, test))]
use crate::ServiceError;

#[cfg(any(windows, test))]
pub(crate) const SERVICE_WIN32_OWN_PROCESS_RAW: u32 = 0x0000_0010;

/// Expected SCM configuration enforced before calling `StartServiceW`.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedServiceConfig<'a> {
    pub binary_path: &'a Path,
    pub account_name: &'a str,
}

#[cfg(any(windows, test))]
pub(crate) fn parse_service_binary_path(
    raw: &str,
    expected_has_spaces: bool,
) -> Result<&str, ServiceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(ServiceError::NotifyFailed(
            "SCM service binary path is empty or contains NUL".to_owned(),
        ));
    }
    if let Some(after_open) = trimmed.strip_prefix('"') {
        let Some((quoted, tail)) = after_open.split_once('"') else {
            return Err(ServiceError::NotifyFailed(
                "SCM service binary path has unterminated quote".to_owned(),
            ));
        };
        if quoted.is_empty() {
            return Err(ServiceError::NotifyFailed(
                "SCM service binary path quotes are empty".to_owned(),
            ));
        }
        if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
            return Err(ServiceError::NotifyFailed(
                "SCM service binary path has unexpected text after closing quote".to_owned(),
            ));
        }
        return Ok(quoted);
    }
    if expected_has_spaces {
        return Err(ServiceError::NotifyFailed(
            "SCM service binary path must be quoted when containing spaces".to_owned(),
        ));
    }
    let exe = trimmed.split(char::is_whitespace).next().unwrap_or("");
    if exe.is_empty() {
        return Err(ServiceError::NotifyFailed(
            "SCM service binary path has no executable token".to_owned(),
        ));
    }
    Ok(exe)
}

#[cfg(any(windows, test))]
fn normalize_windows_path(text: &str) -> String {
    let trimmed = text.trim();
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    stripped.replace('/', r"\").to_lowercase()
}

#[cfg(any(windows, test))]
pub(crate) fn validate_service_config_fields(
    service_name: &str,
    service_type: u32,
    raw_binary_path: &str,
    raw_account_name: &str,
    expected_bin_str: &str,
    expected_account: &str,
    canonical_match: bool,
) -> Result<(), ServiceError> {
    if service_type != SERVICE_WIN32_OWN_PROCESS_RAW {
        return Err(ServiceError::NotifyFailed(format!(
            "SCM service '{service_name}' has unexpected dwServiceType 0x{service_type:x}"
        )));
    }
    let expected_has_spaces = expected_bin_str.chars().any(char::is_whitespace);
    let parsed_bin = parse_service_binary_path(raw_binary_path, expected_has_spaces)?;
    if !canonical_match
        && normalize_windows_path(parsed_bin) != normalize_windows_path(expected_bin_str)
    {
        return Err(ServiceError::NotifyFailed(format!(
            "SCM service '{service_name}' binary path does not match verified executable"
        )));
    }
    let acct = raw_account_name.trim();
    if acct.is_empty() || !acct.eq_ignore_ascii_case(expected_account.trim()) {
        return Err(ServiceError::NotifyFailed(format!(
            "SCM service '{service_name}' account does not match declared identity"
        )));
    }
    Ok(())
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "QueryServiceConfigW queries Win32 SCM service binary path, type, and account"
)]
pub(crate) fn query_and_verify_service_config(
    svc_raw: windows_sys::Win32::System::Services::SC_HANDLE,
    service_name: &str,
    expected: ExpectedServiceConfig<'_>,
) -> Result<(), ServiceError> {
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
    use windows_sys::Win32::System::Services::{QUERY_SERVICE_CONFIGW, QueryServiceConfigW};

    const MAX_SERVICE_CONFIG_BYTES: u32 = 65_536;

    let mut needed: u32 = 0;
    // SAFETY: zero-length query with null buffer asks Win32 for the required byte count.
    let first_ok = unsafe { QueryServiceConfigW(svc_raw, null_mut(), 0, &mut needed) };
    if first_ok != 0 {
        return Err(ServiceError::NotifyFailed(
            "QueryServiceConfigW unexpectedly succeeded with empty buffer".to_owned(),
        ));
    }
    // SAFETY: GetLastError has no safety preconditions.
    let first_err = unsafe { GetLastError() };
    if first_err != ERROR_INSUFFICIENT_BUFFER || needed == 0 || needed > MAX_SERVICE_CONFIG_BYTES {
        return Err(ServiceError::NotifyFailed(format!(
            "QueryServiceConfigW size probe failed (err={first_err}, bytes={needed})"
        )));
    }
    let words = usize::try_from(needed)
        .map_err(|_| ServiceError::NotifyFailed("service config size overflow".to_owned()))?
        .div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    let buf_bytes = u32::try_from(buf.len().saturating_mul(std::mem::size_of::<u64>()))
        .map_err(|_| ServiceError::NotifyFailed("service config buffer overflow".to_owned()))?;
    let mut written: u32 = 0;
    // SAFETY: `buf` is 8-byte aligned storage large enough for `needed` bytes.
    let ok = unsafe {
        QueryServiceConfigW(
            svc_raw,
            buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
            buf_bytes,
            &mut written,
        )
    };
    if ok == 0 {
        return Err(ServiceError::NotifyFailed(format!(
            "QueryServiceConfigW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let min_bytes = std::mem::size_of::<QUERY_SERVICE_CONFIGW>();
    let total_bytes = buf.len().saturating_mul(std::mem::size_of::<u64>());
    let written_bytes = usize::try_from(written)
        .map_err(|_| ServiceError::NotifyFailed("QueryServiceConfigW size overflow".to_owned()))?;
    if written_bytes < min_bytes || total_bytes < min_bytes {
        return Err(ServiceError::NotifyFailed(
            "QueryServiceConfigW returned truncated struct".to_owned(),
        ));
    }
    let cfg_ptr = buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: `buf` is 8-byte aligned and holds at least `size_of::<QUERY_SERVICE_CONFIGW>()`.
    let cfg = unsafe { cfg_ptr.read() };
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start.saturating_add(written_bytes.min(total_bytes));
    let raw_bin = read_bounded_wide_string(cfg.lpBinaryPathName, buf_start, buf_end)?;
    let raw_account = read_bounded_wide_string(cfg.lpServiceStartName, buf_start, buf_end)?;
    let expected_bin_str = expected.binary_path.to_string_lossy();
    let expected_has_spaces = expected_bin_str.chars().any(char::is_whitespace);
    let parsed_bin = parse_service_binary_path(&raw_bin, expected_has_spaces)?;
    let canonical_match = paths_match_canonical(Path::new(parsed_bin), expected.binary_path);
    validate_service_config_fields(
        service_name,
        cfg.dwServiceType,
        &raw_bin,
        &raw_account,
        &expected_bin_str,
        expected.account_name,
        canonical_match,
    )
}

#[cfg(windows)]
fn paths_match_canonical(configured: &Path, expected: &Path) -> bool {
    let (Ok(cfg_canon), Ok(exp_canon)) = (
        std::fs::canonicalize(configured),
        std::fs::canonicalize(expected),
    ) else {
        return false;
    };
    normalize_windows_path(&cfg_canon.to_string_lossy())
        == normalize_windows_path(&exp_canon.to_string_lossy())
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Reads NUL-terminated UTF-16 string bounded inside QueryServiceConfigW buffer"
)]
fn read_bounded_wide_string(
    ptr: *mut u16,
    buf_start: usize,
    buf_end: usize,
) -> Result<String, ServiceError> {
    if ptr.is_null() {
        return Ok(String::new());
    }
    let addr = ptr as usize;
    if addr < buf_start || addr >= buf_end || !addr.is_multiple_of(std::mem::align_of::<u16>()) {
        return Err(ServiceError::NotifyFailed(
            "QueryServiceConfigW returned out-of-bounds string pointer".to_owned(),
        ));
    }
    let max_units = buf_end
        .saturating_sub(addr)
        .checked_div(std::mem::size_of::<u16>())
        .unwrap_or(0);
    // SAFETY: `ptr` is aligned and lies inside the allocated buffer covering `max_units` UTF-16 values.
    let slice = unsafe { std::slice::from_raw_parts(ptr, max_units) };
    let len = slice.iter().position(|unit| *unit == 0).ok_or_else(|| {
        ServiceError::NotifyFailed("QueryServiceConfigW string missing NUL terminator".to_owned())
    })?;
    let units = slice.get(..len).unwrap_or(&[]);
    String::from_utf16(units).map_err(|_| {
        ServiceError::NotifyFailed("QueryServiceConfigW string is invalid UTF-16".to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_service_binary_path_handles_quoted_and_unquoted_paths() {
        assert_eq!(
            parse_service_binary_path(
                r#""C:\Program Files\Guardrails ADR\bin\grdr-engine.exe" --device-id local"#,
                true,
            )
            .expect("quoted path with spaces"),
            r"C:\Program Files\Guardrails ADR\bin\grdr-engine.exe"
        );
        assert_eq!(
            parse_service_binary_path(r"C:\grdr\grdr-uplink.exe daemon-worker", false)
                .expect("unquoted path without spaces"),
            r"C:\grdr\grdr-uplink.exe"
        );
        assert!(
            parse_service_binary_path(
                r"C:\Program Files\Guardrails ADR\bin\grdr-engine.exe --device-id local",
                true,
            )
            .is_err(),
            "unquoted path with spaces must be rejected"
        );
        assert!(parse_service_binary_path(r#""C:\Program Files\grdr.exe"#, true).is_err());
        assert!(parse_service_binary_path(r#""C:\grdr.exe"extra"#, false).is_err());
        assert!(parse_service_binary_path("", false).is_err());
        assert!(parse_service_binary_path("C:\\a.exe\0bad", false).is_err());
    }

    #[test]
    fn validate_service_config_fields_rejects_bad_type_path_or_account() {
        let expected_bin = r"C:\Program Files\Guardrails ADR\bin\grdr-engine.exe";
        let expected_acct = r"NT SERVICE\grdr-engine";
        let quoted = format!(r#""{expected_bin}" --device-id local-endpoint"#);

        assert!(
            validate_service_config_fields(
                "grdr-engine",
                SERVICE_WIN32_OWN_PROCESS_RAW,
                &quoted,
                expected_acct,
                expected_bin,
                expected_acct,
                false,
            )
            .is_ok()
        );
        assert!(
            validate_service_config_fields(
                "grdr-engine",
                SERVICE_WIN32_OWN_PROCESS_RAW,
                &quoted,
                r"nt service\GRDR-ENGINE",
                expected_bin,
                expected_acct,
                false,
            )
            .is_ok()
        );
        assert!(
            validate_service_config_fields(
                "grdr-engine",
                0x20,
                &quoted,
                expected_acct,
                expected_bin,
                expected_acct,
                false,
            )
            .is_err(),
            "shared-process service type must fail"
        );
        assert!(
            validate_service_config_fields(
                "grdr-engine",
                SERVICE_WIN32_OWN_PROCESS_RAW,
                r"C:\Program Files\Guardrails ADR\bin\grdr-engine.exe",
                expected_acct,
                expected_bin,
                expected_acct,
                false,
            )
            .is_err(),
            "unquoted path with spaces must fail even when text matches"
        );
        assert!(
            validate_service_config_fields(
                "grdr-engine",
                SERVICE_WIN32_OWN_PROCESS_RAW,
                r#""C:\Other\grdr-engine.exe""#,
                expected_acct,
                expected_bin,
                expected_acct,
                false,
            )
            .is_err()
        );
        assert!(
            validate_service_config_fields(
                "grdr-engine",
                SERVICE_WIN32_OWN_PROCESS_RAW,
                &quoted,
                "LocalSystem",
                expected_bin,
                expected_acct,
                false,
            )
            .is_err()
        );
    }
}
