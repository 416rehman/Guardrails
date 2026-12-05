// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The home folder of the account a profile is generated for, read from the user database rather
//! than from `HOME`, which the caller's environment controls.

use crate::MacOsSensorError;

/// The largest `getpwuid_r` buffer tried before giving up.
#[cfg(unix)]
const PASSWD_BUFFER_MAX: usize = 1 << 20;

/// The home folder of the effective user, as the user database names it. Fails when the database
/// has no entry or the entry names no absolute folder other than `/`, so a profile is never built
/// without its home-folder rules.
#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "getpwuid_r fills a caller-owned passwd record and string buffer"
)]
pub fn account_home_dir() -> Result<String, MacOsSensorError> {
    use std::ffi::CStr;

    // SAFETY: geteuid takes no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let mut buffer: Vec<libc::c_char> = vec![0; 4096];
    loop {
        // SAFETY: passwd is a plain C record for which all-zero bytes are a valid value.
        let mut record: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: record, buffer and found are live for the call, and buffer.len() is the
        // buffer's real length, so getpwuid_r writes only inside them.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &raw mut record,
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut found,
            )
        };
        if rc == libc::ERANGE && buffer.len() < PASSWD_BUFFER_MAX {
            let grown = buffer.len().saturating_mul(2);
            buffer.resize(grown, 0);
            continue;
        }
        if rc != 0 || found.is_null() || record.pw_dir.is_null() {
            return Err(MacOsSensorError::Seatbelt(format!(
                "the user database has no home folder for uid {uid}"
            )));
        }
        // SAFETY: pw_dir is non-null and points at a NUL-terminated string inside buffer, which
        // outlives this borrow.
        let dir = unsafe { CStr::from_ptr(record.pw_dir) };
        let dir = dir.to_str().map_err(|_| {
            MacOsSensorError::Seatbelt(format!("the home folder of uid {uid} is not UTF-8"))
        })?;
        return checked_home(dir).map(str::to_string);
    }
}

/// Seatbelt profiles are generated for macOS accounts, which only a Unix user database has.
#[cfg(not(unix))]
pub fn account_home_dir() -> Result<String, MacOsSensorError> {
    Err(MacOsSensorError::Seatbelt(
        "Seatbelt profiles need a Unix user database to find the home folder".into(),
    ))
}

/// `home` when it is an absolute folder other than the filesystem root.
pub(crate) fn checked_home(home: &str) -> Result<&str, MacOsSensorError> {
    let trimmed = home.trim().trim_end_matches('/');
    if !home.trim().starts_with('/') || trimmed.is_empty() {
        return Err(MacOsSensorError::Seatbelt(format!(
            "home folder `{home}` must be an absolute folder other than `/`"
        )));
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_home_must_be_an_absolute_folder_other_than_root() {
        assert_eq!(checked_home("/Users/dev/").unwrap(), "/Users/dev");
        for bad in ["/", "", "relative", "  //  "] {
            assert!(checked_home(bad).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_effective_user_has_a_home_folder() {
        let home = account_home_dir().unwrap();
        assert!(home.starts_with('/') && home != "/", "{home}");
    }
}
