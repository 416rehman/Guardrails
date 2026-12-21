// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Package identity of the running process, for installs that Windows packages (MSIX).

/// Full name of the package the current process runs in, or `None` when it has no package identity
/// (every non-Windows host, and a Windows process started outside a package).
#[must_use]
pub fn current_package_full_name() -> Option<String> {
    #[cfg(windows)]
    {
        read_package_full_name()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "GetCurrentPackageFullName reports the package identity of the calling process"
)]
fn read_package_full_name() -> Option<String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
    use windows_sys::Win32::Storage::Packaging::Appx::GetCurrentPackageFullName;

    let mut len: u32 = 0;
    // SAFETY: a zero length with a null buffer asks only for the length the name needs.
    let probe = unsafe { GetCurrentPackageFullName(&mut len, null_mut()) };
    if probe != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    let mut buf = vec![0u16; usize::try_from(len).ok()?];
    let units = usize::try_from(len).ok()?;
    if units == 0 {
        return None;
    }
    // SAFETY: `buf` holds `len` UTF-16 units and `len` is the capacity passed in.
    let read = unsafe { GetCurrentPackageFullName(&mut len, buf.as_mut_ptr()) };
    if read != ERROR_SUCCESS {
        return None;
    }
    decode_package_full_name(&buf, len)
}

#[cfg(any(windows, test))]
fn decode_package_full_name(buf: &[u16], len: u32) -> Option<String> {
    let raw_len = usize::try_from(len).ok()?;
    if raw_len == 0 || raw_len > buf.len() {
        return None;
    }
    let slice = buf.get(..raw_len)?;
    let end = slice
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    String::from_utf16(slice.get(..end)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_process_has_no_package_identity() {
        assert_eq!(current_package_full_name(), None);
    }

    #[test]
    fn empty_or_out_of_bounds_package_names_are_rejected() {
        assert_eq!(decode_package_full_name(&[], 0), None);
        assert_eq!(decode_package_full_name(&[0], 0), None);
        assert_eq!(decode_package_full_name(&[0], 1), None);
        assert_eq!(decode_package_full_name(&[b'a' as u16, 0], 3), None);
        let valid: Vec<u16> = "Vendor.App_1.0.0.0_x64__abc\0".encode_utf16().collect();
        let len = u32::try_from(valid.len()).expect("fits u32");
        assert_eq!(
            decode_package_full_name(&valid, len).as_deref(),
            Some("Vendor.App_1.0.0.0_x64__abc")
        );
    }
}
