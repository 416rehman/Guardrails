// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! POSIX ustar header field parsers for `tar_stream`.

use super::TarStreamError;

pub(super) fn verify_header_checksum(hdr: &[u8]) -> Result<(), TarStreamError> {
    let expected = parse_octal_field(hdr.get(148..156).unwrap_or(&[]))?;
    let mut sum: u64 = 0;
    for (idx, byte) in hdr.iter().enumerate() {
        let val = if (148..156).contains(&idx) {
            u64::from(b' ')
        } else {
            u64::from(*byte)
        };
        sum = sum.saturating_add(val);
    }
    if sum != expected {
        return Err(TarStreamError::Malformed(
            "tar header checksum mismatch".into(),
        ));
    }
    Ok(())
}

pub(super) fn extract_header_path(hdr: &[u8]) -> Result<String, TarStreamError> {
    let name = cstr_utf8(hdr.get(0..100).unwrap_or(&[]))?;
    let prefix = cstr_utf8(hdr.get(345..500).unwrap_or(&[]))?;
    if prefix.is_empty() {
        Ok(name)
    } else {
        Ok(format!("{prefix}/{name}"))
    }
}

fn cstr_utf8(slice: &[u8]) -> Result<String, TarStreamError> {
    let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
    let trimmed = slice.get(..end).unwrap_or(&[]);
    String::from_utf8(trimmed.to_vec())
        .map_err(|_| TarStreamError::Malformed("non-UTF-8 path in tar header".into()))
}

pub(super) fn parse_octal_field(slice: &[u8]) -> Result<u64, TarStreamError> {
    let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
    let mut bytes = slice.get(..end).unwrap_or(&[]);
    while let Some(b' ') = bytes.first() {
        bytes = bytes.get(1..).unwrap_or(&[]);
    }
    while let Some(b' ') = bytes.last() {
        bytes = bytes.get(..bytes.len().saturating_sub(1)).unwrap_or(&[]);
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let mut value: u64 = 0;
    for &b in bytes {
        if !(b'0'..=b'7').contains(&b) {
            return Err(TarStreamError::Malformed(
                "invalid non-octal digit in tar header field".into(),
            ));
        }
        value = value
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b.saturating_sub(b'0'))))
            .ok_or_else(|| TarStreamError::Malformed("octal tar header field overflow".into()))?;
    }
    Ok(value)
}
