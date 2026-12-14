// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Shared bounded POSIX ustar tar encoder and decoder preserving sanitized regular-file modes.

use std::collections::BTreeSet;

use grdr_schema::limits::{AirgapLimits, load_embedded_limits};

use crate::WireError;

const BLOCK_BYTES: usize = 512;
const DEFAULT_FILE_MODE: u32 = 0o644;
const EXECUTABLE_FILE_MODE: u32 = 0o755;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarEntry {
    pub path: String,
    pub mode: u32,
    pub bytes: Vec<u8>,
}

impl TarEntry {
    #[must_use]
    pub fn data(path: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            path: path.into(),
            mode: DEFAULT_FILE_MODE,
            bytes,
        }
    }

    #[must_use]
    pub fn executable(path: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            path: path.into(),
            mode: EXECUTABLE_FILE_MODE,
            bytes,
        }
    }
}

pub fn tar_limits() -> Result<AirgapLimits, WireError> {
    load_embedded_limits()
        .map(|cfg| cfg.airgap)
        .map_err(|e| WireError::Codec(format!("failed loading archive bounds: {e}")))
}

#[must_use]
pub fn is_safe_archive_rel_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 255
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return false;
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

pub fn encode_tar(entries: &[TarEntry]) -> Result<Vec<u8>, WireError> {
    let limits = tar_limits()?;
    if entries.len() > limits.max_archive_entries {
        return Err(WireError::Codec(
            "archive entry count exceeds maximum bound".into(),
        ));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for entry in entries {
        if !is_safe_archive_rel_path(&entry.path) {
            return Err(WireError::Codec(format!(
                "unsafe or invalid archive member path `{}`",
                entry.path
            )));
        }
        if !seen.insert(entry.path.as_str()) {
            return Err(WireError::Codec(format!(
                "duplicate archive path `{}`",
                entry.path
            )));
        }
        if entry.bytes.len() > limits.max_archive_entry_bytes {
            return Err(WireError::Codec(format!(
                "entry `{}` exceeds maximum member size",
                entry.path
            )));
        }
        let sanitized_mode = entry.mode & 0o777;
        let header = build_ustar_header(&entry.path, sanitized_mode, entry.bytes.len())?;
        out.extend_from_slice(&header);
        out.extend_from_slice(&entry.bytes);
        let rem = entry.bytes.len() % BLOCK_BYTES;
        if rem != 0 {
            let pad = BLOCK_BYTES.saturating_sub(rem);
            out.extend(std::iter::repeat_n(0_u8, pad));
        }
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > limits.max_reassembled_archive_bytes {
            return Err(WireError::Codec(
                "archive total size exceeds maximum bound".into(),
            ));
        }
    }
    out.extend(std::iter::repeat_n(0_u8, BLOCK_BYTES.saturating_mul(2)));
    Ok(out)
}

pub fn decode_tar(raw: &[u8]) -> Result<Vec<TarEntry>, WireError> {
    let limits = tar_limits()?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > limits.max_reassembled_archive_bytes {
        return Err(WireError::Codec(
            "archive byte size exceeds maximum reassembled bound".into(),
        ));
    }
    if !raw.len().is_multiple_of(BLOCK_BYTES) || raw.len() < BLOCK_BYTES {
        return Err(WireError::Codec(
            "tar stream length is not a non-empty 512-byte multiple".into(),
        ));
    }
    let mut offset: usize = 0;
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    let mut saw_eof_marker = false;

    while offset < raw.len() {
        let Some(hdr_slice) = raw.get(offset..offset.saturating_add(BLOCK_BYTES)) else {
            return Err(WireError::Codec("truncated tar header".into()));
        };
        offset = offset.saturating_add(BLOCK_BYTES);

        if hdr_slice.iter().all(|b| *b == 0) {
            if raw
                .get(offset..)
                .is_some_and(|rest| rest.iter().any(|b| *b != 0))
            {
                return Err(WireError::Codec(
                    "trailing non-zero payload after tar EOF marker".into(),
                ));
            }
            saw_eof_marker = true;
            break;
        }
        if entries.len() >= limits.max_archive_entries {
            return Err(WireError::Codec("archive entry count exceeds limit".into()));
        }

        verify_header_checksum(hdr_slice)?;
        let path = extract_header_path(hdr_slice)?;
        if !is_safe_archive_rel_path(&path) {
            return Err(WireError::Codec(format!(
                "unsafe or invalid archive member path `{path}`"
            )));
        }
        if !seen.insert(path.clone()) {
            return Err(WireError::Codec(format!(
                "duplicate member `{path}` in archive"
            )));
        }

        let typeflag = hdr_slice.get(156).copied().unwrap_or(0);
        if typeflag != b'0' && typeflag != 0 {
            return Err(WireError::Codec(format!(
                "unsupported non-regular member `{path}` (typeflag {typeflag})"
            )));
        }

        let raw_mode = parse_octal_field(hdr_slice.get(100..108).unwrap_or(&[]))?;
        let mode = u32::try_from(raw_mode & 0o777).unwrap_or(DEFAULT_FILE_MODE);
        let size = parse_octal_field(hdr_slice.get(124..136).unwrap_or(&[]))?;
        if size > limits.max_archive_entry_bytes {
            return Err(WireError::Codec(format!(
                "member `{path}` size {size} exceeds bound"
            )));
        }
        let end = offset
            .checked_add(size)
            .ok_or_else(|| WireError::Codec("integer overflow in archive payload offset".into()))?;
        let Some(payload) = raw.get(offset..end) else {
            return Err(WireError::Codec(format!("truncated payload for `{path}`")));
        };
        entries.push(TarEntry {
            path,
            mode: if mode == 0 { DEFAULT_FILE_MODE } else { mode },
            bytes: payload.to_vec(),
        });

        let padded = size.div_ceil(BLOCK_BYTES).saturating_mul(BLOCK_BYTES);
        offset = offset.saturating_add(padded);
    }

    if !saw_eof_marker {
        return Err(WireError::Codec(
            "tar stream ended without EOF marker".into(),
        ));
    }
    Ok(entries)
}

fn build_ustar_header(path: &str, mode: u32, size: usize) -> Result<[u8; BLOCK_BYTES], WireError> {
    let mut hdr = [0_u8; BLOCK_BYTES];
    let (prefix, name) = split_ustar_path(path)?;

    write_field(&mut hdr, 0, name.as_bytes())?;
    let mode_str = format!("{:07o}\0", mode & 0o777);
    write_field(&mut hdr, 100, mode_str.as_bytes())?;
    write_field(&mut hdr, 108, b"0000000\0")?;
    write_field(&mut hdr, 116, b"0000000\0")?;
    let size_str = format!("{size:011o}\0");
    write_field(&mut hdr, 124, size_str.as_bytes())?;
    write_field(&mut hdr, 136, b"00000000000\0")?;
    write_field(&mut hdr, 148, b"        ")?;
    write_field(&mut hdr, 156, b"0")?;
    write_field(&mut hdr, 257, b"ustar\0")?;
    write_field(&mut hdr, 263, b"00")?;
    if !prefix.is_empty() {
        write_field(&mut hdr, 345, prefix.as_bytes())?;
    }

    let csum: u32 = hdr.iter().map(|b| u32::from(*b)).sum();
    let csum_str = format!("{csum:06o}\0 ");
    write_field(&mut hdr, 148, csum_str.as_bytes())?;
    Ok(hdr)
}

fn split_ustar_path(path: &str) -> Result<(&str, &str), WireError> {
    if path.len() <= 100 {
        return Ok(("", path));
    }
    for (idx, ch) in path.char_indices() {
        if ch == '/' {
            let prefix = path.get(..idx).unwrap_or("");
            let name = path.get(idx.saturating_add(1)..).unwrap_or("");
            if !prefix.is_empty() && prefix.len() <= 155 && !name.is_empty() && name.len() <= 100 {
                return Ok((prefix, name));
            }
        }
    }
    Err(WireError::Codec(format!(
        "path `{path}` exceeds ustar name/prefix limits"
    )))
}

fn write_field(hdr: &mut [u8; BLOCK_BYTES], start: usize, bytes: &[u8]) -> Result<(), WireError> {
    let end = start.saturating_add(bytes.len());
    let Some(slot) = hdr.get_mut(start..end) else {
        return Err(WireError::Codec("ustar header field out of range".into()));
    };
    slot.copy_from_slice(bytes);
    Ok(())
}

fn verify_header_checksum(hdr: &[u8]) -> Result<(), WireError> {
    let expected = parse_octal_field(hdr.get(148..156).unwrap_or(&[]))?;
    let mut sum: usize = 0;
    for (idx, byte) in hdr.iter().enumerate() {
        let val = if (148..156).contains(&idx) {
            usize::from(b' ')
        } else {
            usize::from(*byte)
        };
        sum = sum.saturating_add(val);
    }
    if sum != expected {
        return Err(WireError::Codec("tar header checksum mismatch".into()));
    }
    Ok(())
}

fn extract_header_path(hdr: &[u8]) -> Result<String, WireError> {
    let name = cstr_utf8(hdr.get(0..100).unwrap_or(&[]))?;
    let prefix = cstr_utf8(hdr.get(345..500).unwrap_or(&[]))?;
    if prefix.is_empty() {
        Ok(name)
    } else {
        Ok(format!("{prefix}/{name}"))
    }
}

fn cstr_utf8(slice: &[u8]) -> Result<String, WireError> {
    let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
    let trimmed = slice.get(..end).unwrap_or(&[]);
    String::from_utf8(trimmed.to_vec())
        .map_err(|_| WireError::Codec("non-UTF-8 path in tar header".into()))
}

fn parse_octal_field(slice: &[u8]) -> Result<usize, WireError> {
    let text = cstr_utf8(slice)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(trimmed, 8)
        .map_err(|e| WireError::Codec(format!("invalid octal field `{trimmed}`: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_modes_and_strips_setuid() {
        let entries = vec![
            TarEntry::data("manifest.json", b"{}".to_vec()),
            TarEntry::executable("bin/grdr-daemon", vec![1, 2, 3, 4]),
        ];
        let mut encoded = encode_tar(&entries).unwrap();
        let decoded = decode_tar(&encoded).unwrap();
        assert_eq!(decoded[0].mode, 0o644);
        assert_eq!(decoded[1].mode, 0o755);

        // Inject setuid bit on second header (offset 512 + 100..108) and recompute header checksum.
        let hdr_start = 512usize;
        encoded[hdr_start + 100..hdr_start + 108].copy_from_slice(b"0004755\0");
        encoded[hdr_start + 148..hdr_start + 156].copy_from_slice(b"        ");
        let sum: u32 = encoded[hdr_start..hdr_start + 512]
            .iter()
            .map(|b| u32::from(*b))
            .sum();
        let csum = format!("{sum:06o}\0 ");
        encoded[hdr_start + 148..hdr_start + 156].copy_from_slice(csum.as_bytes());
        let decoded_stripped = decode_tar(&encoded).unwrap();
        assert_eq!(decoded_stripped[1].mode, 0o755);
    }
}
