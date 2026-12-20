// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Shared bounded POSIX ustar tar encoder and decoder preserving sanitized regular-file modes.

use std::collections::BTreeSet;

use grdr_schema::limits::{AirgapLimits, load_embedded_limits};

use crate::WireError;
use crate::tar_stream::{TarEntryKind, TarStreamReader};

pub(crate) const BLOCK_BYTES: usize = 512;
pub(crate) const BLOCK_BYTES_U64: u64 = 512;
pub(crate) const DEFAULT_FILE_MODE: u32 = 0o644;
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
        || path.contains(':')
        || path.chars().any(is_forbidden_path_char)
    {
        return false;
    }
    for seg in path.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || is_windows_reserved_name(seg)
        {
            return false;
        }
    }
    true
}

fn is_forbidden_path_char(ch: char) -> bool {
    matches!(
        ch,
        '\0'..='\u{001f}'
            | '\u{007f}'..='\u{009f}'
            | '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn is_windows_reserved_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).trim_end();
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let bytes = upper.as_bytes();
    bytes.len() == 4
        && (bytes.starts_with(b"COM") || bytes.starts_with(b"LPT"))
        && matches!(bytes.get(3), Some(b'1'..=b'9'))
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
        if u64::try_from(entry.bytes.len()).unwrap_or(u64::MAX) > limits.max_archive_entry_bytes {
            return Err(WireError::Codec(format!(
                "entry `{}` exceeds maximum member size",
                entry.path
            )));
        }
        let sanitized_mode = entry.mode & 0o777;
        let header = build_ustar_header(
            &entry.path,
            sanitized_mode,
            u64::try_from(entry.bytes.len()).unwrap_or(u64::MAX),
        )?;
        out.extend_from_slice(&header);
        out.extend_from_slice(&entry.bytes);
        let rem = entry.bytes.len() % BLOCK_BYTES;
        if rem != 0 {
            let pad = BLOCK_BYTES.saturating_sub(rem);
            out.extend(std::iter::repeat_n(0_u8, pad));
        }
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > limits.max_buffered_archive_bytes {
            return Err(WireError::Codec(
                "archive total size exceeds maximum buffered bound".into(),
            ));
        }
    }
    out.extend(std::iter::repeat_n(0_u8, BLOCK_BYTES.saturating_mul(2)));
    Ok(out)
}

/// Decodes an archive held in memory (packs and small exports). Archives larger than
/// `airgap.max_buffered_archive_bytes` go through `TarStreamReader` instead.
pub fn decode_tar(raw: &[u8]) -> Result<Vec<TarEntry>, WireError> {
    let limits = tar_limits()?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > limits.max_buffered_archive_bytes {
        return Err(WireError::Codec(
            "archive byte size exceeds maximum buffered bound".into(),
        ));
    }
    if !raw.len().is_multiple_of(BLOCK_BYTES) || raw.len() < BLOCK_BYTES {
        return Err(WireError::Codec(
            "tar stream length is not a non-empty 512-byte multiple".into(),
        ));
    }
    let codec = |e: crate::tar_stream::TarStreamError| WireError::Codec(e.to_string());
    let mut reader = TarStreamReader::new(raw).map_err(codec)?;
    let mut entries = Vec::new();
    while let Some(header) = reader.next_entry().map_err(codec)? {
        if header.kind != TarEntryKind::File {
            continue;
        }
        let mut bytes =
            Vec::with_capacity(usize::try_from(header.size).unwrap_or(0).min(raw.len()));
        std::io::Read::read_to_end(&mut reader, &mut bytes)
            .map_err(|e| WireError::Codec(format!("archive read failed: {e}")))?;
        entries.push(TarEntry {
            path: header.path,
            mode: header.mode,
            bytes,
        });
    }
    Ok(entries)
}

pub(crate) fn build_ustar_header(
    path: &str,
    mode: u32,
    size: u64,
) -> Result<[u8; BLOCK_BYTES], WireError> {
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

        // Inject setuid bit on the second header (after one header block and one padded data block).
        let hdr_start = 1024usize;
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
