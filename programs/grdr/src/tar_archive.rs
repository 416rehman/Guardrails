// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Thin CLI wrapper over the shared bounded POSIX ustar codec in `grdr-wire`.

use std::path::Path;

use grdr_update::mirror::is_safe_relative_path;

use crate::fs_safe::{atomic_write_bytes, read_bounded_regular};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarEntry {
    pub path: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TarError {
    #[error("GRDR-TAR-0001: I/O error on `{path}`: {detail}")]
    Io { path: String, detail: String },
    #[error("GRDR-TAR-0002: unsafe or invalid archive member path `{0}`")]
    InvalidPath(String),
    #[error("GRDR-TAR-0003: malformed POSIX ustar archive: {0}")]
    MalformedArchive(String),
}

fn tar_limits() -> Result<grdr_schema::limits::AirgapLimits, TarError> {
    grdr_wire::tar_archive::tar_limits().map_err(|e| TarError::MalformedArchive(e.to_string()))
}

pub fn validate_archive_rel_path(path: &str) -> Result<(), TarError> {
    if is_safe_relative_path(path) && grdr_wire::tar_archive::is_safe_archive_rel_path(path) {
        Ok(())
    } else {
        Err(TarError::InvalidPath(path.to_owned()))
    }
}

pub fn write_tar_file(dest: &Path, entries: &[TarEntry]) -> Result<(), TarError> {
    let encoded = encode_tar(entries)?;
    atomic_write_bytes(dest, &encoded, false).map_err(|e| TarError::Io {
        path: dest.display().to_string(),
        detail: e.to_string(),
    })
}

pub fn encode_tar(entries: &[TarEntry]) -> Result<Vec<u8>, TarError> {
    let mut wire_entries = Vec::with_capacity(entries.len());
    for entry in entries {
        validate_archive_rel_path(&entry.path)?;
        wire_entries.push(grdr_wire::tar_archive::TarEntry::data(
            entry.path.clone(),
            entry.bytes.clone(),
        ));
    }
    grdr_wire::tar_archive::encode_tar(&wire_entries).map_err(map_wire_tar_error)
}

pub fn read_tar_file(src: &Path) -> Result<Vec<TarEntry>, TarError> {
    let raw =
        read_bounded_regular(src, tar_limits()?.max_reassembled_archive_bytes).map_err(|e| {
            TarError::Io {
                path: src.display().to_string(),
                detail: e.to_string(),
            }
        })?;
    decode_tar(&raw)
}

pub fn decode_tar(raw: &[u8]) -> Result<Vec<TarEntry>, TarError> {
    let decoded = grdr_wire::tar_archive::decode_tar(raw).map_err(map_wire_tar_error)?;
    let mut out = Vec::with_capacity(decoded.len());
    for entry in decoded {
        validate_archive_rel_path(&entry.path)?;
        out.push(TarEntry {
            path: entry.path,
            bytes: entry.bytes,
        });
    }
    Ok(out)
}

fn map_wire_tar_error(err: grdr_wire::WireError) -> TarError {
    let msg = err.to_string();
    if msg.contains("unsafe or invalid archive member path")
        || msg.contains("duplicate archive path")
        || msg.contains("duplicate member")
    {
        TarError::InvalidPath(msg)
    } else {
        TarError::MalformedArchive(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_ustar_and_reject_traversal() {
        let entries = vec![
            TarEntry {
                path: "MANIFEST.txt".into(),
                bytes: b"manifest body\n".to_vec(),
            },
            TarEntry {
                path: "nested/long/subpath/file.json".into(),
                bytes: b"{\"ok\":true}".to_vec(),
            },
        ];
        let encoded = encode_tar(&entries).unwrap();
        let decoded = decode_tar(&encoded).unwrap();
        assert_eq!(decoded, entries);

        let traversal = vec![TarEntry {
            path: "../escape.txt".into(),
            bytes: b"bad".to_vec(),
        }];
        assert!(matches!(
            encode_tar(&traversal),
            Err(TarError::InvalidPath(_))
        ));

        let mut trailing = encoded.clone();
        trailing.extend_from_slice(&[b'A'; 512]);
        assert!(matches!(
            decode_tar(&trailing),
            Err(TarError::MalformedArchive(_))
        ));
        let truncated_end = encoded.len().saturating_sub(1024);
        assert!(matches!(
            decode_tar(encoded.get(..truncated_end).unwrap_or(&[])),
            Err(TarError::MalformedArchive(_))
        ));
    }
}
