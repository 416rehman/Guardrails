// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Thin CLI wrapper over the shared bounded POSIX ustar codec in `grdr-wire`.

use std::io::{BufReader, Read};
use std::path::Path;

use grdr_update::mirror::is_safe_relative_path;
use grdr_wire::tar_stream::TarStreamError;
pub use grdr_wire::tar_stream::{TarEntryKind, TarHeader, TarStreamReader};

use crate::fs_safe::{atomic_write_bytes, open_regular_read, read_bounded_regular};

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
    #[error("GRDR-TAR-0004: non-zero block padding after archive member `{0}`")]
    NonZeroPadding(String),
    #[error(
        "GRDR-TAR-0005: archive members `{first}` and `{second}` collide on a case-insensitive filesystem"
    )]
    CaseFoldCollision { first: String, second: String },
}

impl From<TarStreamError> for TarError {
    fn from(err: TarStreamError) -> Self {
        match err {
            TarStreamError::UnsafePath(path) => Self::InvalidPath(path),
            TarStreamError::DuplicateMember(path) => {
                Self::InvalidPath(format!("{path} (duplicate member)"))
            }
            TarStreamError::CaseFoldCollision { first, second } => {
                Self::CaseFoldCollision { first, second }
            }
            TarStreamError::NonZeroPadding(path) => Self::NonZeroPadding(path),
            TarStreamError::Io(source) => Self::Io {
                path: "archive stream".into(),
                detail: source.to_string(),
            },
            other => Self::MalformedArchive(other.to_string()),
        }
    }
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
    grdr_wire::tar_archive::encode_tar(&wire_entries)
        .map_err(|e| TarError::MalformedArchive(e.to_string()))
}

/// Reads a small archive into memory (support bundles, packs). Bundles and mirror exports of
/// any size go through `open_tar_stream` instead.
pub fn read_tar_file(src: &Path) -> Result<Vec<TarEntry>, TarError> {
    let raw = read_bounded_regular(src, tar_limits()?.max_buffered_archive_bytes).map_err(|e| {
        TarError::Io {
            path: src.display().to_string(),
            detail: e.to_string(),
        }
    })?;
    decode_tar(&raw)
}

pub fn decode_tar(raw: &[u8]) -> Result<Vec<TarEntry>, TarError> {
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > tar_limits()?.max_buffered_archive_bytes {
        return Err(TarError::MalformedArchive(
            "archive byte size exceeds maximum buffered bound".into(),
        ));
    }
    let mut reader = open_tar_stream(raw)?;
    let mut out = Vec::new();
    while let Some(header) = next_member(&mut reader)? {
        if header.kind != TarEntryKind::File {
            continue;
        }
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).map_err(stream_io_error)?;
        out.push(TarEntry {
            path: header.path,
            bytes,
        });
    }
    Ok(out)
}

/// Header of every regular member of an archive file, found by jumping over the payloads: a
/// multi-gigabyte bundle is listed without being read.
pub fn list_archive_members(src: &Path) -> Result<Vec<TarHeader>, TarError> {
    let file = open_regular_read(src).map_err(|e| TarError::Io {
        path: src.display().to_string(),
        detail: e.to_string(),
    })?;
    let mut reader = open_tar_stream(BufReader::new(file))?;
    let mut members = Vec::new();
    while let Some(header) = reader.next_entry_seeking()? {
        validate_archive_rel_path(&header.path)?;
        if header.kind == TarEntryKind::File {
            members.push(header);
        }
    }
    Ok(members)
}

pub fn open_tar_stream<R: Read>(reader: R) -> Result<TarStreamReader<R>, TarError> {
    Ok(TarStreamReader::new(reader)?)
}

/// The next member of `reader`, its path checked against the bundle path rules as well as the
/// codec's own.
pub fn next_member<R: Read>(
    reader: &mut TarStreamReader<R>,
) -> Result<Option<TarHeader>, TarError> {
    let Some(header) = reader.next_entry()? else {
        return Ok(None);
    };
    validate_archive_rel_path(&header.path)?;
    Ok(Some(header))
}

/// Maps a failure of `Read` on a member payload back to the typed archive error it carried.
pub fn stream_io_error(err: std::io::Error) -> TarError {
    match err.downcast::<TarStreamError>() {
        Ok(typed) => typed.into(),
        Err(plain) => TarError::Io {
            path: "archive stream".into(),
            detail: plain.to_string(),
        },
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

    #[test]
    fn decode_tar_rejects_archive_over_buffered_limit() {
        let cap = usize::try_from(tar_limits().unwrap().max_buffered_archive_bytes).unwrap();
        let oversized = vec![0_u8; cap.saturating_add(512)];
        assert!(matches!(
            decode_tar(&oversized),
            Err(TarError::MalformedArchive(msg)) if msg.contains("buffered bound")
        ));
    }
}
