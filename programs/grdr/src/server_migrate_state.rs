// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use grdr_crypto::{
    KeyFileScope, MAX_KEY_FILE_BYTES, Sha256Hasher, Zeroizing, read_verified_key_bytes, sha256_hex,
    write_private_key_bytes_no_clobber,
};
use grdr_model::CodedError;
use grdr_server_config::state_layout::{
    DEPLOYMENT_KEYS_FILE, EntryKind, LayoutEntry, ROOT_KEY_FILE,
};
use rusqlite::Connection;
use serde::Serialize;

use crate::fs_safe;
use crate::server_migrate::source::{migrate_sql_err, open_sqlite_readonly};
use crate::server_migrate::{CODE_MIGRATE_SOURCE_INVALID, CODE_MIGRATE_TARGET_IO};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestAlgorithm {
    Sha256,
    PerRunHmacSha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KeyFileBounds {
    pub(super) deployment_key_set_bytes: usize,
    pub(super) root_key_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParityRecord {
    pub item: String,
    pub digest_algorithm: DigestAlgorithm,
    pub source_count: u64,
    pub target_count: u64,
    pub source_digest: String,
    pub target_digest: String,
}

impl DigestAlgorithm {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::PerRunHmacSha256 => "keyed per-run hmac-sha256",
        }
    }
}

impl ParityRecord {
    pub(super) fn matches(&self) -> bool {
        self.source_count == self.target_count && self.source_digest == self.target_digest
    }
}

/// Copies one layout entry to `dst` (or only counts and digests it when `dst` is `None`)
/// and returns its parity record.
pub(super) fn copy_entry(
    entry: &LayoutEntry,
    src: &Path,
    dst: Option<&Path>,
    chunk_bytes: usize,
    bounds: &KeyFileBounds,
) -> Result<ParityRecord, CodedError> {
    match entry.kind {
        EntryKind::File => copy_file(src, dst, entry.name, chunk_bytes),
        EntryKind::KeyFile => copy_key_file(src, dst, entry.name, bounds),
        EntryKind::Sqlite => copy_sqlite(src, dst, entry.name),
        EntryKind::Dir => copy_tree(src, dst, entry.name, chunk_bytes),
    }
}

fn copy_file(
    src: &Path,
    dst: Option<&Path>,
    name: &str,
    chunk_bytes: usize,
) -> Result<ParityRecord, CodedError> {
    let Some(dst) = dst else {
        let (count, digest) = hash_file(src, chunk_bytes).map_err(|e| source_err(src, &e))?;
        return Ok(planned(name, count, digest));
    };
    let (source_count, source_digest) = stream_copy(src, dst, chunk_bytes)?;
    let (target_count, target_digest) = hash_file(dst, chunk_bytes)
        .map_err(|e| io_err(format!("Failed re-reading {name}: {e}")))?;
    Ok(ParityRecord {
        item: name.to_string(),
        digest_algorithm: DigestAlgorithm::Sha256,
        source_count,
        target_count,
        source_digest,
        target_digest,
    })
}

/// Copies key material through the key-file permission checks, so the cluster reads it back
/// under the same owner-only rule the embedded server wrote it with.
fn copy_key_file(
    src: &Path,
    dst: Option<&Path>,
    name: &str,
    bounds: &KeyFileBounds,
) -> Result<ParityRecord, CodedError> {
    let max_bytes = match name {
        DEPLOYMENT_KEYS_FILE => bounds.deployment_key_set_bytes,
        ROOT_KEY_FILE => bounds.root_key_bytes,
        _ => MAX_KEY_FILE_BYTES,
    };
    let read = |path: &Path| -> Result<Zeroizing<Vec<u8>>, CodedError> {
        read_verified_key_bytes(path, max_bytes, KeyFileScope::User)
            .map_err(|e| io_err(format!("Failed reading `{}`: {e}", path.display())))?
            .ok_or_else(|| io_err(format!("`{}` disappeared during the copy.", path.display())))
    };
    let bytes = read(src)?;
    let source_count = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let source_digest = sha256_hex(&bytes);
    let Some(dst) = dst else {
        return Ok(planned(name, source_count, source_digest));
    };
    if !write_private_key_bytes_no_clobber(dst, &bytes, KeyFileScope::User)
        .map_err(|e| io_err(format!("Failed writing `{}`: {e}", dst.display())))?
    {
        return Err(io_err(format!("`{}` already exists.", dst.display())));
    }
    sync_file_parent(dst)?;
    let copied = read(dst)?;
    Ok(ParityRecord {
        item: name.to_string(),
        digest_algorithm: DigestAlgorithm::Sha256,
        source_count,
        target_count: u64::try_from(copied.len()).unwrap_or(u64::MAX),
        source_digest,
        target_digest: sha256_hex(&copied),
    })
}

/// Copies `src` to a new owner-only file at `dst`, refusing symlinks or non-regular files,
/// hashing what it read, and syncing both the file and its parent directory on Unix.
fn stream_copy(src: &Path, dst: &Path, chunk_bytes: usize) -> Result<(u64, String), CodedError> {
    grdr_peer_os::fs_open::check_no_ancestor_symlinks(src)
        .map_err(|e| io_err(format!("Unsafe source path `{}`: {e}", src.display())))?;
    grdr_peer_os::fs_open::check_no_ancestor_symlinks(dst)
        .map_err(|e| io_err(format!("Unsafe target path `{}`: {e}", dst.display())))?;
    let mut input = grdr_peer_os::fs_open::open_nofollow_file(
        src,
        grdr_peer_os::fs_open::OpenNofollowAccess::ReadOnly,
        0,
    )
    .map_err(|e| io_err(format!("Failed opening `{}`: {e}", src.display())))?;
    let mut output = fs_safe::create_private_file(dst)
        .map_err(|e| io_err(format!("Failed creating `{}`: {e}", dst.display())))?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = Zeroizing::new(vec![0u8; chunk_bytes.max(1)]);
    let mut total = 0u64;
    loop {
        let read = input.read(&mut buf).map_err(|e| source_err(src, &e))?;
        let Some(chunk) = buf.get(..read).filter(|c| !c.is_empty()) else {
            break;
        };
        hasher.update(chunk);
        output
            .write_all(chunk)
            .map_err(|e| io_err(format!("Failed writing `{}`: {e}", dst.display())))?;
        total = total.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
    output
        .sync_all()
        .map_err(|e| io_err(format!("Failed syncing `{}`: {e}", dst.display())))?;
    sync_file_parent(dst)?;
    Ok((total, hasher.finalize_hex()))
}

fn sync_file_parent(dst: &Path) -> Result<(), CodedError> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    grdr_peer_os::fs_open::sync_parent_dir(parent)
        .map_err(|e| io_err(format!("Failed syncing `{}`: {e}", parent.display())))
}

fn hash_file(path: &Path, chunk_bytes: usize) -> std::io::Result<(u64, String)> {
    let mut input = File::open(path)?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = Zeroizing::new(vec![0u8; chunk_bytes.max(1)]);
    let mut total = 0u64;
    loop {
        let read = input.read(&mut buf)?;
        let Some(chunk) = buf.get(..read).filter(|c| !c.is_empty()) else {
            return Ok((total, hasher.finalize_hex()));
        };
        hasher.update(chunk);
        total = total.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
}

fn copy_sqlite(src: &Path, dst: Option<&Path>, name: &str) -> Result<ParityRecord, CodedError> {
    let src_conn = open_sqlite_readonly(src)?;
    let (source_count, source_digest) = sqlite_fingerprint(&src_conn)?;
    let Some(dst) = dst else {
        return Ok(planned(name, source_count, source_digest));
    };
    let dst_str = dst
        .to_str()
        .ok_or_else(|| io_err("Target paths must be valid UTF-8.".into()))?;
    src_conn
        .execute("VACUUM INTO ?1", rusqlite::params![dst_str])
        .map_err(migrate_sql_err)?;
    fs_safe::restrict_private_file(dst)
        .map_err(|e| io_err(format!("Failed restricting `{}`: {e}", dst.display())))?;
    let (target_count, target_digest) = sqlite_fingerprint(&open_sqlite_readonly(dst)?)?;
    Ok(ParityRecord {
        item: name.to_string(),
        digest_algorithm: DigestAlgorithm::Sha256,
        source_count,
        target_count,
        source_digest,
        target_digest,
    })
}

/// Row count and a digest over every table's rows, ordered by every column so equal
/// databases always produce the same digest.
pub(super) fn sqlite_fingerprint(conn: &Connection) -> Result<(u64, String), CodedError> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .map_err(migrate_sql_err)?;
    let tables = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(migrate_sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(migrate_sql_err)?;
    let mut rows_total = 0u64;
    let mut hasher = Sha256Hasher::new();
    for table in tables {
        let quoted = table.replace('"', "\"\"");
        let probe = conn
            .prepare(&format!("SELECT * FROM \"{quoted}\" LIMIT 0"))
            .map_err(migrate_sql_err)?;
        let order: Vec<String> = (1..=probe.column_count()).map(|i| i.to_string()).collect();
        let mut q = conn
            .prepare(&format!(
                "SELECT * FROM \"{quoted}\" ORDER BY {}",
                order.join(", ")
            ))
            .map_err(migrate_sql_err)?;
        let cols = q.column_count();
        let mut rows = q.query([]).map_err(migrate_sql_err)?;
        hasher.update(table.as_bytes());
        hasher.update(&[0x1d]);
        while let Some(row) = rows.next().map_err(migrate_sql_err)? {
            rows_total = rows_total.saturating_add(1);
            for idx in 0..cols {
                let value = row.get_ref(idx).map_err(migrate_sql_err)?;
                hasher.update(format!("{value:?}").as_bytes());
                hasher.update(&[0x1f]);
            }
            hasher.update(&[0x1e]);
        }
    }
    Ok((rows_total, hasher.finalize_hex()))
}

/// Copies a directory tree file by file, refusing links, and returns its parity record.
fn copy_tree(
    src: &Path,
    dst: Option<&Path>,
    item: &str,
    chunk_bytes: usize,
) -> Result<ParityRecord, CodedError> {
    let mut files = Vec::new();
    collect_files(src, Path::new(""), &mut files)?;
    files.sort();
    let mut source = Sha256Hasher::new();
    let mut target = Sha256Hasher::new();
    for rel in &files {
        let from = src.join(rel);
        let Some(root) = dst else {
            let (_, digest) = hash_file(&from, chunk_bytes).map_err(|e| source_err(&from, &e))?;
            push_entry(&mut source, rel, &digest);
            continue;
        };
        let to = root.join(rel);
        if let Some(parent) = to.parent() {
            fs_safe::ensure_safe_dir_all(parent, true)
                .map_err(|e| io_err(format!("Failed creating `{}`: {e}", parent.display())))?;
        }
        let (_, copied) = stream_copy(&from, &to, chunk_bytes)?;
        push_entry(&mut source, rel, &copied);
        let (_, reread) = hash_file(&to, chunk_bytes)
            .map_err(|e| io_err(format!("Failed re-reading `{}`: {e}", rel.display())))?;
        push_entry(&mut target, rel, &reread);
    }
    let count = u64::try_from(files.len()).unwrap_or(u64::MAX);
    let source_digest = source.finalize_hex();
    if dst.is_none() {
        return Ok(planned(item, count, source_digest));
    }
    Ok(ParityRecord {
        item: item.to_string(),
        digest_algorithm: DigestAlgorithm::Sha256,
        source_count: count,
        target_count: count,
        source_digest,
        target_digest: target.finalize_hex(),
    })
}

pub(super) fn push_entry(transcript: &mut Sha256Hasher, rel: &Path, digest: &str) {
    transcript.update(rel.to_string_lossy().as_bytes());
    transcript.update(&[0]);
    transcript.update(digest.as_bytes());
    transcript.update(b"\n");
}

fn collect_files(root: &Path, rel: &Path, out: &mut Vec<PathBuf>) -> Result<(), CodedError> {
    let dir = root.join(rel);
    let entries = fs::read_dir(&dir).map_err(|e| source_err(&dir, &e))?;
    for entry in entries {
        let entry = entry.map_err(|e| source_err(&dir, &e))?;
        let child = rel.join(entry.file_name());
        let ft = entry.file_type().map_err(|e| source_err(&dir, &e))?;
        if ft.is_symlink() {
            return Err(CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("Refused symlink `{}` in the source.", child.display()),
                "Replace links in the embedded data directory with real files.",
            ));
        }
        if ft.is_dir() {
            collect_files(root, &child, out)?;
        } else if ft.is_file() {
            out.push(child);
        }
    }
    Ok(())
}

pub(super) fn planned(item: &str, count: u64, digest: String) -> ParityRecord {
    planned_with(item, DigestAlgorithm::Sha256, count, digest)
}

pub(super) fn planned_with(
    item: &str,
    digest_algorithm: DigestAlgorithm,
    count: u64,
    digest: String,
) -> ParityRecord {
    ParityRecord {
        item: item.to_string(),
        digest_algorithm,
        source_count: count,
        target_count: 0,
        source_digest: digest,
        target_digest: String::new(),
    }
}

fn source_err(path: &Path, err: &std::io::Error) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_SOURCE_INVALID,
        format!("Failed reading source `{}`: {err}", path.display()),
        "Verify permissions on the embedded data directory.",
    )
}

pub(super) fn io_err(detail: String) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_TARGET_IO,
        detail,
        "Verify free space and write permissions on the target directories.",
    )
}
