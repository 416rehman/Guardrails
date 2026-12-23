// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use grdr_crypto::{AeadKey, Sha256Hasher};
use grdr_model::CodedError;

use super::error::{io_error, tampered};
use super::manifest::{Manifest, ManifestEntry, PARTS_DIR};
use super::seal::{PartContext, StreamSummary, open_stream};

const PART_SUFFIX: &str = ".sealed";
const HASH_BUFFER_BYTES: usize = 64 * 1024;

pub(super) fn part_name(index: usize) -> String {
    format!("{PARTS_DIR}/{index:08}{PART_SUFFIX}")
}

/// A part name a manifest may carry: one file directly under `parts/`.
pub(super) fn validate_part_name(part: &str) -> Result<(), CodedError> {
    let ok = part
        .strip_prefix(PARTS_DIR)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|file| {
            file.ends_with(PART_SUFFIX)
                && !file.contains(['/', '\\', ':', '\0'])
                && !file.starts_with('.')
        });
    if ok {
        Ok(())
    } else {
        Err(tampered(format!("The manifest names a bad part `{part}`.")))
    }
}

pub(super) fn part_path(dir: &Path, part: &str) -> PathBuf {
    part.split('/')
        .fold(dir.to_path_buf(), |path, seg| path.join(seg))
}

/// The size and digest of a file, read without holding it in memory.
pub(super) fn digest_file(path: &Path) -> Result<(u64, String), CodedError> {
    let mut file = File::open(path).map_err(|err| io_error("open", path, &err))?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; HASH_BUFFER_BYTES];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| io_error("read", path, &err))?;
        if n == 0 {
            break;
        }
        if let Some(read) = buf.get(..n) {
            hasher.update(read);
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    Ok((total, hasher.finalize_hex()))
}

pub(super) fn create_part_file(path: &Path) -> Result<BufWriter<File>, CodedError> {
    File::create_new(path)
        .map(BufWriter::new)
        .map_err(|err| io_error("create", path, &err))
}

pub(super) fn finish_part_file(mut writer: BufWriter<File>, path: &Path) -> Result<(), CodedError> {
    writer
        .flush()
        .and_then(|()| writer.get_ref().sync_all())
        .map_err(|err| io_error("write", path, &err))
}

/// Opens one entry's part into `sink` and refuses it unless it matches what the manifest says.
pub(super) fn open_entry(
    key: &AeadKey,
    manifest: &Manifest,
    entry: &ManifestEntry,
    backup_dir: &Path,
    sink: &mut dyn Write,
    chunk_bytes: usize,
) -> Result<(), CodedError> {
    let path = part_path(backup_dir, &entry.part);
    let file = File::open(&path).map_err(|err| io_error("open", &path, &err))?;
    let ctx = PartContext {
        backup_id: &manifest.backup_id,
        entry: &entry.name,
        path: &path,
    };
    let summary = open_stream(key, &ctx, &mut BufReader::new(file), sink, chunk_bytes)?;
    expect_summary(entry, &summary)
}

fn expect_summary(entry: &ManifestEntry, summary: &StreamSummary) -> Result<(), CodedError> {
    if summary.plain_bytes == entry.size
        && summary.plain_sha256 == entry.sha256
        && summary.chunks == entry.chunks
    {
        return Ok(());
    }
    Err(tampered(format!(
        "Entry `{}` opened, but its content does not match the manifest.",
        entry.name
    )))
}

/// Removes what a failed command left behind and adds anything it could not remove to the
/// error, so the operator learns what to delete by hand.
pub(super) fn discard_leftovers(paths: &[&Path], err: CodedError) -> CodedError {
    let mut stuck = Vec::new();
    for path in paths {
        let removed = match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
            Ok(_) => fs::remove_file(path),
            Err(_) => continue,
        };
        if let Err(cause) = removed {
            stuck.push(format!("`{}` ({cause})", path.display()));
        }
    }
    if stuck.is_empty() {
        return err;
    }
    CodedError::new(
        err.code,
        format!(
            "{} Left behind, delete by hand: {}.",
            err.message,
            stuck.join(", ")
        ),
        err.next_step,
    )
}
