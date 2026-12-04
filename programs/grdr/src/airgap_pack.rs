// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Verified pack inputs for the offline bundle builder.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use grdr_core::detect::pack_sig::{verify_pack_file, verify_project_pack_signature_json};
use grdr_schema::limits::load_embedded_limits;
use grdr_update::{AirgapBundleEntry, canonical_sha256};

use crate::airgap::AirgapCliError;
use crate::fs_safe::{
    read_bounded_regular, read_bounded_utf8, reject_symlinks_on_existing_prefixes,
};
use crate::tar_archive::validate_archive_rel_path;

const SOURCE_ONLY_FILE: &str = "airgap-source-only.txt";
const SHIPPED_SOURCE_ONLY: &str = include_str!("../../../packs/airgap-source-only.txt");
const SIGNATURE_FILE: &str = "signature.json";
const MAX_PACK_WALK_DEPTH: usize = 12;

pub(crate) struct PackFile {
    pub entry: AirgapBundleEntry,
    pub bytes: Vec<u8>,
}

pub(crate) fn read_verified_pack_files(root: &Path) -> Result<Vec<PackFile>, AirgapCliError> {
    check_path(root, "packs", root)?;
    let limits =
        load_embedded_limits().map_err(|err| AirgapCliError::InvalidInput(err.to_string()))?;
    let max_pack_files = limits.airgap.max_pack_files;
    let max_pack_file_bytes = u64::from(limits.packs.detections_max_mb).saturating_mul(1_048_576);
    let mut remaining_bytes = u64::from(limits.packs.max_pack_bundle_mb).saturating_mul(1_048_576);
    let source_only_path = root.join(SOURCE_ONLY_FILE);
    let source_dirs = match fs::symlink_metadata(&source_only_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => "",
        _ => {
            let source_only = read_bounded_utf8(&source_only_path, max_pack_file_bytes)
                .map_err(|err| pack_error("packs", SOURCE_ONLY_FILE, err))?;
            if source_only.lines().ne(SHIPPED_SOURCE_ONLY.lines()) {
                return Err(pack_error(
                    "packs",
                    SOURCE_ONLY_FILE,
                    "unrecognized source inventory",
                ));
            }
            SHIPPED_SOURCE_ONLY
        }
    };
    let mut files = Vec::new();

    for entry in directory_entries(root, "packs")? {
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(|| {
            pack_error(
                "packs",
                entry.path().display(),
                "pack entries must have UTF-8 names",
            )
        })?;
        let path = entry.path();
        let entry_type = check_path(&path, name, &path)?;
        if !entry_type.is_dir() {
            if entry_type.is_file()
                && matches!(name, "README.md" | "trust-roots.toml" | SOURCE_ONLY_FILE)
            {
                continue;
            }
            return Err(pack_error("packs", name, "file is outside any signed pack"));
        }

        let signature_path = path.join(SIGNATURE_FILE);
        if source_dirs.lines().any(|source_dir| source_dir == name)
            && fs::symlink_metadata(&signature_path)
                .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        let signature = read_bounded_utf8(&signature_path, max_pack_file_bytes)
            .map_err(|err| pack_error(name, SIGNATURE_FILE, err))?;
        let manifest = verify_project_pack_signature_json(&signature)
            .map_err(|err| pack_error(name, SIGNATURE_FILE, err))?;

        let disk_files = pack_file_names(&path, name, max_pack_files)?;
        for rel in &disk_files {
            if !manifest.verified_file_sha256s.contains_key(rel) {
                return Err(pack_error(
                    name,
                    rel,
                    "file is absent from the signed manifest",
                ));
            }
        }
        let pack_file_count = manifest.verified_file_sha256s.len().saturating_add(1);
        if pack_file_count > max_pack_files.saturating_sub(files.len()) {
            return Err(pack_error(
                name,
                SIGNATURE_FILE,
                "bundle pack file count exceeds limit",
            ));
        }
        let signature = signature.into_bytes();
        let signature_len = u64::try_from(signature.len()).unwrap_or(u64::MAX);
        remaining_bytes = remaining_bytes
            .checked_sub(signature_len)
            .ok_or_else(|| pack_error(name, SIGNATURE_FILE, "signature exceeds pack byte limit"))?;
        let archive_path = format!("packs/{name}/{SIGNATURE_FILE}");
        validate_archive_rel_path(&archive_path)
            .map_err(|err| pack_error(name, SIGNATURE_FILE, err))?;
        files.push(PackFile {
            entry: AirgapBundleEntry {
                path: archive_path,
                pack_id: manifest.pack_id.clone(),
                version: manifest.version.clone(),
                sha256: canonical_sha256(&signature),
                length: signature_len,
            },
            bytes: signature,
        });
        for (rel, (sha256, length)) in manifest.verified_file_sha256s {
            let archive_path = format!("packs/{name}/{rel}");
            validate_archive_rel_path(&archive_path).map_err(|err| pack_error(name, &rel, err))?;
            if !disk_files.contains(&rel) {
                return Err(pack_error(name, &rel, "signed file is missing"));
            }
            if length > max_pack_file_bytes || length > remaining_bytes {
                return Err(pack_error(
                    name,
                    &rel,
                    "signed file exceeds pack byte limit",
                ));
            }
            let bytes = read_bounded_regular(&path.join(&rel), max_pack_file_bytes)
                .map_err(|err| pack_error(name, &rel, err))?;
            verify_pack_file(&rel, &bytes, &sha256, length)
                .map_err(|err| pack_error(name, &rel, err))?;
            remaining_bytes = remaining_bytes.saturating_sub(length);
            files.push(PackFile {
                entry: AirgapBundleEntry {
                    path: archive_path,
                    pack_id: manifest.pack_id.clone(),
                    version: manifest.version.clone(),
                    sha256,
                    length,
                },
                bytes,
            });
        }
    }
    if files.is_empty() {
        return Err(AirgapCliError::InvalidInput(
            "no signed pack files found to bundle".into(),
        ));
    }
    Ok(files)
}

fn pack_file_names(
    pack_dir: &Path,
    pack: &str,
    max_pack_files: usize,
) -> Result<BTreeSet<String>, AirgapCliError> {
    let mut files = BTreeSet::new();
    let mut pending = vec![(pack_dir.to_path_buf(), 0_usize)];
    while let Some((dir, depth)) = pending.pop() {
        for entry in directory_entries(&dir, pack)? {
            let path = entry.path();
            let relative = path
                .strip_prefix(pack_dir)
                .map_err(|err| pack_error(pack, path.display(), err))?;
            let rel = relative.to_str().ok_or_else(|| {
                pack_error(pack, relative.display(), "pack files must have UTF-8 names")
            })?;
            let kind = check_path(&path, pack, relative)?;
            if kind.is_dir() {
                if depth >= MAX_PACK_WALK_DEPTH {
                    return Err(pack_error(
                        pack,
                        relative.display(),
                        "pack directory nesting exceeds limit",
                    ));
                }
                pending.push((path, depth.saturating_add(1)));
            } else if !kind.is_file() {
                return Err(pack_error(
                    pack,
                    relative.display(),
                    "pack entry must be a regular file",
                ));
            } else if rel != SIGNATURE_FILE {
                let rel = if cfg!(windows) {
                    rel.replace('\\', "/")
                } else {
                    rel.to_owned()
                };
                files.insert(rel);
                if files.len() > max_pack_files {
                    return Err(pack_error(
                        pack,
                        relative.display(),
                        "pack file count exceeds limit",
                    ));
                }
            }
        }
    }
    Ok(files)
}

fn directory_entries(dir: &Path, pack: &str) -> Result<Vec<fs::DirEntry>, AirgapCliError> {
    let mut entries = fs::read_dir(dir)
        .and_then(|entries| entries.collect::<Result<Vec<_>, _>>())
        .map_err(|err| pack_error(pack, dir.display(), err))?;
    entries.sort_by_key(fs::DirEntry::file_name);
    Ok(entries)
}

fn check_path(path: &Path, pack: &str, file: &Path) -> Result<fs::FileType, AirgapCliError> {
    reject_symlinks_on_existing_prefixes(path)
        .map_err(|err| pack_error(pack, file.display(), err))?;
    fs::symlink_metadata(path)
        .map(|meta| meta.file_type())
        .map_err(|err| pack_error(pack, file.display(), err))
}

fn pack_error(pack: &str, file: impl ToString, detail: impl ToString) -> AirgapCliError {
    AirgapCliError::PackInput {
        pack: pack.to_owned(),
        file: file.to_string(),
        detail: detail.to_string().escape_debug().to_string(),
    }
}
