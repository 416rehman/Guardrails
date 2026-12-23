// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, ErrorKind};
use std::path::{Component, Path};
use std::time::Duration;

use grdr_crypto::{KeyFileScope, SigningKeypair, encode_lower_hex, fill_random};
use grdr_model::CodedError;
use grdr_schema::limits::ServerBackupLimits;

use super::epoch::read_epoch;
use super::error::{CODE_BACKUP_PASSPHRASE, CODE_BACKUP_TARGET, io_error, limits_error};
use super::manifest::{
    BackupProfile, Exclusion, FORMAT_VERSION, KdfParams, MANIFEST_FILE, Manifest, ManifestEntry,
    PARTS_DIR, PartKind, SignedManifest, write_manifest,
};
use super::parts::{create_part_file, discard_leftovers, finish_part_file, part_name, part_path};
use super::seal::{PartContext, seal_key_check, seal_stream};
use super::secret::BackupSecret;
use super::snapshot::copy_database;
use super::source::{Source, plan_sources, source_error};
use crate::state_layout::{EMBEDDED_LAYOUT, Migration, SIGNING_KEY_FILE};

const SNAPSHOT_DIR: &str = ".snapshot";
const BACKUP_ID_BYTES: usize = 16;
const SALT_BYTES: usize = 16;

pub struct CreateRequest<'a> {
    pub data_dir: &'a Path,
    /// A folder that does not exist yet or is empty; the backup is written into it.
    pub out_dir: &'a Path,
    pub secret: &'a BackupSecret,
    pub now_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupReceipt {
    pub backup_id: String,
    pub manifest_digest: String,
    pub created_at_ms: i64,
    pub server_epoch: u64,
    pub entries: usize,
    pub plain_bytes: u64,
    pub archive_bytes: u64,
    pub excluded: Vec<Exclusion>,
}

/// Writes a signed, encrypted backup of an embedded server's data directory. The server may be
/// running: databases are copied through SQLite's online copy, and lake objects never change.
pub fn create_backup(req: &CreateRequest<'_>) -> Result<BackupReceipt, CodedError> {
    let limits = super::backup_limits()?;
    let created_dir = prepare_out_dir(req.data_dir, req.out_dir)?;
    match write_backup(req, &limits) {
        Ok(receipt) => Ok(receipt),
        Err(err) => {
            let parts = req.out_dir.join(PARTS_DIR);
            let snapshot = req.out_dir.join(SNAPSHOT_DIR);
            let pending = req.out_dir.join(format!("{MANIFEST_FILE}.pending"));
            let mut leftovers = vec![parts.as_path(), snapshot.as_path(), pending.as_path()];
            if created_dir {
                leftovers.push(req.out_dir);
            }
            Err(discard_leftovers(&leftovers, err))
        }
    }
}

fn write_backup(
    req: &CreateRequest<'_>,
    limits: &ServerBackupLimits,
) -> Result<BackupReceipt, CodedError> {
    let keypair = read_signing_key(req.data_dir)?;
    let mut plan = plan_sources(req.data_dir, limits.max_entries)?;
    let backup_id = random_hex(BACKUP_ID_BYTES)?;
    let mut salt = [0u8; SALT_BYTES];
    fill_random(&mut salt).map_err(|err| {
        CodedError::new(
            CODE_BACKUP_PASSPHRASE,
            format!("No random salt could be drawn: {err}"),
            "Check the operating system's random number source.",
        )
    })?;
    let key = req.secret.part_key(&salt, limits.kdf_iterations)?;
    let snapshot_dir = req.out_dir.join(SNAPSHOT_DIR);
    let parts_dir = req.out_dir.join(PARTS_DIR);
    for dir in [&snapshot_dir, &parts_dir] {
        fs::create_dir(dir).map_err(|err| io_error("create", dir, &err))?;
    }
    let busy_timeout = busy_timeout()?;

    let mut snapshots = BTreeMap::new();
    for (index, source) in plan.sources.iter().enumerate() {
        if source.kind == PartKind::Sqlite {
            let copy = snapshot_dir.join(format!("{index:08}.db"));
            copy_database(&source.path, &copy, busy_timeout)?;
            snapshots.insert(source.name.clone(), copy);
        }
    }
    plan.list_directories()?;

    let mut entries = Vec::with_capacity(plan.sources.len());
    let mut excluded = plan.excluded;
    for (index, source) in plan.sources.iter().enumerate() {
        let readable = snapshots
            .get(&source.name)
            .cloned()
            .unwrap_or_else(|| source.path.clone());
        let part = part_name(index);
        let part_file = part_path(req.out_dir, &part);
        let Some(input) = open_source(&readable, source, &mut excluded)? else {
            continue;
        };
        let mut writer = create_part_file(&part_file)?;
        let ctx = PartContext {
            backup_id: &backup_id,
            entry: &source.name,
            path: &part_file,
        };
        let sealed = seal_stream(
            &key,
            &ctx,
            &mut BufReader::new(input),
            &mut writer,
            limits.chunk_bytes,
        )?;
        finish_part_file(writer, &part_file)?;
        entries.push(ManifestEntry {
            name: source.name.clone(),
            kind: source.kind,
            size: sealed.summary.plain_bytes,
            sha256: sealed.summary.plain_sha256,
            part,
            sealed_size: sealed.sealed_bytes,
            sealed_sha256: sealed.sealed_sha256,
            chunks: sealed.summary.chunks,
        });
    }

    let server_epoch = read_epoch(req.data_dir, &keypair)?;
    let manifest = Manifest {
        format: FORMAT_VERSION,
        key_check: seal_key_check(&key, &backup_id)?,
        backup_id: backup_id.clone(),
        created_at_ms: req.now_ms,
        profile: BackupProfile::Embedded,
        release: env!("CARGO_PKG_VERSION").to_owned(),
        server_epoch,
        signer_public_key: keypair.public_key_b64(),
        kdf: KdfParams {
            salt_hex: encode_lower_hex(&salt),
            iterations: limits.kdf_iterations,
        },
        entries,
        excluded,
    };
    let signed = SignedManifest::sign(manifest, &keypair)?;
    let manifest_digest = write_manifest(req.out_dir, &signed)?;
    fs::remove_dir_all(&snapshot_dir).map_err(|err| io_error("remove", &snapshot_dir, &err))?;
    let manifest = signed.manifest;
    Ok(BackupReceipt {
        plain_bytes: manifest
            .entries
            .iter()
            .map(|e| e.size)
            .fold(0u64, u64::saturating_add),
        archive_bytes: manifest
            .entries
            .iter()
            .map(|e| e.sealed_size)
            .fold(0u64, u64::saturating_add),
        entries: manifest.entries.len(),
        backup_id,
        manifest_digest,
        created_at_ms: manifest.created_at_ms,
        server_epoch,
        excluded: manifest.excluded,
    })
}

fn read_signing_key(data_dir: &Path) -> Result<SigningKeypair, CodedError> {
    let path = data_dir.join(SIGNING_KEY_FILE);
    grdr_crypto::read_existing_keypair_with_scope(&path, KeyFileScope::User)
        .map_err(|err| source_error(format!("The signing key could not be read: {err}")))?
        .ok_or_else(|| {
            source_error(format!(
                "`{}` has no {SIGNING_KEY_FILE}, so it is not an embedded server's data directory.",
                data_dir.display()
            ))
        })
}

/// A lake object deleted between listing and reading is left out and reported; any other
/// entry that vanishes is a failure.
fn open_source(
    path: &Path,
    source: &Source,
    excluded: &mut Vec<Exclusion>,
) -> Result<Option<File>, CodedError> {
    match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(err) if err.kind() == ErrorKind::NotFound && source.name.contains('/') => {
            excluded.push(Exclusion {
                name: source.name.clone(),
                reason: "removed while the backup ran".to_owned(),
            });
            Ok(None)
        }
        Err(err) => Err(io_error("open", path, &err)),
    }
}

fn busy_timeout() -> Result<Duration, CodedError> {
    let limits = grdr_schema::limits::embedded_limits().map_err(|err| limits_error(&err))?;
    Ok(Duration::from_millis(
        limits.server.relational.sqlite_busy_timeout_ms,
    ))
}

fn random_hex(bytes: usize) -> Result<String, CodedError> {
    let mut raw = vec![0u8; bytes];
    fill_random(&mut raw).map_err(|err| {
        CodedError::new(
            CODE_BACKUP_PASSPHRASE,
            format!("No random id could be drawn: {err}"),
            "Check the operating system's random number source.",
        )
    })?;
    Ok(encode_lower_hex(&raw))
}

/// Creates the backup folder, or accepts an empty one, and refuses one inside the data
/// directory unless it sits under a folder the server keeps only while running. Returns whether
/// this call created it.
fn prepare_out_dir(data_dir: &Path, out_dir: &Path) -> Result<bool, CodedError> {
    let existed = out_dir.exists();
    if existed {
        let empty = fs::read_dir(out_dir)
            .map_err(|err| io_error("list", out_dir, &err))?
            .next()
            .is_none();
        if !empty {
            return Err(CodedError::new(
                CODE_BACKUP_TARGET,
                format!("`{}` already holds files.", out_dir.display()),
                "Give --out an empty folder or one that does not exist yet.",
            ));
        }
    } else {
        fs::create_dir_all(out_dir).map_err(|err| io_error("create", out_dir, &err))?;
    }
    if let Err(err) = refuse_inside_state(data_dir, out_dir) {
        if !existed {
            // The folder was created a moment ago and is empty; removing it is the undo.
            return Err(discard_leftovers(&[out_dir], err));
        }
        return Err(err);
    }
    Ok(!existed)
}

fn refuse_inside_state(data_dir: &Path, out_dir: &Path) -> Result<(), CodedError> {
    let data = fs::canonicalize(data_dir).map_err(|err| io_error("resolve", data_dir, &err))?;
    let out = fs::canonicalize(out_dir).map_err(|err| io_error("resolve", out_dir, &err))?;
    let Ok(inside) = out.strip_prefix(&data) else {
        return Ok(());
    };
    let top = match inside.components().next() {
        Some(Component::Normal(name)) => name.to_str(),
        _ => None,
    };
    let scratch_ok = top.is_some_and(|top| {
        EMBEDDED_LAYOUT
            .iter()
            .any(|entry| entry.name == top && entry.migration == Migration::Runtime)
    });
    if scratch_ok {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_BACKUP_TARGET,
        "The backup folder is inside the data directory, so the backup would hold itself.",
        "Choose a folder outside the data directory, on another disk if you can.",
    ))
}
