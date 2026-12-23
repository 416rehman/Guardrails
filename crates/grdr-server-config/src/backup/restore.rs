// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use grdr_crypto::{
    AeadKey, KeyFileScope, SigningKeypair, Zeroizing, write_private_key_bytes_existing_dir,
};
use grdr_model::CodedError;
use grdr_schema::limits::ServerBackupLimits;

use super::epoch::mint_epoch;
use super::error::{CODE_BACKUP_STALE, CODE_BACKUP_TARGET, io_error, tampered};
use super::manifest::{LoadedManifest, Manifest, ManifestEntry, PartKind};
use super::parts::{discard_leftovers, finish_part_file, open_entry};
use super::replay::{StateLogReplay, read_records};
use super::secret::BackupSecret;
use super::snapshot::check_database;
use super::source::source_error;
use super::verify::{check_structure, open_key};
use crate::state_layout::{RELATIONAL_FILE, SIGNING_KEY_FILE};

const STAGING_PREFIX: &str = ".restore-";
const MS_PER_DAY: i64 = 86_400_000;

pub struct RestoreRequest<'a> {
    pub from_dir: &'a Path,
    /// An empty folder, or one that does not exist yet.
    pub data_dir: &'a Path,
    pub secret: &'a BackupSecret,
    pub now_ms: i64,
    /// Newer state-log records to apply before the data directory is placed.
    pub replay: Option<StateLogReplay<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReceipt {
    pub backup_id: String,
    pub manifest_digest: String,
    pub entries: usize,
    pub plain_bytes: u64,
    /// SQLite databases restored and found sound.
    pub databases_checked: usize,
    pub previous_epoch: u64,
    pub new_epoch: u64,
    pub replayed_records: usize,
}

/// Rebuilds an embedded server's data directory from a backup.
///
/// Everything is rebuilt, checked and replayed in a private staging folder first; the data
/// directory receives files only once all of that has passed, so a server never starts on a
/// half-restored or un-replayed state.
pub fn restore_backup(req: &RestoreRequest<'_>) -> Result<RestoreReceipt, CodedError> {
    let limits = super::backup_limits()?;
    let loaded = check_structure(req.from_dir, &limits)?;
    refuse_stale(&loaded.manifest, req, &limits)?;
    let key = open_key(req.secret, &loaded.manifest, &limits)?;
    require_empty_target(req.data_dir)?;
    let staging = req
        .data_dir
        .join(format!("{STAGING_PREFIX}{}", loaded.manifest.backup_id));
    grdr_crypto::create_private_dir(&staging, KeyFileScope::User)
        .map_err(|err| source_error(format!("The staging folder could not be made: {err}")))?;
    match stage_and_place(req, &limits, &loaded, &key, &staging) {
        Ok(receipt) => Ok(receipt),
        Err(err) => Err(discard_leftovers(&[staging.as_path()], err)),
    }
}

fn stage_and_place(
    req: &RestoreRequest<'_>,
    limits: &ServerBackupLimits,
    loaded: &LoadedManifest,
    key: &AeadKey,
    staging: &Path,
) -> Result<RestoreReceipt, CodedError> {
    let manifest = &loaded.manifest;
    for entry in &manifest.entries {
        stage_entry(
            key,
            manifest,
            entry,
            req.from_dir,
            staging,
            limits.chunk_bytes,
        )?;
    }
    let keypair = staged_signing_key(staging, manifest)?;
    let mut databases_checked = 0usize;
    for entry in manifest
        .entries
        .iter()
        .filter(|e| e.kind == PartKind::Sqlite)
    {
        check_database(&entry_path(staging, &entry.name))?;
        databases_checked = databases_checked.saturating_add(1);
    }
    let replayed_records = match &req.replay {
        Some(replay) => {
            let records = read_records(replay.source, limits)?;
            for record in &records {
                replay.applier.apply(staging, record)?;
            }
            records.len()
        }
        None => 0,
    };
    let new_epoch = mint_epoch(
        staging,
        &keypair,
        manifest.server_epoch,
        &manifest.backup_id,
        req.now_ms,
    )?;
    place(staging, req.data_dir)?;
    Ok(RestoreReceipt {
        backup_id: manifest.backup_id.clone(),
        manifest_digest: loaded.digest.clone(),
        entries: manifest.entries.len(),
        plain_bytes: manifest
            .entries
            .iter()
            .map(|e| e.size)
            .fold(0, u64::saturating_add),
        databases_checked,
        previous_epoch: manifest.server_epoch,
        new_epoch,
        replayed_records,
    })
}

fn entry_path(root: &Path, name: &str) -> PathBuf {
    name.split('/')
        .fold(root.to_path_buf(), |path, seg| path.join(seg))
}

fn stage_entry(
    key: &AeadKey,
    manifest: &Manifest,
    entry: &ManifestEntry,
    from_dir: &Path,
    staging: &Path,
    chunk_bytes: usize,
) -> Result<(), CodedError> {
    let dest = entry_path(staging, &entry.name);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|err| io_error("create", parent, &err))?;
    }
    if entry.kind == PartKind::Key {
        let limit = u64::try_from(chunk_bytes).unwrap_or(u64::MAX);
        if entry.size > limit {
            return Err(tampered(format!(
                "Key file `{}` is larger than a key file can be.",
                entry.name
            )));
        }
        let mut bytes = Zeroizing::new(Vec::new());
        open_entry(key, manifest, entry, from_dir, &mut *bytes, chunk_bytes)?;
        return write_private_key_bytes_existing_dir(&dest, &bytes, KeyFileScope::User, false)
            .map_err(|err| {
                source_error(format!("Key file `{}` was not written: {err}", entry.name))
            });
    }
    let file = File::create_new(&dest).map_err(|err| io_error("create", &dest, &err))?;
    let mut writer = BufWriter::new(file);
    open_entry(key, manifest, entry, from_dir, &mut writer, chunk_bytes)?;
    finish_part_file(writer, &dest)
}

/// The restored signing key must be the one that signed the manifest, or the backup holds
/// another deployment's key.
fn staged_signing_key(staging: &Path, manifest: &Manifest) -> Result<SigningKeypair, CodedError> {
    let keypair = grdr_crypto::read_existing_keypair_with_scope(
        &staging.join(SIGNING_KEY_FILE),
        KeyFileScope::User,
    )
    .map_err(|err| tampered(format!("The restored signing key is unreadable: {err}")))?
    .ok_or_else(|| tampered("The backup holds no signing key."))?;
    if keypair.public_key_b64() != manifest.signer_public_key {
        return Err(tampered(
            "The signing key in the backup is not the key that signed its manifest.",
        ));
    }
    Ok(keypair)
}

fn refuse_stale(
    manifest: &Manifest,
    req: &RestoreRequest<'_>,
    limits: &ServerBackupLimits,
) -> Result<(), CodedError> {
    let ceiling_ms = i64::try_from(limits.restore_max_age_days)
        .unwrap_or(i64::MAX)
        .saturating_mul(MS_PER_DAY);
    let age_ms = req.now_ms.saturating_sub(manifest.created_at_ms);
    if age_ms <= ceiling_ms || req.replay.is_some() {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_BACKUP_STALE,
        format!(
            "This backup is older than {} days. Erasures made since would come back.",
            limits.restore_max_age_days
        ),
        "Restore a newer backup, or pass the newer state-log with --state-log.",
    ))
}

fn require_empty_target(data_dir: &Path) -> Result<(), CodedError> {
    if data_dir.exists() {
        let empty = fs::read_dir(data_dir)
            .map_err(|err| io_error("list", data_dir, &err))?
            .next()
            .is_none();
        if !empty {
            return Err(CodedError::new(
                CODE_BACKUP_TARGET,
                format!("`{}` already holds files.", data_dir.display()),
                "Restore into an empty folder. To replace a damaged server, move its data directory aside first.",
            ));
        }
        return Ok(());
    }
    fs::create_dir_all(data_dir).map_err(|err| io_error("create", data_dir, &err))
}

/// Moves everything staged into the data directory, the database last: its presence marks a
/// restore that finished.
fn place(staging: &Path, data_dir: &Path) -> Result<(), CodedError> {
    let listing = fs::read_dir(staging).map_err(|err| io_error("list", staging, &err))?;
    let mut names = Vec::new();
    for item in listing {
        names.push(
            item.map_err(|err| io_error("list", staging, &err))?
                .file_name(),
        );
    }
    names.sort_by_key(|name| name.as_os_str() == RELATIONAL_FILE);
    for name in names {
        let to = data_dir.join(&name);
        fs::rename(staging.join(&name), &to).map_err(|err| io_error("place", &to, &err))?;
    }
    fs::remove_dir(staging).map_err(|err| io_error("remove", staging, &err))
}
