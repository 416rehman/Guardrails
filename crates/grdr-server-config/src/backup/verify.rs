// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use grdr_crypto::{AeadKey, public_key_id_b64};
use grdr_model::CodedError;
use grdr_schema::limits::ServerBackupLimits;

use super::error::{CODE_BACKUP_PASSPHRASE, io_error, manifest_error, tampered};
use super::manifest::{LoadedManifest, Manifest, PARTS_DIR, read_manifest, validate_entry_name};
use super::parts::{digest_file, open_entry, part_path, validate_part_name};
use super::seal::key_check_opens;
use super::secret::BackupSecret;

/// How far `verify` reads.
#[derive(Clone, Copy)]
pub enum VerifyDepth<'a> {
    /// The manifest signature and the size and digest of every sealed part, which needs no
    /// passphrase.
    Structure,
    /// Also opens every part and checks what is inside against the manifest.
    Contents(&'a BackupSecret),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub backup_id: String,
    pub manifest_digest: String,
    pub signer_key_id: String,
    pub created_at_ms: i64,
    pub server_epoch: u64,
    pub entries: usize,
    pub plain_bytes: u64,
    pub archive_bytes: u64,
    pub contents_checked: bool,
}

pub fn verify_backup(dir: &Path, depth: VerifyDepth<'_>) -> Result<VerifyReport, CodedError> {
    let limits = super::backup_limits()?;
    let loaded = check_structure(dir, &limits)?;
    let contents_checked = match depth {
        VerifyDepth::Structure => false,
        VerifyDepth::Contents(secret) => {
            let key = open_key(secret, &loaded.manifest, &limits)?;
            for entry in &loaded.manifest.entries {
                open_entry(
                    &key,
                    &loaded.manifest,
                    entry,
                    dir,
                    &mut std::io::sink(),
                    limits.chunk_bytes,
                )?;
            }
            true
        }
    };
    let manifest = loaded.manifest;
    Ok(VerifyReport {
        signer_key_id: public_key_id_b64(&manifest.signer_public_key)
            .map_err(|err| manifest_error(format!("The signer key is unusable: {err}")))?,
        backup_id: manifest.backup_id,
        manifest_digest: loaded.digest,
        created_at_ms: manifest.created_at_ms,
        server_epoch: manifest.server_epoch,
        entries: manifest.entries.len(),
        plain_bytes: manifest
            .entries
            .iter()
            .map(|e| e.size)
            .fold(0, u64::saturating_add),
        archive_bytes: manifest
            .entries
            .iter()
            .map(|e| e.sealed_size)
            .fold(0, u64::saturating_add),
        contents_checked,
    })
}

/// Checks the signature, the entry names and every sealed part's size and digest, and that
/// `parts/` holds nothing the manifest does not list.
pub(super) fn check_structure(
    dir: &Path,
    limits: &ServerBackupLimits,
) -> Result<LoadedManifest, CodedError> {
    let loaded = read_manifest(dir, limits.max_manifest_bytes)?;
    let manifest = &loaded.manifest;
    if manifest.backup_id.len() != 32 || !manifest.backup_id.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(manifest_error("The manifest has a malformed backup id."));
    }
    if manifest.entries.len() > limits.max_entries {
        return Err(manifest_error(
            "The manifest lists more entries than the limit.",
        ));
    }
    let mut names = BTreeSet::new();
    let mut parts = BTreeSet::new();
    for entry in &manifest.entries {
        validate_entry_name(&entry.name)?;
        validate_part_name(&entry.part)?;
        if !names.insert(entry.name.as_str()) || !parts.insert(entry.part.as_str()) {
            return Err(tampered(format!(
                "The manifest lists `{}` twice.",
                entry.name
            )));
        }
        let path = part_path(dir, &entry.part);
        let (size, sha256) = digest_file(&path).map_err(|err| {
            tampered(format!(
                "The part for `{}` is missing or unreadable ({}).",
                entry.name, err.message
            ))
        })?;
        if size != entry.sealed_size || sha256 != entry.sealed_sha256 {
            return Err(tampered(format!(
                "The part for `{}` does not match the manifest: it was altered or cut.",
                entry.name
            )));
        }
    }
    refuse_unlisted_parts(dir, &parts)?;
    Ok(loaded)
}

fn refuse_unlisted_parts(dir: &Path, listed: &BTreeSet<&str>) -> Result<(), CodedError> {
    let parts_dir = dir.join(PARTS_DIR);
    let listing = fs::read_dir(&parts_dir).map_err(|err| io_error("list", &parts_dir, &err))?;
    for item in listing {
        let item = item.map_err(|err| io_error("list", &parts_dir, &err))?;
        let name = format!("{PARTS_DIR}/{}", item.file_name().to_string_lossy());
        if !listed.contains(name.as_str()) {
            return Err(tampered(format!(
                "`{name}` is in the backup but not in its manifest."
            )));
        }
    }
    Ok(())
}

/// Derives the part key and proves the passphrase against the manifest's key check.
pub(super) fn open_key(
    secret: &BackupSecret,
    manifest: &Manifest,
    limits: &ServerBackupLimits,
) -> Result<AeadKey, CodedError> {
    if manifest.kdf.iterations == 0 || manifest.kdf.iterations > limits.kdf_iterations {
        return Err(manifest_error(
            "The manifest asks for a key derivation this build does not accept.",
        ));
    }
    let salt = decode_hex(&manifest.kdf.salt_hex)
        .ok_or_else(|| manifest_error("The manifest's salt is not hexadecimal."))?;
    let key = secret.part_key(&salt, manifest.kdf.iterations)?;
    if key_check_opens(&key, &manifest.backup_id, &manifest.key_check) {
        return Ok(key);
    }
    Err(CodedError::new(
        CODE_BACKUP_PASSPHRASE,
        "The passphrase does not open this backup.",
        "Use the passphrase the backup was taken with.",
    ))
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect()
}
