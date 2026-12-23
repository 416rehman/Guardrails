// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::io::Read;
use std::path::Path;

use grdr_crypto::{SigningKeypair, sha256_hex, verify_bytes};
use grdr_model::CodedError;
use serde::{Deserialize, Serialize};

use super::error::{io_error, manifest_error};
use crate::state_layout::{EntryKind, Migration, embedded_entry_for};

pub(super) const FORMAT_VERSION: u32 = 1;
pub(super) const MANIFEST_FILE: &str = "manifest.json";
pub(super) const PARTS_DIR: &str = "parts";
const MANIFEST_DOMAIN: &str = "grdr.server-backup.manifest.v1";

/// The kind of server the backup was taken from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupProfile {
    Embedded,
}

/// How an entry was captured, and so how a restore places it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartKind {
    /// A consistent online copy of a SQLite database.
    Sqlite,
    File,
    /// Key material, written back with owner-only permissions.
    Key,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub salt_hex: String,
    pub iterations: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry {
    /// The path under the data directory, with `/` separators.
    pub name: String,
    pub kind: PartKind,
    pub size: u64,
    pub sha256: String,
    pub part: String,
    pub sealed_size: u64,
    pub sealed_sha256: String,
    pub chunks: u64,
}

/// Something in the data directory the backup left out, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclusion {
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u32,
    pub backup_id: String,
    pub created_at_ms: i64,
    pub profile: BackupProfile,
    pub release: String,
    pub server_epoch: u64,
    /// The deployment key that signed this manifest; a restore proves the restored
    /// `signing.key` is the same key.
    pub signer_public_key: String,
    pub kdf: KdfParams,
    pub key_check: String,
    pub entries: Vec<ManifestEntry>,
    pub excluded: Vec<Exclusion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedManifest {
    pub manifest: Manifest,
    pub signature: String,
}

/// A manifest read from disk and checked against its own signature.
pub(super) struct LoadedManifest {
    pub manifest: Manifest,
    /// The digest of `manifest.json` exactly as stored.
    pub digest: String,
}

impl SignedManifest {
    pub(super) fn sign(manifest: Manifest, keypair: &SigningKeypair) -> Result<Self, CodedError> {
        let signature = keypair.sign_bytes(MANIFEST_DOMAIN, &signed_bytes(&manifest)?);
        Ok(Self {
            manifest,
            signature,
        })
    }
}

fn signed_bytes(manifest: &Manifest) -> Result<Vec<u8>, CodedError> {
    serde_json::to_vec(manifest)
        .map_err(|err| manifest_error(format!("The manifest could not be encoded: {err}")))
}

/// Writes `manifest.json` last, so a directory that has one holds a finished backup.
pub(super) fn write_manifest(dir: &Path, signed: &SignedManifest) -> Result<String, CodedError> {
    let bytes = serde_json::to_vec_pretty(signed)
        .map_err(|err| manifest_error(format!("The manifest could not be encoded: {err}")))?;
    let path = dir.join(MANIFEST_FILE);
    let pending = dir.join(format!("{MANIFEST_FILE}.pending"));
    fs::write(&pending, &bytes).map_err(|err| io_error("write", &pending, &err))?;
    fs::rename(&pending, &path).map_err(|err| io_error("place", &path, &err))?;
    Ok(sha256_hex(&bytes))
}

pub(super) fn read_manifest(dir: &Path, max_bytes: usize) -> Result<LoadedManifest, CodedError> {
    let path = dir.join(MANIFEST_FILE);
    let file = fs::File::open(&path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            manifest_error(format!(
                "`{}` holds no manifest.json: it is not a finished backup.",
                dir.display()
            ))
        } else {
            io_error("open", &path, &err)
        }
    })?;
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(cap)
        .read_to_end(&mut bytes)
        .map_err(|err| io_error("read", &path, &err))?;
    if bytes.len() > max_bytes {
        return Err(manifest_error("The manifest is larger than the limit."));
    }
    let signed: SignedManifest = serde_json::from_slice(&bytes)
        .map_err(|err| manifest_error(format!("The manifest could not be read: {err}")))?;
    verify_bytes(
        &signed.manifest.signer_public_key,
        MANIFEST_DOMAIN,
        &signed_bytes(&signed.manifest)?,
        &signed.signature,
    )
    .map_err(|_| manifest_error("The manifest signature does not verify: it was altered."))?;
    if signed.manifest.format != FORMAT_VERSION {
        return Err(manifest_error(format!(
            "The backup is format {}, and this build reads format {FORMAT_VERSION}.",
            signed.manifest.format
        )));
    }
    Ok(LoadedManifest {
        manifest: signed.manifest,
        digest: sha256_hex(&bytes),
    })
}

/// Accepts only a path a backup can hold: inside a state-layout entry the server owns that
/// a restore is meant to put back, with no way to leave the data directory.
pub(super) fn validate_entry_name(name: &str) -> Result<(), CodedError> {
    let bad = |why: &str| manifest_error(format!("Entry `{name}` is refused: {why}."));
    let mut parts = name.split('/');
    let first = parts.next().unwrap_or_default();
    let rest: Vec<&str> = parts.collect();
    let Some(layout) = embedded_entry_for(first).filter(|entry| entry.name == first) else {
        return Err(bad("it is not a file the server keeps"));
    };
    if matches!(layout.migration, Migration::Runtime | Migration::HostBound) {
        return Err(bad("the server does not keep it in a backup"));
    }
    let expected_depth = if layout.kind == EntryKind::Dir {
        !rest.is_empty()
    } else {
        rest.is_empty()
    };
    if !expected_depth {
        return Err(bad("its depth does not match the server's layout"));
    }
    let unsafe_part = |part: &&str| {
        part.is_empty() || *part == "." || *part == ".." || part.contains(['\\', ':', '\0'])
    };
    if rest.iter().any(unsafe_part) {
        return Err(bad("it has an unsafe path component"));
    }
    Ok(())
}
