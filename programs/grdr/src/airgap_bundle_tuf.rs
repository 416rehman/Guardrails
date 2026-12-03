// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap bundle TUF chain signing and fail-closed key loading helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use grdr_crypto::SigningKeypair;
use grdr_update::tuf_types::canonical_json;
use grdr_update::{
    PackKind, RootMetadata, SignerClass, SnapshotMetadata, SnapshotTargetRef, TargetDescriptor,
    TargetsMetadata, TimestampMetadata, TufRole, UpdateError, canonical_sha256,
    decode_ed25519_pubkey, sign_metadata,
};
use jiff::Timestamp;
use zeroize::Zeroize;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_sign::refuse_shared_key_file_directory;
use crate::airgap_bundle::PATH_MANIFEST_JSON;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{
    path_exists_nofollow, read_bounded_utf8, reject_symlinks_on_existing_prefixes,
};

pub type SignedTufChainJson = (Vec<u8>, Vec<u8>, Vec<u8>);

/// The same fingerprint the ceremony transcript prints: SHA-256 of the canonical root JSON.
pub fn root_fingerprint(root: &RootMetadata) -> Result<String, AirgapCliError> {
    Ok(format!("fp_{}", canonical_sha256(&canonical_json(root)?)))
}

pub fn build_signed_tuf_chain(
    ops_signer: &SigningKeypair,
    version: &str,
    tuf_version: u64,
    manifest_sha: &str,
    manifest_bytes: &[u8],
    expires: Timestamp,
) -> Result<SignedTufChainJson, AirgapCliError> {
    if tuf_version < 1 {
        return Err(AirgapCliError::InvalidInput(
            "tuf_version must be >= 1".into(),
        ));
    }
    let manifest_len = u64::try_from(manifest_bytes.len()).unwrap_or(u64::MAX);
    let targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: tuf_version,
            expires,
            targets: BTreeMap::from([(
                PATH_MANIFEST_JSON.into(),
                TargetDescriptor {
                    role: TufRole::Targets,
                    pack_kind: PackKind::SchemaPolicy,
                    signer_class: SignerClass::ProjectContent,
                    version: version.to_owned(),
                    generation: tuf_version,
                    sha256: manifest_sha.to_owned(),
                    length: manifest_len,
                },
            )]),
        },
        &[ops_signer],
    )?;
    let targets_bytes = serde_json::to_vec(&targets.signed).map_err(bad_input)?;
    let snapshot = sign_metadata(
        SnapshotMetadata {
            version: tuf_version,
            expires,
            meta: BTreeMap::from([(
                TufRole::Targets,
                SnapshotTargetRef {
                    version: tuf_version,
                    sha256: canonical_sha256(&targets_bytes),
                    length: u64::try_from(targets_bytes.len()).unwrap_or(u64::MAX),
                },
            )]),
        },
        &[ops_signer],
    )?;
    let snap_bytes = serde_json::to_vec(&snapshot.signed).map_err(bad_input)?;
    let timestamp = sign_metadata(
        TimestampMetadata {
            version: tuf_version,
            expires,
            snapshot: SnapshotTargetRef {
                version: tuf_version,
                sha256: canonical_sha256(&snap_bytes),
                length: u64::try_from(snap_bytes.len()).unwrap_or(u64::MAX),
            },
        },
        &[ops_signer],
    )?;
    Ok((
        serde_json::to_vec_pretty(&timestamp).map_err(bad_input)?,
        serde_json::to_vec_pretty(&snapshot).map_err(bad_input)?,
        serde_json::to_vec_pretty(&targets).map_err(bad_input)?,
    ))
}

pub fn load_existing_private_keypair(path: &Path) -> Result<SigningKeypair, AirgapCliError> {
    reject_symlinks_on_existing_prefixes(path).map_err(|e| io_err(path, &e.to_string()))?;
    let meta = fs::symlink_metadata(path).map_err(|e| {
        AirgapCliError::InvalidInput(format!(
            "GRDR-AIRGAP-0003: missing required existing key `{}` ({e}); create the key with `grdr server keys init --ceremony --phase contribute`",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io_err(
            path,
            "signing key must be a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(io_err(
                path,
                "private key permissions must restrict group/other access (0600)",
            ));
        }
    }
    let mut raw = read_bounded_utf8(path, airgap_limits()?.max_key_file_bytes)
        .map_err(|e| io_err(path, &e.to_string()))?;
    let kp = SigningKeypair::from_seed_b64(&raw).map_err(bad_input);
    raw.zeroize();
    kp
}

pub fn load_deployment_signers(
    key_dir: Option<&Path>,
    key_files: &[PathBuf],
    dep_root: &RootMetadata,
) -> Result<Vec<SigningKeypair>, AirgapCliError> {
    let role_def = dep_root
        .roles
        .get(&TufRole::Fleet)
        .or_else(|| dep_root.roles.get(&TufRole::Targets))
        .ok_or_else(|| {
            UpdateError::UnauthorizedRoot(
                "deployment root missing fleet and targets role definitions".into(),
            )
        })?;
    if role_def.threshold == 0 {
        return Err(
            UpdateError::UnauthorizedRoot("deployment role threshold must be >= 1".into()).into(),
        );
    }

    let candidate_paths: Vec<PathBuf> = if !key_files.is_empty() {
        let mut seen_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        for key_path in key_files {
            refuse_shared_key_file_directory(key_path)?;
            if role_def.threshold >= 2 {
                let parent = key_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let canon_dir = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                if !seen_dirs.insert(canon_dir) {
                    return Err(AirgapCliError::InvalidInput(format!(
                        "GRDR-AIRGAP-0003: deployment threshold >= 2 forbids multiple custodian keys in the same directory `{}`",
                        parent.display()
                    )));
                }
            }
        }
        key_files.to_vec()
    } else if let Some(dir) = key_dir {
        if role_def.threshold >= 2 {
            return Err(AirgapCliError::InvalidInput(
                "GRDR-AIRGAP-0003: deployment threshold >= 2 requires separate per-custodian --deployment-key files in distinct directories instead of a shared --deployment-key-dir"
                    .into(),
            ));
        }
        let mut candidates = vec![dir.join("deployment-fleet.key")];
        for idx in 1..=8 {
            candidates.push(dir.join(format!("custodian-{idx}.key")));
        }
        let mut found = Vec::new();
        for path in candidates {
            if path_exists_nofollow(&path).map_err(|e| io_err(&path, &e.to_string()))? {
                refuse_shared_key_file_directory(&path)?;
                found.push(path);
            }
        }
        found
    } else {
        return Err(AirgapCliError::InvalidInput(
            "GRDR-AIRGAP-0003: freshness vouching requires --deployment-key or --deployment-key-dir"
                .into(),
        ));
    };

    let mut signers = Vec::new();
    let mut seen_pubkeys: BTreeSet<[u8; 32]> = BTreeSet::new();
    for path in candidate_paths {
        let kp = load_existing_private_keypair(&path)?;
        if !role_def.key_ids.iter().any(|k| k == kp.key_id()) {
            continue;
        }
        let Ok(pk_info) = dep_root
            .keys
            .get(kp.key_id())
            .ok_or(())
            .and_then(|info| decode_ed25519_pubkey(&info.public_key_b64).map_err(|_| ()))
        else {
            continue;
        };
        if pk_info != kp.public_key_bytes() {
            continue;
        }
        if seen_pubkeys.insert(kp.public_key_bytes()) {
            signers.push(kp);
        }
    }
    if u32::try_from(signers.len()).unwrap_or(u32::MAX) < role_def.threshold {
        return Err(AirgapCliError::InvalidInput(format!(
            "GRDR-AIRGAP-0003: found {} authorized deployment key(s) but threshold requires {}",
            signers.len(),
            role_def.threshold
        )));
    }
    Ok(signers)
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}

fn bad_input(err: impl ToString) -> AirgapCliError {
    AirgapCliError::InvalidInput(err.to_string())
}
