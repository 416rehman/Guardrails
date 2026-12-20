// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The bundle's TUF chain against the ceremony root. The project root holds `targets` 2 of 2
//! across the release-signer and rebuilder environments, so `targets` is signed like the
//! manifest: staged, then signed once per custodian in its own environment (`sign-targets`).
//! Snapshot and timestamp are signed at assembly by the keys the root names for them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;

use grdr_crypto::{SigningKeypair, constant_time_eq};
use grdr_update::tuf_types::verify_role_signatures;
use grdr_update::{
    AirgapBundleManifest, PackKind, RootMetadata, SignedMetadata, SignerClass, TargetDescriptor,
    TargetsMetadata, TufRole, UpdateError, canonical_sha256, sign_metadata,
};
use jiff::Timestamp;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_sign::refuse_shared_key_file_directory;
use crate::airgap::airgap_bundle_tuf::load_existing_private_keypair;
use crate::airgap::airgap_custody::{CustodyArgs, KeyHolder, RootAccess};
use crate::airgap_bundle::PATH_MANIFEST_JSON;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{atomic_write_bytes, read_bounded_regular};

#[derive(Debug, Clone, Args)]
pub struct SignTargetsArgs {
    /// The staged targets produced by `grdr airgap build` without `--project-root`.
    #[arg(long)]
    pub targets: PathBuf,
    /// The staged manifest the targets list.
    #[arg(long)]
    pub manifest: PathBuf,
    /// SHA-256 of the staged manifest, confirmed out of band (printed by the staging run).
    #[arg(long)]
    pub expected_manifest_sha256: String,
    /// This custodian's `targets` private key file (`release-signer-targets.key` or
    /// `rebuilder-targets.key`), or its custody file with `--keys-config`.
    #[arg(long)]
    pub key: PathBuf,
    #[command(flatten)]
    pub custody: CustodyArgs,
    #[arg(long)]
    pub out: PathBuf,
}

/// The snapshot and timestamp keys given to an assembly, each checked against the root.
pub struct OnlineSigners {
    pub snapshot: Vec<SigningKeypair>,
    pub timestamp: Vec<SigningKeypair>,
}

/// The `targets` metadata of a bundle: exactly its manifest. Staging, `sign-targets` and
/// assembly all derive it from the same inputs, so every signer signs the same bytes.
pub fn airgap_targets(
    bundle_version: &str,
    tuf_version: u64,
    manifest_bytes: &[u8],
    expires: Timestamp,
) -> Result<TargetsMetadata, AirgapCliError> {
    if tuf_version < 1 {
        return Err(AirgapCliError::InvalidInput(
            "tuf_version must be >= 1".into(),
        ));
    }
    Ok(TargetsMetadata {
        role: TufRole::Targets,
        version: tuf_version,
        expires,
        targets: BTreeMap::from([(
            PATH_MANIFEST_JSON.into(),
            TargetDescriptor {
                role: TufRole::Targets,
                pack_kind: PackKind::SchemaPolicy,
                signer_class: SignerClass::ProjectContent,
                version: bundle_version.to_owned(),
                generation: tuf_version,
                sha256: canonical_sha256(manifest_bytes),
                length: u64::try_from(manifest_bytes.len()).unwrap_or(u64::MAX),
            },
        )]),
    })
}

/// Signs staged `targets` with one custodian's targets key, held the way `holder` says. The file
/// must list exactly the staged manifest, whose digest must equal `expected_sha256`; writes a
/// single-signature document.
pub fn sign_targets_file(
    targets: &Path,
    manifest: &Path,
    expected_sha256: &str,
    key_path: &Path,
    holder: &KeyHolder,
    out: &Path,
) -> Result<String, AirgapCliError> {
    holder.refuse_shared_directory(key_path)?;
    let max = airgap_limits()?.max_meta_json_bytes;
    let manifest_bytes =
        read_bounded_regular(manifest, max).map_err(|e| io_err(manifest, &e.to_string()))?;
    let sha256 = canonical_sha256(&manifest_bytes);
    if !constant_time_eq(sha256.as_bytes(), expected_sha256.as_bytes()) {
        return Err(UpdateError::MixAndMatchDetected(format!(
            "manifest sha256 {sha256} is not the expected {expected_sha256}; refusing to sign"
        ))
        .into());
    }
    let parsed: AirgapBundleManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
        UpdateError::MalformedMetadata(format!(
            "`{}` is not a bundle manifest: {e}",
            manifest.display()
        ))
    })?;
    let staged: TargetsMetadata = read_json(targets, max)?;
    let expected = airgap_targets(
        &parsed.bundle_version,
        staged.version,
        &manifest_bytes,
        staged.expires,
    )?;
    if staged != expected {
        return Err(UpdateError::MixAndMatchDetected(format!(
            "`{}` lists more or other than the staged manifest; refusing to sign",
            targets.display()
        ))
        .into());
    }
    let key = holder.load_existing(key_path, None)?.keypair;
    let signed = sign_metadata(staged, &[&key])?;
    let encoded = serde_json::to_vec_pretty(&signed).map_err(bad_input)?;
    atomic_write_bytes(out, &encoded, false).map_err(|e| io_err(out, &e.to_string()))?;
    Ok(key.key_id().to_owned())
}

pub fn handle_sign_targets_args(args: &SignTargetsArgs) -> Result<ExitCode, AirgapCliError> {
    let key_id = sign_targets_file(
        &args.targets,
        &args.manifest,
        &args.expected_manifest_sha256,
        &args.key,
        &args.custody.holder(RootAccess::ExistingOnly)?,
        &args.out,
    )?;
    println!(
        "Signed targets for manifest sha256={} with key {key_id} -> {}",
        args.expected_manifest_sha256,
        args.out.display()
    );
    Ok(ExitCode::SUCCESS)
}

/// Merges the custodians' `targets` signatures over `expected` and refuses unless the root's
/// `targets` threshold is met.
pub fn merge_targets_signatures(
    expected: &TargetsMetadata,
    files: &[PathBuf],
    root: &RootMetadata,
) -> Result<SignedMetadata<TargetsMetadata>, AirgapCliError> {
    let max = airgap_limits()?.max_meta_json_bytes;
    let mut merged = SignedMetadata {
        signed: expected.clone(),
        signatures: Vec::new(),
    };
    for path in files {
        let signed: SignedMetadata<TargetsMetadata> = read_json(path, max)?;
        if signed.signed != *expected {
            return Err(UpdateError::MixAndMatchDetected(format!(
                "`{}` signs other targets than the bundle being built",
                path.display()
            ))
            .into());
        }
        for signature in signed.signatures {
            if !merged.signatures.iter().any(|s| s.keyid == signature.keyid) {
                merged.signatures.push(signature);
            }
        }
    }
    verify_role_signatures(root, TufRole::Targets, &merged)?;
    Ok(merged)
}

/// Loads the snapshot and timestamp keys. Each must be named by the root for at least one of the
/// two roles, and each role must reach its threshold.
pub fn load_online_signers(
    paths: &[PathBuf],
    root: &RootMetadata,
) -> Result<OnlineSigners, AirgapCliError> {
    let listed = |role: TufRole, key: &SigningKeypair| {
        root.roles
            .get(&role)
            .is_some_and(|def| def.key_ids.iter().any(|k| k == key.key_id()))
    };
    let mut signers = OnlineSigners {
        snapshot: Vec::new(),
        timestamp: Vec::new(),
    };
    for path in paths {
        refuse_shared_key_file_directory(path)?;
        let key = load_existing_private_keypair(path)?;
        let (snapshot, timestamp) = (
            listed(TufRole::Snapshot, &key),
            listed(TufRole::Timestamp, &key),
        );
        if !snapshot && !timestamp {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "`{}` is neither a snapshot nor a timestamp key of the ceremony root",
                path.display()
            ))
            .into());
        }
        if snapshot {
            signers.snapshot.push(load_existing_private_keypair(path)?);
        }
        if timestamp {
            signers.timestamp.push(key);
        }
    }
    for (role, count) in [
        (TufRole::Snapshot, signers.snapshot.len()),
        (TufRole::Timestamp, signers.timestamp.len()),
    ] {
        let threshold = root.roles.get(&role).map_or(u32::MAX, |def| def.threshold);
        if u32::try_from(count).unwrap_or(0) < threshold {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "--tuf-key gives {count} {role:?} key(s); the ceremony root needs {threshold}"
            ))
            .into());
        }
    }
    Ok(signers)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path, max: u64) -> Result<T, AirgapCliError> {
    let raw = read_bounded_regular(path, max).map_err(|e| io_err(path, &e.to_string()))?;
    serde_json::from_slice(&raw).map_err(|e| {
        UpdateError::MalformedMetadata(format!("invalid `{}`: {e}", path.display())).into()
    })
}

fn bad_input(err: impl std::fmt::Display) -> AirgapCliError {
    AirgapCliError::InvalidInput(err.to_string())
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
        denied: false,
    }
}
