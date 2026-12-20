// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr release tuf build`: the unsigned metadata of a release, from its manifest and the
//! rebuilder's attestation, through the same `grdr-update` types the updater verifies.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::Args;
use grdr_crypto::SigningKeypair;
use grdr_ports::dist::is_valid_sha256_lower_hex;
use grdr_ports::dist_target::is_plain_segment;
use grdr_schema::limits::ReleaseTufLimits;
use grdr_update::mirror::consistent_target_path;
use grdr_update::tuf_types::TUF_SIG_DOMAIN;
use grdr_update::{
    DsseEnvelope, DsseTargetStatement, PackKind, RootMetadata, SignedMetadata, SignerClass,
    SnapshotMetadata, TargetDescriptor, TargetsMetadata, TimestampMetadata, TufRole, TufSignature,
    canonical_sha256, encode_base64,
};
use jiff::{SignedDuration, Timestamp};
use serde::Serialize;

use super::ReleaseTufError;
use super::input::{
    RebuilderAttestation, ReleaseManifest, read_attestation, read_manifest, read_project_root,
};
use super::tree::{PublishedVersions, TARGETS_DIR, TufTree, reference};
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{atomic_write_bytes, ensure_safe_dir_all, read_bounded_regular};

const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Debug, Args)]
pub struct BuildArgs {
    /// `release-manifest.json` of the release.
    #[arg(long)]
    manifest: PathBuf,
    /// The rebuilder's attestation: the assets it rebuilt and the digest of each.
    #[arg(long)]
    reproduced: PathBuf,
    /// The pinned project root, which names the keys and thresholds the metadata is built for.
    #[arg(long)]
    root: PathBuf,
    /// The last published tree, so every version is one higher; none for the first release.
    #[arg(long)]
    previous: Option<PathBuf>,
    /// A directory of the release files: each target is checked against its descriptor and copied
    /// into the tree's `targets/` as a mirror serves it, so the tree can be imported as it is.
    #[arg(long)]
    assets_dir: Option<PathBuf>,
    /// Where to write the tree.
    #[arg(long)]
    out: PathBuf,
}

pub(super) struct BuildInput<'a> {
    pub(super) manifest: &'a ReleaseManifest,
    pub(super) attestation: &'a RebuilderAttestation,
    pub(super) root: &'a RootMetadata,
    pub(super) previous: Option<PublishedVersions>,
    pub(super) limits: &'a ReleaseTufLimits,
    pub(super) payload_type: &'a str,
    pub(super) now: Timestamp,
}

/// An asset the release marks as a target that the rebuilder did not reproduce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SkippedTarget {
    pub(super) name: String,
    pub(super) os: String,
    pub(super) arch: String,
}

pub(super) struct Built {
    pub(super) tree: TufTree,
    pub(super) skipped: Vec<SkippedTarget>,
}

pub(super) fn run(args: &BuildArgs) -> Result<(), ReleaseTufError> {
    let now = Timestamp::now();
    let manifest = read_manifest(&args.manifest)?;
    let attestation = read_attestation(&args.reproduced)?;
    let root = read_project_root(&args.root, now)?.signed;
    let previous = args
        .previous
        .as_deref()
        .map(PublishedVersions::read)
        .transpose()?
        .flatten();
    let limits = &grdr_schema::limits::embedded_limits()
        .map_err(|e| ReleaseTufError::Check(e.to_string()))?
        .release_tuf;
    let dist = grdr_ports::dist::load_embedded_dist_manifest()
        .map_err(|e| ReleaseTufError::Check(e.to_string()))?;
    let built = build_tree(&BuildInput {
        manifest: &manifest,
        attestation: &attestation,
        root: &root,
        previous,
        limits,
        payload_type: &dist.signing.binary_manifest_payload_type,
        now,
    })?;
    built.tree.write(&args.out)?;
    if let Some(assets) = &args.assets_dir {
        stage_assets(&built.tree, assets, &args.out)?;
    }
    print_summary(&built, &args.out);
    Ok(())
}

fn stage_assets(tree: &TufTree, assets_dir: &Path, out: &Path) -> Result<(), ReleaseTufError> {
    let cap = airgap_limits()?.max_artefact_bytes;
    for (path, descriptor) in &tree.binaries.signed.targets {
        let name = path.rsplit('/').next().unwrap_or(path);
        let source = assets_dir.join(name);
        let bytes = read_bounded_regular(&source, cap)
            .map_err(|e| ReleaseTufError::io(&source, &e.to_string()))?;
        if canonical_sha256(&bytes) != descriptor.sha256
            || u64::try_from(bytes.len()).ok() != Some(descriptor.length)
        {
            return Err(ReleaseTufError::Refused(format!(
                "`{name}` is not the file the manifest describes"
            )));
        }
        let dest = consistent_target_path(path, &descriptor.sha256)?
            .split('/')
            .fold(out.join(TARGETS_DIR), |acc, seg| acc.join(seg));
        if let Some(parent) = dest.parent() {
            ensure_safe_dir_all(parent, false)
                .map_err(|e| ReleaseTufError::io(parent, &e.to_string()))?;
        }
        atomic_write_bytes(&dest, &bytes, false)
            .map_err(|e| ReleaseTufError::io(&dest, &e.to_string()))?;
    }
    Ok(())
}

pub(super) fn build_tree(input: &BuildInput<'_>) -> Result<Built, ReleaseTufError> {
    let BuildInput {
        manifest,
        attestation,
        ..
    } = *input;
    if attestation.bundle_version != manifest.bundle_version {
        return Err(ReleaseTufError::Refused(format!(
            "the rebuilder attested release {} but the manifest is for {}",
            attestation.bundle_version, manifest.bundle_version
        )));
    }
    if !is_plain_segment(&manifest.bundle_version) {
        return Err(ReleaseTufError::Refused(format!(
            "bundle_version `{}` is not a plain segment",
            manifest.bundle_version
        )));
    }
    let binaries_version = next_version(input.previous.map(|v| v.binaries), "binaries")?;
    let mut targets = BTreeMap::new();
    let mut skipped = Vec::new();
    for artefact in manifest.artefacts.iter().filter(|a| a.binaries_target) {
        if !attestation.reproduced(&artefact.name, &artefact.sha256) {
            skipped.push(SkippedTarget {
                name: artefact.name.clone(),
                os: artefact.os.clone(),
                arch: artefact.arch.clone(),
            });
            continue;
        }
        if artefact.size_bytes == 0 {
            return Err(ReleaseTufError::Refused(format!(
                "`{}` has size_bytes 0",
                artefact.name
            )));
        }
        if !is_valid_sha256_lower_hex(&artefact.sha256) {
            return Err(ReleaseTufError::Refused(format!(
                "`{}` has an invalid SHA-256 digest",
                artefact.name
            )));
        }
        let path = artefact.target_path(&manifest.bundle_version)?;
        if targets.contains_key(&path) {
            return Err(ReleaseTufError::Refused(format!(
                "duplicate binaries target path `{path}`"
            )));
        }
        targets.insert(
            path,
            TargetDescriptor {
                role: TufRole::Binaries,
                pack_kind: PackKind::Binary,
                signer_class: SignerClass::ProjectBinaries,
                version: manifest.bundle_version.clone(),
                generation: binaries_version,
                sha256: artefact.sha256.clone(),
                length: artefact.size_bytes,
            },
        );
    }
    let envelopes = targets
        .iter()
        .map(|(path, descriptor)| {
            Ok((
                path.clone(),
                unsigned_envelope(input.payload_type, path, descriptor)?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>, ReleaseTufError>>()?;

    let limits = input.limits;
    let expires = |days: u32| expiry(input.now, days);
    let binaries = unsigned(TargetsMetadata {
        role: TufRole::Binaries,
        version: binaries_version,
        expires: expires(limits.binaries_expires_days)?,
        targets,
    });
    let targets_role = unsigned(TargetsMetadata {
        role: TufRole::Targets,
        version: next_version(input.previous.map(|v| v.targets), "targets")?,
        expires: expires(limits.targets_expires_days)?,
        targets: BTreeMap::new(),
    });
    let snapshot_version = next_version(input.previous.map(|v| v.snapshot), "snapshot")?;
    let snapshot = unsigned(SnapshotMetadata {
        version: snapshot_version,
        expires: expires(limits.snapshot_expires_days)?,
        meta: BTreeMap::from([
            (
                TufRole::Targets,
                reference(&targets_role.signed, targets_role.signed.version)?,
            ),
            (
                TufRole::Binaries,
                reference(&binaries.signed, binaries.signed.version)?,
            ),
        ]),
        published_unix_s: Some(input.now.as_second()),
    });
    let timestamp = unsigned(TimestampMetadata {
        version: next_version(input.previous.map(|v| v.timestamp), "timestamp")?,
        expires: expires(limits.timestamp_expires_days)?,
        snapshot: reference(&snapshot.signed, snapshot_version)?,
    });
    let tree = TufTree {
        timestamp,
        snapshot,
        targets: targets_role,
        binaries,
        envelopes,
    };
    check_budgets(&tree, input.root, input.limits)?;
    Ok(Built { tree, skipped })
}

fn unsigned_envelope(
    payload_type: &str,
    target_path: &str,
    descriptor: &TargetDescriptor,
) -> Result<DsseEnvelope, ReleaseTufError> {
    let statement = DsseTargetStatement {
        target_path: target_path.to_owned(),
        sha256: descriptor.sha256.clone(),
        length: descriptor.length,
    };
    let payload = serde_json::to_vec(&statement)
        .map_err(|e| ReleaseTufError::Check(format!("a DSSE statement does not serialise: {e}")))?;
    Ok(DsseEnvelope {
        payload_type: payload_type.to_owned(),
        payload: encode_base64(&payload),
        signatures: Vec::new(),
    })
}

fn unsigned<T>(signed: T) -> SignedMetadata<T> {
    SignedMetadata {
        signed,
        signatures: Vec::new(),
    }
}

fn next_version(published: Option<u64>, role: &'static str) -> Result<u64, ReleaseTufError> {
    published.map_or(Ok(1), |v| {
        v.checked_add(1).ok_or(ReleaseTufError::VersionNotHigher {
            role,
            found: v,
            published: v,
        })
    })
}

pub(super) fn expiry(now: Timestamp, days: u32) -> Result<Timestamp, ReleaseTufError> {
    let seconds = i64::from(days).saturating_mul(SECONDS_PER_DAY);
    now.checked_add(SignedDuration::from_secs(seconds))
        .map_err(|e| {
            ReleaseTufError::Check(format!("an expiry of {days} days is out of range: {e}"))
        })
}

/// Refuses a tree whose files, once each role's threshold of signatures is added, are over budget.
fn check_budgets(
    tree: &TufTree,
    root: &RootMetadata,
    limits: &ReleaseTufLimits,
) -> Result<(), ReleaseTufError> {
    let sample = signature_sample()?;
    let documents = [
        (
            "timestamp.json",
            limits.timestamp_max_bytes,
            projected_len(&tree.timestamp.signed, TufRole::Timestamp, root, &sample)?,
        ),
        (
            "snapshot.json",
            limits.snapshot_max_bytes,
            projected_len(&tree.snapshot.signed, TufRole::Snapshot, root, &sample)?,
        ),
        (
            "targets.json",
            limits.targets_max_bytes,
            projected_len(&tree.targets.signed, TufRole::Targets, root, &sample)?,
        ),
        (
            "binaries.json",
            limits.binaries_max_bytes,
            projected_len(&tree.binaries.signed, TufRole::Binaries, root, &sample)?,
        ),
    ];
    for (file, limit, actual) in documents {
        if actual > limit {
            return Err(ReleaseTufError::Budget {
                file: file.to_owned(),
                actual,
                limit,
            });
        }
    }
    Ok(())
}

fn projected_len<T: Serialize>(
    signed: &T,
    role: TufRole,
    root: &RootMetadata,
    sample: &str,
) -> Result<u64, ReleaseTufError> {
    let key_role = root
        .roles
        .get(&role)
        .ok_or_else(|| ReleaseTufError::Refused(format!("the root names no {role:?} role")))?;
    let wanted = usize::try_from(key_role.threshold).unwrap_or(usize::MAX);
    let signatures: Vec<TufSignature> = key_role
        .key_ids
        .iter()
        .take(wanted)
        .map(|keyid| TufSignature {
            keyid: keyid.clone(),
            sig: sample.to_owned(),
        })
        .collect();
    let bytes = serde_json::to_vec(&SignedMetadata { signed, signatures })
        .map_err(|e| ReleaseTufError::Check(format!("a document does not serialise: {e}")))?;
    Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
}

/// A real signature string, so a projected file is as long as a signed one.
fn signature_sample() -> Result<String, ReleaseTufError> {
    let key = SigningKeypair::generate()
        .map_err(|e| ReleaseTufError::Check(format!("no key for a size estimate: {e}")))?;
    Ok(key.sign_bytes(TUF_SIG_DOMAIN, b""))
}

fn print_summary(built: &Built, out: &Path) {
    println!("### TUF `binaries` targets\n");
    println!(
        "{} target(s) written under `{}`:",
        built.tree.binaries.signed.targets.len(),
        out.display()
    );
    for path in built.tree.binaries.signed.targets.keys() {
        println!("- `{path}`");
    }
    if !built.skipped.is_empty() {
        println!("\nNot self-updatable this release (the rebuilder did not reproduce them):");
        for skipped in &built.skipped {
            println!("- `{}` ({} {})", skipped.name, skipped.os, skipped.arch);
        }
    }
}
