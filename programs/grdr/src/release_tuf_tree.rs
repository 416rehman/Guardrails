// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The metadata tree a release publishes, in the layout `grdr server mirror sync` and the TUF
//! client read: `tuf/` for the roles (each with an immutable copy named after its digest) and
//! `targets/` for the DSSE envelope of every `binaries` target.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use grdr_ports::dist::is_valid_sha256_lower_hex;
use grdr_schema::limits::ReleaseTufLimits;
use grdr_update::mirror::consistent_target_path;
use grdr_update::tuf_types::canonical_json;
use grdr_update::{
    DsseEnvelope, SignedMetadata, SnapshotMetadata, SnapshotTargetRef, TargetsMetadata,
    TimestampMetadata, TufRole, canonical_sha256, validate_staged_rel_path,
};
use jiff::Timestamp;
use serde::Serialize;

use super::ReleaseTufError;
use super::build::expiry;
use super::input::{read_json, target_leaf_name};
use crate::fs_safe::{atomic_write_bytes, ensure_safe_dir_all, is_regular_file_nofollow};

pub(super) const METADATA_DIR: &str = "tuf";
pub(super) const TARGETS_DIR: &str = "targets";
const ENVELOPE_SUFFIX: &str = ".dsse.json";

/// The order a release is published in: each stage is readable at the origin before the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishStage {
    Targets,
    Delegated,
    Snapshot,
    Timestamp,
}

/// One role of the chain and the file name its metadata is published under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RoleFile {
    Timestamp,
    Snapshot,
    Targets,
    Binaries,
}

/// The four metadata documents of a release and the DSSE envelope of each `binaries` target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TufTree {
    pub(super) timestamp: SignedMetadata<TimestampMetadata>,
    pub(super) snapshot: SignedMetadata<SnapshotMetadata>,
    pub(super) targets: SignedMetadata<TargetsMetadata>,
    pub(super) binaries: SignedMetadata<TargetsMetadata>,
    pub(super) envelopes: BTreeMap<String, DsseEnvelope>,
}

/// A file of the tree: where it goes, what it holds and which stage publishes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TreeFile {
    pub(super) path: String,
    pub(super) bytes: Vec<u8>,
    pub(super) stage: PublishStage,
    /// The role a metadata file belongs to; `None` for a target envelope.
    pub(super) role: Option<RoleFile>,
}

/// The versions the last published tree carries, so the next one can only be higher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PublishedVersions {
    pub(super) timestamp: u64,
    pub(super) snapshot: u64,
    pub(super) targets: u64,
    pub(super) binaries: u64,
}

impl RoleFile {
    pub(super) const ALL: [Self; 4] = [
        Self::Binaries,
        Self::Targets,
        Self::Snapshot,
        Self::Timestamp,
    ];

    pub(super) fn base_name(self) -> &'static str {
        match self {
            Self::Timestamp => "timestamp.json",
            Self::Snapshot => "snapshot.json",
            Self::Targets => "targets.json",
            Self::Binaries => "binaries.json",
        }
    }

    pub(super) fn path(self) -> String {
        format!("{METADATA_DIR}/{}", self.base_name())
    }

    fn stage(self) -> PublishStage {
        match self {
            Self::Binaries | Self::Targets => PublishStage::Delegated,
            Self::Snapshot => PublishStage::Snapshot,
            Self::Timestamp => PublishStage::Timestamp,
        }
    }
}

impl TufTree {
    pub(super) fn read(dir: &Path) -> Result<Self, ReleaseTufError> {
        let binaries: SignedMetadata<TargetsMetadata> = read_role(dir, RoleFile::Binaries)?;
        let mut envelopes = BTreeMap::new();
        for target_path in binaries.signed.targets.keys() {
            validate_staged_rel_path(target_path)?;
            let path = dir.join(envelope_path(target_path));
            envelopes.insert(target_path.clone(), read_json(&path)?);
        }
        Ok(Self {
            timestamp: read_role(dir, RoleFile::Timestamp)?,
            snapshot: read_role(dir, RoleFile::Snapshot)?,
            targets: read_role(dir, RoleFile::Targets)?,
            binaries,
            envelopes,
        })
    }

    /// Every file of the tree: each role under its own name and, but for the timestamp, under the
    /// immutable name a client reads in consistent-snapshot mode.
    pub(super) fn files(&self) -> Result<Vec<TreeFile>, ReleaseTufError> {
        let mut files = Vec::new();
        for role in RoleFile::ALL {
            let (bytes, payload) = match role {
                RoleFile::Timestamp => (render(&self.timestamp)?, None),
                RoleFile::Snapshot => (
                    render(&self.snapshot)?,
                    Some(canonical_json(&self.snapshot.signed)?),
                ),
                RoleFile::Targets => (
                    render(&self.targets)?,
                    Some(canonical_json(&self.targets.signed)?),
                ),
                RoleFile::Binaries => (
                    render(&self.binaries)?,
                    Some(canonical_json(&self.binaries.signed)?),
                ),
            };
            if let Some(payload) = payload {
                let name = consistent_target_path(role.base_name(), &canonical_sha256(&payload))?;
                files.push(TreeFile {
                    path: format!("{METADATA_DIR}/{name}"),
                    bytes: bytes.clone(),
                    stage: role.stage(),
                    role: Some(role),
                });
            }
            files.push(TreeFile {
                path: role.path(),
                bytes,
                stage: role.stage(),
                role: Some(role),
            });
        }
        for (target_path, envelope) in &self.envelopes {
            let bytes = render(envelope)?;
            if let Some(descriptor) = self.binaries.signed.targets.get(target_path) {
                let consistent = consistent_target_path(target_path, &descriptor.sha256)?;
                files.push(TreeFile {
                    path: format!("{TARGETS_DIR}/{consistent}{ENVELOPE_SUFFIX}"),
                    bytes: bytes.clone(),
                    stage: PublishStage::Targets,
                    role: None,
                });
            }
            files.push(TreeFile {
                path: envelope_path(target_path),
                bytes,
                stage: PublishStage::Targets,
                role: None,
            });
        }
        files.sort_by(|a, b| a.stage.cmp(&b.stage).then_with(|| a.path.cmp(&b.path)));
        Ok(files)
    }

    pub(super) fn write(&self, dir: &Path) -> Result<(), ReleaseTufError> {
        for file in self.files()? {
            let dest: PathBuf = file
                .path
                .split('/')
                .fold(dir.to_path_buf(), |acc, seg| acc.join(seg));
            if let Some(parent) = dest.parent() {
                ensure_safe_dir_all(parent, false)
                    .map_err(|e| ReleaseTufError::io(parent, &e.to_string()))?;
            }
            atomic_write_bytes(&dest, &file.bytes, false)
                .map_err(|e| ReleaseTufError::io(&dest, &e.to_string()))?;
        }
        Ok(())
    }

    /// Each document is the one the document above it commits to: the snapshot to the targets
    /// and `binaries` documents, the timestamp to the snapshot.
    pub(super) fn check_links(&self) -> Result<(), ReleaseTufError> {
        let linked = [
            (
                TufRole::Targets,
                reference(&self.targets.signed, self.targets.signed.version)?,
            ),
            (
                TufRole::Binaries,
                reference(&self.binaries.signed, self.binaries.signed.version)?,
            ),
        ];
        for (role, expected) in linked {
            if self.snapshot.signed.meta.get(&role) != Some(&expected) {
                return Err(ReleaseTufError::Check(format!(
                    "the snapshot does not commit to this {role:?} document"
                )));
            }
        }
        let snapshot = reference(&self.snapshot.signed, self.snapshot.signed.version)?;
        if self.timestamp.signed.snapshot != snapshot {
            return Err(ReleaseTufError::Check(
                "the timestamp does not commit to this snapshot".into(),
            ));
        }
        Ok(())
    }

    /// The files of each stage, in publication order; a stage with no file is left out.
    pub(super) fn stages(&self) -> Result<Vec<(PublishStage, Vec<String>)>, ReleaseTufError> {
        let mut stages: Vec<(PublishStage, Vec<String>)> = Vec::new();
        for file in self.files()? {
            match stages.last_mut() {
                Some((stage, paths)) if *stage == file.stage => paths.push(file.path),
                _ => stages.push((file.stage, vec![file.path])),
            }
        }
        Ok(stages)
    }
}

impl PublishedVersions {
    /// The versions in a published tree, or `None` only when all four role files are absent.
    pub(super) fn read(dir: &Path) -> Result<Option<Self>, ReleaseTufError> {
        let mut missing = Vec::new();
        for role in RoleFile::ALL {
            let path = dir.join(role.path());
            if !is_regular_file_nofollow(&path)
                .map_err(|e| ReleaseTufError::io(&path, &e.to_string()))?
            {
                missing.push(role.base_name());
            }
        }
        if missing.len() == RoleFile::ALL.len() {
            return Ok(None);
        }
        if !missing.is_empty() {
            return Err(ReleaseTufError::Check(format!(
                "published tree `{}` is partial; missing {}",
                dir.display(),
                missing.join(", ")
            )));
        }
        let version = |role: RoleFile| -> Result<u64, ReleaseTufError> {
            Ok(match role {
                RoleFile::Timestamp => read_role::<TimestampMetadata>(dir, role)?.signed.version,
                RoleFile::Snapshot => read_role::<SnapshotMetadata>(dir, role)?.signed.version,
                RoleFile::Targets | RoleFile::Binaries => {
                    read_role::<TargetsMetadata>(dir, role)?.signed.version
                }
            })
        };
        Ok(Some(Self {
            timestamp: version(RoleFile::Timestamp)?,
            snapshot: version(RoleFile::Snapshot)?,
            targets: version(RoleFile::Targets)?,
            binaries: version(RoleFile::Binaries)?,
        }))
    }
}

pub(super) fn envelope_path(target_path: &str) -> String {
    format!("{TARGETS_DIR}/{target_path}{ENVELOPE_SUFFIX}")
}

/// Checks role labels, empty top-level targets, usable versions and envelope count before signing
/// or verification.
pub(super) fn check_tree_shape(tree: &TufTree) -> Result<(), ReleaseTufError> {
    if tree.targets.signed.role != TufRole::Targets {
        return Err(ReleaseTufError::Refused(format!(
            "targets metadata declares wrong role {:?}",
            tree.targets.signed.role
        )));
    }
    if !tree.targets.signed.targets.is_empty() {
        return Err(ReleaseTufError::Refused(
            "top-level targets metadata must not list targets directly".into(),
        ));
    }
    if tree.binaries.signed.role != TufRole::Binaries {
        return Err(ReleaseTufError::Refused(format!(
            "binaries metadata declares wrong role {:?}",
            tree.binaries.signed.role
        )));
    }
    for (role, version) in [
        ("timestamp", tree.timestamp.signed.version),
        ("snapshot", tree.snapshot.signed.version),
        ("targets", tree.targets.signed.version),
        ("binaries", tree.binaries.signed.version),
    ] {
        if version < 1 || version == u64::MAX {
            return Err(ReleaseTufError::Refused(format!(
                "{role} version {version} must be in 1..{}",
                u64::MAX
            )));
        }
    }
    if tree.envelopes.len() != tree.binaries.signed.targets.len() {
        return Err(ReleaseTufError::Refused(format!(
            "tree holds {} envelope(s) for {} binaries target(s)",
            tree.envelopes.len(),
            tree.binaries.signed.targets.len()
        )));
    }
    Ok(())
}

pub(super) fn check_expiries_within_policy(
    tree: &TufTree,
    limits: &ReleaseTufLimits,
    now: Timestamp,
) -> Result<(), ReleaseTufError> {
    for (role, expires, days) in [
        (
            "binaries",
            tree.binaries.signed.expires,
            limits.binaries_expires_days,
        ),
        (
            "targets",
            tree.targets.signed.expires,
            limits.targets_expires_days,
        ),
        (
            "snapshot",
            tree.snapshot.signed.expires,
            limits.snapshot_expires_days,
        ),
        (
            "timestamp",
            tree.timestamp.signed.expires,
            limits.timestamp_expires_days,
        ),
    ] {
        if expires <= now || expires > expiry(now, days)? {
            return Err(ReleaseTufError::Refused(format!(
                "the {role} document expires at {expires}, outside the {days} days its limit allows from now"
            )));
        }
    }
    Ok(())
}

/// What a snapshot or timestamp records about a document: its version, digest and size.
pub(super) fn reference<T: Serialize>(
    payload: &T,
    version: u64,
) -> Result<SnapshotTargetRef, ReleaseTufError> {
    let bytes = canonical_json(payload)?;
    Ok(SnapshotTargetRef {
        version,
        sha256: canonical_sha256(&bytes),
        length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
    })
}

fn read_role<T: serde::de::DeserializeOwned>(
    dir: &Path,
    role: RoleFile,
) -> Result<SignedMetadata<T>, ReleaseTufError> {
    read_json(&dir.join(role.path()))
}

fn render<T: Serialize>(value: &T) -> Result<Vec<u8>, ReleaseTufError> {
    serde_json::to_vec(value)
        .map_err(|e| ReleaseTufError::Check(format!("a document does not serialise: {e}")))
}

/// `<sha256>  <asset name>` for each target of the tree, the format `sha256sum --check` reads.
pub(super) fn run_targets(tree_dir: &Path) -> Result<(), ReleaseTufError> {
    let tree = TufTree::read(tree_dir)?;
    for (target_path, descriptor) in &tree.binaries.signed.targets {
        let name = target_leaf_name(target_path)?;
        if !is_valid_sha256_lower_hex(&descriptor.sha256) {
            return Err(ReleaseTufError::Check(format!(
                "`{target_path}` has an invalid SHA-256 digest"
            )));
        }
        println!("{}  {name}", descriptor.sha256);
    }
    Ok(())
}

/// The publication stages of a tree as JSON: `[{"stage":"targets","paths":[...]}, ...]`.
pub(super) fn run_plan(tree_dir: &Path) -> Result<(), ReleaseTufError> {
    #[derive(Serialize)]
    struct Stage {
        stage: PublishStage,
        paths: Vec<String>,
    }
    let stages: Vec<Stage> = TufTree::read(tree_dir)?
        .stages()?
        .into_iter()
        .map(|(stage, paths)| Stage { stage, paths })
        .collect();
    let json = serde_json::to_string(&stages)
        .map_err(|e| ReleaseTufError::Check(format!("the plan does not serialise: {e}")))?;
    println!("{json}");
    Ok(())
}
