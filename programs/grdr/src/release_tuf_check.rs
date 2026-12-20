// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr release tuf check`: a signed tree is accepted only if the updater would accept it: the
//! chain verifies under the pinned root, every `binaries` target carries its envelope, the files
//! are within budget, and no version goes down.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use clap::Args;
use grdr_ports::dist::{DistManifest, DistSourceRole, is_valid_sha256_lower_hex};
use grdr_ports::dist_target::TargetFile;
use grdr_schema::limits::ReleaseTufLimits;
use grdr_update::mirror::consistent_target_path;
use grdr_update::{
    DsseTargetStatement, PackKind, RootMetadata, SignedMetadata, SignerClass, TargetArtifact,
    TargetDescriptor, TufRole, TufRootKind, UpdateTrust, enforce_root_separation,
    validate_dsse_payload_type_for_pack, verify_dsse_envelope,
};
use jiff::Timestamp;

use super::ReleaseTufError;
use super::input::{
    ManifestArtefact, RebuilderAttestation, ReleaseManifest, check_target_path, read_attestation,
    read_manifest, read_project_root,
};
use super::tree::{
    PublishedVersions, RoleFile, TufTree, check_expiries_within_policy, check_tree_shape,
};
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::read_bounded_regular;

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// The signed tree to check.
    #[arg(long)]
    tree: PathBuf,
    /// The pinned project root the chain must verify under.
    #[arg(long)]
    root: PathBuf,
    /// The last published tree: every version must be higher than the one it carries.
    #[arg(long)]
    previous: Option<PathBuf>,
    /// The release manifest: each target must match its entry, and the URL the distribution's
    /// target template gives it must be the entry's `uri`.
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// The rebuilder's attestation: with the manifest, exactly the reproduced targets are listed.
    #[arg(long, requires = "manifest")]
    reproduced: Option<PathBuf>,
    /// A directory of target files in the consistent-snapshot layout, each verified as the
    /// updater verifies it.
    #[arg(long)]
    targets_dir: Option<PathBuf>,
}

pub(super) struct CheckInput<'a> {
    pub(super) tree: &'a TufTree,
    pub(super) root: &'a SignedMetadata<RootMetadata>,
    pub(super) previous: Option<PublishedVersions>,
    pub(super) manifest: Option<&'a ReleaseManifest>,
    pub(super) attestation: Option<&'a RebuilderAttestation>,
    pub(super) targets_dir: Option<&'a Path>,
    pub(super) limits: &'a ReleaseTufLimits,
    pub(super) dist: &'a DistManifest,
    pub(super) namespace: &'a str,
    pub(super) now: Timestamp,
}

pub(super) fn run(args: &CheckArgs) -> Result<(), ReleaseTufError> {
    let now = Timestamp::now();
    let tree = TufTree::read(&args.tree)?;
    let root = read_project_root(&args.root, now)?;
    let manifest = args.manifest.as_deref().map(read_manifest).transpose()?;
    let attestation = args
        .reproduced
        .as_deref()
        .map(read_attestation)
        .transpose()?;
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
    let brand =
        grdr_schema::brand::embedded().map_err(|e| ReleaseTufError::Check(e.to_string()))?;
    check_files_on_disk(&args.tree, &tree)?;
    check_tree(&CheckInput {
        tree: &tree,
        root: &root,
        previous,
        manifest: manifest.as_ref(),
        attestation: attestation.as_ref(),
        targets_dir: args.targets_dir.as_deref(),
        limits,
        dist: &dist,
        namespace: &brand.identity.namespace,
        now,
    })?;
    println!(
        "checked {} binaries target(s): the chain verifies under the pinned root",
        tree.binaries.signed.targets.len()
    );
    Ok(())
}

pub(super) fn check_tree(input: &CheckInput<'_>) -> Result<(), ReleaseTufError> {
    let tree = input.tree;
    check_tree_shape(tree)?;
    check_budgets(tree, input.limits)?;
    check_expiries_within_policy(tree, input.limits, input.now)?;
    let mut trust = UpdateTrust::new(input.root.clone(), input.now)?;
    trust.verify_project_chain(
        &tree.timestamp,
        &tree.snapshot,
        &tree.targets,
        Some(&tree.binaries),
        None,
        input.now,
    )?;
    check_versions_rise(tree, input.previous)?;
    check_envelopes(tree, &trust, input.dist)?;
    if let Some(manifest) = input.manifest {
        check_against_manifest(input, manifest)?;
    }
    if let Some(dir) = input.targets_dir {
        check_target_files(&mut trust, tree, dir, input.now)?;
    }
    Ok(())
}

/// The files on disk are exactly the files the metadata implies, so the immutable copies a
/// client reads agree with the documents the chain was verified on.
pub(super) fn check_files_on_disk(dir: &Path, tree: &TufTree) -> Result<(), ReleaseTufError> {
    let cap = airgap_limits()?.max_meta_json_bytes;
    for file in tree.files()? {
        let path = file
            .path
            .split('/')
            .fold(dir.to_path_buf(), |acc, seg| acc.join(seg));
        let on_disk = read_bounded_regular(&path, cap)
            .map_err(|e| ReleaseTufError::io(&path, &e.to_string()))?;
        if on_disk != file.bytes {
            return Err(ReleaseTufError::Check(format!(
                "`{}` differs from the document it should copy",
                file.path
            )));
        }
    }
    Ok(())
}

pub(super) fn check_budgets(
    tree: &TufTree,
    limits: &ReleaseTufLimits,
) -> Result<(), ReleaseTufError> {
    for file in tree.files()? {
        let Some(role) = file.role else {
            continue;
        };
        let limit = match role {
            RoleFile::Timestamp => limits.timestamp_max_bytes,
            RoleFile::Snapshot => limits.snapshot_max_bytes,
            RoleFile::Targets => limits.targets_max_bytes,
            RoleFile::Binaries => limits.binaries_max_bytes,
        };
        let actual = u64::try_from(file.bytes.len()).unwrap_or(u64::MAX);
        if actual > limit {
            return Err(ReleaseTufError::Budget {
                file: file.path,
                actual,
                limit,
            });
        }
    }
    Ok(())
}

pub(super) fn check_versions_rise(
    tree: &TufTree,
    previous: Option<PublishedVersions>,
) -> Result<(), ReleaseTufError> {
    for (role, found, published) in [
        (
            "timestamp",
            tree.timestamp.signed.version,
            previous.map(|p| p.timestamp),
        ),
        (
            "snapshot",
            tree.snapshot.signed.version,
            previous.map(|p| p.snapshot),
        ),
        (
            "targets",
            tree.targets.signed.version,
            previous.map(|p| p.targets),
        ),
        (
            "binaries",
            tree.binaries.signed.version,
            previous.map(|p| p.binaries),
        ),
    ] {
        if found < 1 || found == u64::MAX {
            return Err(ReleaseTufError::Refused(format!(
                "{role} version {found} must be in 1..{}",
                u64::MAX
            )));
        }
        if let Some(published) = published
            && (published == u64::MAX || found <= published)
        {
            return Err(ReleaseTufError::VersionNotHigher {
                role,
                found,
                published,
            });
        }
    }
    Ok(())
}

/// Checks every `binaries` target descriptor and its unsigned or signed DSSE envelope payload
/// before signing or verification.
pub(super) fn check_target_envelopes(
    tree: &TufTree,
    expected_payload_type: &str,
) -> Result<(), ReleaseTufError> {
    let targets = &tree.binaries.signed.targets;
    if tree.envelopes.len() != targets.len() {
        return Err(ReleaseTufError::Check(format!(
            "tree holds {} envelope(s) for {} binaries target(s)",
            tree.envelopes.len(),
            targets.len()
        )));
    }
    for env_path in tree.envelopes.keys() {
        if !targets.contains_key(env_path) {
            return Err(ReleaseTufError::Check(format!(
                "envelope `{env_path}` has no matching binaries target"
            )));
        }
    }
    for (path, descriptor) in targets {
        enforce_root_separation(TufRootKind::Project, TufRole::Binaries, descriptor)?;
        if descriptor.role != TufRole::Binaries
            || descriptor.pack_kind != PackKind::Binary
            || descriptor.signer_class != SignerClass::ProjectBinaries
        {
            return Err(ReleaseTufError::Check(format!(
                "`{path}` is not a project binary target"
            )));
        }
        if descriptor.generation != tree.binaries.signed.version {
            return Err(ReleaseTufError::Check(format!(
                "`{path}` has generation {}, expected binaries version {}",
                descriptor.generation, tree.binaries.signed.version
            )));
        }
        let _ = check_target_path(path, &descriptor.version)?;
        if !is_valid_sha256_lower_hex(&descriptor.sha256) || descriptor.length == 0 {
            return Err(ReleaseTufError::Check(format!(
                "`{path}` has an invalid digest or zero length"
            )));
        }
        let envelope = tree
            .envelopes
            .get(path)
            .ok_or_else(|| ReleaseTufError::Check(format!("`{path}` has no DSSE envelope")))?;
        if envelope.payload_type != expected_payload_type {
            return Err(ReleaseTufError::Check(format!(
                "the envelope of `{path}` has the payload type `{}`",
                envelope.payload_type
            )));
        }
        validate_dsse_payload_type_for_pack(&envelope.payload_type, PackKind::Binary)?;
        let payload = envelope.decode_payload()?;
        check_target_statement(path, descriptor, &payload)?;
    }
    Ok(())
}

fn check_target_statement(
    path: &str,
    descriptor: &TargetDescriptor,
    payload: &[u8],
) -> Result<(), ReleaseTufError> {
    let statement: DsseTargetStatement = serde_json::from_slice(payload).map_err(|e| {
        ReleaseTufError::Check(format!(
            "the envelope of `{path}` holds no target statement: {e}"
        ))
    })?;
    if statement.target_path != *path
        || statement.sha256 != descriptor.sha256
        || statement.length != descriptor.length
    {
        return Err(ReleaseTufError::Check(format!(
            "the envelope of `{path}` states another target"
        )));
    }
    Ok(())
}

fn check_envelopes(
    tree: &TufTree,
    trust: &UpdateTrust,
    dist: &DistManifest,
) -> Result<(), ReleaseTufError> {
    check_target_envelopes(tree, &dist.signing.binary_manifest_payload_type)?;
    let (keys, threshold) = trust.project_binaries_role_keys()?;
    for (path, descriptor) in &tree.binaries.signed.targets {
        let envelope = tree
            .envelopes
            .get(path)
            .ok_or_else(|| ReleaseTufError::Check(format!("`{path}` has no DSSE envelope")))?;
        let payload = verify_dsse_envelope(envelope, &keys, threshold)?;
        check_target_statement(path, descriptor, &payload)?;
    }
    Ok(())
}

fn check_against_manifest(
    input: &CheckInput<'_>,
    manifest: &ReleaseManifest,
) -> Result<(), ReleaseTufError> {
    if let Some(attestation) = input.attestation
        && attestation.bundle_version != manifest.bundle_version
    {
        return Err(ReleaseTufError::Check(format!(
            "the rebuilder attested release {} but the manifest is for {}",
            attestation.bundle_version, manifest.bundle_version
        )));
    }
    let targets = &input.tree.binaries.signed.targets;
    let mut listed: BTreeSet<&String> = BTreeSet::new();
    for artefact in manifest.artefacts.iter().filter(|a| a.binaries_target) {
        let path = artefact.target_path(&manifest.bundle_version)?;
        let Some((key, descriptor)) = targets.get_key_value(&path) else {
            continue;
        };
        listed.insert(key);
        if descriptor.sha256 != artefact.sha256
            || descriptor.length != artefact.size_bytes
            || descriptor.version != manifest.bundle_version
        {
            return Err(ReleaseTufError::Check(format!(
                "`{path}` differs from its entry in the release manifest"
            )));
        }
        check_url(input, manifest, artefact)?;
        if let Some(attestation) = input.attestation
            && !attestation.reproduced(&artefact.name, &artefact.sha256)
        {
            return Err(ReleaseTufError::Check(format!(
                "`{path}` is listed but the rebuilder did not reproduce it"
            )));
        }
    }
    if let Some(stray) = targets.keys().find(|path| !listed.contains(path)) {
        return Err(ReleaseTufError::Check(format!(
            "`{stray}` is listed but is not a binaries target of the release manifest"
        )));
    }
    if let Some(attestation) = input.attestation {
        for artefact in manifest.artefacts.iter().filter(|a| a.binaries_target) {
            let path = artefact.target_path(&manifest.bundle_version)?;
            if attestation.reproduced(&artefact.name, &artefact.sha256)
                && !targets.contains_key(&path)
            {
                return Err(ReleaseTufError::Check(format!(
                    "`{path}` was reproduced and is a target but is not listed"
                )));
            }
        }
    }
    Ok(())
}

fn check_url(
    input: &CheckInput<'_>,
    manifest: &ReleaseManifest,
    artefact: &ManifestArtefact,
) -> Result<(), ReleaseTufError> {
    let component = artefact.component.as_deref().unwrap_or_default();
    let target = TargetFile {
        namespace: input.namespace,
        version: &manifest.bundle_version,
        os: &artefact.os,
        arch: &artefact.arch,
        component,
        sha256: &artefact.sha256,
        file: &artefact.name,
    };
    let urls = input
        .dist
        .updates
        .sources
        .iter()
        .filter(|source| source.role == DistSourceRole::Targets)
        .map(|source| source.target_url(&target))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ReleaseTufError::Check(e.to_string()))?;
    if urls.iter().flatten().all(|url| *url != artefact.uri) {
        return Err(ReleaseTufError::Check(format!(
            "no `targets` update source of the distribution serves `{}` at `{}`",
            artefact.name, artefact.uri
        )));
    }
    Ok(())
}

fn check_target_files(
    trust: &mut UpdateTrust,
    tree: &TufTree,
    dir: &Path,
    now: Timestamp,
) -> Result<(), ReleaseTufError> {
    let cap = airgap_limits()?.max_artefact_bytes;
    for (path, descriptor) in &tree.binaries.signed.targets {
        let file = dir.join(consistent_target_path(path, &descriptor.sha256)?);
        let bytes = read_bounded_regular(&file, cap)
            .map_err(|e| ReleaseTufError::io(&file, &e.to_string()))?;
        trust.verify_target_artifact(
            TufRootKind::Project,
            &tree.snapshot,
            &tree.binaries,
            None,
            &TargetArtifact {
                path,
                bytes: &bytes,
                dsse: tree.envelopes.get(path),
            },
            now,
        )?;
    }
    Ok(())
}
