// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr release tuf sign`: one custodian key adds its signature to one role of a built tree, and
//! signs a `binaries` target only when its own check approved that file.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use clap::Args;
use grdr_crypto::SigningKeypair;
use grdr_ports::dist::is_valid_sha256_lower_hex;
use grdr_ports::dist_target::is_plain_segment;
use grdr_schema::limits::ReleaseTufLimits;
use grdr_update::{
    RootMetadata, TufRole, TufRootKind, countersign_dsse_envelope, countersign_metadata,
    decode_ed25519_pubkey, enforce_root_separation,
};
use jiff::Timestamp;
use zeroize::Zeroizing;

use super::build::expiry;
use super::check::{check_budgets, check_target_envelopes, check_versions_rise};
use super::input::{check_target_path, read_attestation, read_project_root};
use super::tree::{PublishedVersions, TufTree, check_tree_shape};
use super::{ReleaseTufError, SignedRole};
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::read_bounded_utf8;

#[derive(Debug, Args)]
pub struct SignArgs {
    /// The tree to sign in place.
    #[arg(long)]
    tree: PathBuf,
    /// The pinned project root, which says which keys may sign each role.
    #[arg(long)]
    root: PathBuf,
    /// The last published tree: every role version must be higher than what it carries.
    #[arg(long)]
    previous: Option<PathBuf>,
    /// The role this key signs; the key itself is read from standard input.
    #[arg(long, value_enum)]
    role: SignedRole,
    /// A file of `<sha256>  <asset name>` lines of the targets whose SLSA provenance was verified.
    #[arg(long)]
    verified_digests: Option<PathBuf>,
    /// The rebuilder's attestation: the targets it reproduced are the ones it approves.
    #[arg(long)]
    reproduced: Option<PathBuf>,
    /// The release version every signed `binaries` target must match.
    #[arg(long)]
    bundle_version: Option<String>,
}

/// The `(asset_name, sha256)` pairs and optional bundle version a signer approved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ApprovedTargets {
    pub(super) assets: BTreeMap<String, String>,
    pub(super) bundle_version: Option<String>,
}

/// What a signer holds the tree to besides its own approvals: the pinned root, the published
/// versions, the limits, the expected DSSE payload type and the time it signs at.
pub(super) struct SignContext<'a> {
    pub(super) root: &'a RootMetadata,
    pub(super) previous: Option<PublishedVersions>,
    pub(super) limits: &'a ReleaseTufLimits,
    pub(super) payload_type: &'a str,
    pub(super) now: Timestamp,
}

pub(super) fn run(args: &SignArgs) -> Result<(), ReleaseTufError> {
    let key = read_key_from_stdin()?;
    let now = Timestamp::now();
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
    let ctx = SignContext {
        root: &root,
        previous,
        limits,
        payload_type: &dist.signing.binary_manifest_payload_type,
        now,
    };
    let approved = approved_targets(args)?;
    let mut tree = TufTree::read(&args.tree)?;
    let signed = sign_role(&mut tree, &ctx, &key, args.role, approved.as_ref())?;
    tree.write(&args.tree)?;
    println!(
        "signed {} with key {} ({signed} document(s))",
        role_name(args.role),
        key.key_id()
    );
    Ok(())
}

/// Adds `key`'s signature to `role`, and to every target envelope when the role is `binaries`;
/// returns how many documents it signed.
pub(super) fn sign_role(
    tree: &mut TufTree,
    ctx: &SignContext<'_>,
    key: &SigningKeypair,
    role: SignedRole,
    approved: Option<&ApprovedTargets>,
) -> Result<usize, ReleaseTufError> {
    check_key_may_sign(ctx.root, key, tuf_role(role))?;
    check_tree_shape(tree)?;
    check_budgets(tree, ctx.limits)?;
    tree.check_links()?;
    check_versions_rise(tree, ctx.previous)?;
    check_expiry_within_policy(tree, role, ctx)?;
    match role {
        SignedRole::Binaries => {
            let approved = approved.ok_or_else(|| {
                ReleaseTufError::Refused(
                    "a `binaries` signature needs --verified-digests or --reproduced".into(),
                )
            })?;
            check_target_envelopes(tree, ctx.payload_type)?;
            refuse_unapproved_targets(tree, approved)?;
            tree.binaries = countersign_metadata(tree.binaries.clone(), key)?;
            let paths: Vec<String> = tree.envelopes.keys().cloned().collect();
            for path in &paths {
                if let Some(envelope) = tree.envelopes.remove(path) {
                    tree.envelopes
                        .insert(path.clone(), countersign_dsse_envelope(envelope, key)?);
                }
            }
            Ok(paths.len().saturating_add(1))
        }
        SignedRole::Targets => {
            tree.targets = countersign_metadata(tree.targets.clone(), key)?;
            Ok(1)
        }
        SignedRole::Snapshot => {
            tree.snapshot = countersign_metadata(tree.snapshot.clone(), key)?;
            Ok(1)
        }
        SignedRole::Timestamp => {
            tree.timestamp = countersign_metadata(tree.timestamp.clone(), key)?;
            Ok(1)
        }
    }
}

fn check_key_may_sign(
    root: &RootMetadata,
    key: &SigningKeypair,
    role: TufRole,
) -> Result<(), ReleaseTufError> {
    let authorised = root
        .roles
        .get(&role)
        .is_some_and(|r| r.key_ids.iter().any(|id| id == key.key_id()));
    let registered = root.keys.get(key.key_id()).is_some_and(|info| {
        decode_ed25519_pubkey(&info.public_key_b64)
            .is_ok_and(|bytes| bytes == key.public_key_bytes())
    });
    if authorised && registered {
        return Ok(());
    }
    Err(ReleaseTufError::Refused(format!(
        "key {} is not one of the keys the root names for {role:?}",
        key.key_id()
    )))
}

fn check_expiry_within_policy(
    tree: &TufTree,
    role: SignedRole,
    ctx: &SignContext<'_>,
) -> Result<(), ReleaseTufError> {
    let (expires, days) = match role {
        SignedRole::Binaries => (
            tree.binaries.signed.expires,
            ctx.limits.binaries_expires_days,
        ),
        SignedRole::Targets => (tree.targets.signed.expires, ctx.limits.targets_expires_days),
        SignedRole::Snapshot => (
            tree.snapshot.signed.expires,
            ctx.limits.snapshot_expires_days,
        ),
        SignedRole::Timestamp => (
            tree.timestamp.signed.expires,
            ctx.limits.timestamp_expires_days,
        ),
    };
    if expires <= ctx.now || expires > expiry(ctx.now, days)? {
        return Err(ReleaseTufError::Refused(format!(
            "the {} document expires at {expires}, outside the {days} days its limit allows from now",
            role_name(role)
        )));
    }
    Ok(())
}

fn refuse_unapproved_targets(
    tree: &TufTree,
    approved: &ApprovedTargets,
) -> Result<(), ReleaseTufError> {
    for (path, descriptor) in &tree.binaries.signed.targets {
        enforce_root_separation(TufRootKind::Project, TufRole::Binaries, descriptor)?;
        let name = check_target_path(path, &descriptor.version)?;
        if let Some(expected_version) = &approved.bundle_version
            && descriptor.version != *expected_version
        {
            return Err(ReleaseTufError::Refused(format!(
                "`{path}` has version `{}`, expected `{expected_version}`",
                descriptor.version
            )));
        }
        if approved.assets.get(name) != Some(&descriptor.sha256) {
            return Err(ReleaseTufError::Refused(format!(
                "`{path}` (`{name}` = {}) is not among the assets this signer approved",
                descriptor.sha256
            )));
        }
    }
    Ok(())
}

/// The `(asset_name, sha256)` pairs and optional bundle version this signer's own check approved.
fn approved_targets(args: &SignArgs) -> Result<Option<ApprovedTargets>, ReleaseTufError> {
    if args.verified_digests.is_none() && args.reproduced.is_none() {
        return Ok(None);
    }
    let mut assets = BTreeMap::new();
    let mut bundle_version = args.bundle_version.clone();
    if let Some(version) = &bundle_version
        && !is_plain_segment(version)
    {
        return Err(ReleaseTufError::Refused(format!(
            "bundle_version `{version}` is not a plain segment"
        )));
    }
    if let Some(path) = &args.verified_digests {
        for (name, digest) in read_digest_list(path)? {
            insert_approved(path, &mut assets, name, digest)?;
        }
    }
    if let Some(path) = &args.reproduced {
        let attestation = read_attestation(path)?;
        if let Some(expected) = &bundle_version {
            if attestation.bundle_version != *expected {
                return Err(ReleaseTufError::Refused(format!(
                    "the rebuilder attested release {} but --bundle-version is {expected}",
                    attestation.bundle_version
                )));
            }
        } else {
            bundle_version = Some(attestation.bundle_version);
        }
        for (name, digest) in attestation.assets {
            insert_approved(path, &mut assets, name, digest)?;
        }
    }
    Ok(Some(ApprovedTargets {
        assets,
        bundle_version,
    }))
}

fn insert_approved(
    source: &Path,
    assets: &mut BTreeMap<String, String>,
    name: String,
    digest: String,
) -> Result<(), ReleaseTufError> {
    if let Some(existing) = assets.get(&name)
        && *existing != digest
    {
        return Err(ReleaseTufError::input(
            source,
            &format!("conflicting SHA-256 digests approved for `{name}`"),
        ));
    }
    assets.insert(name, digest);
    Ok(())
}

pub(super) fn read_digest_list(path: &Path) -> Result<Vec<(String, String)>, ReleaseTufError> {
    let text = read_bounded_utf8(path, airgap_limits()?.max_meta_json_bytes)
        .map_err(|e| ReleaseTufError::io(path, &e.to_string()))?;
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut parts = line.split_whitespace();
            let (Some(raw_digest), Some(name), None) = (parts.next(), parts.next(), parts.next())
            else {
                return Err(ReleaseTufError::input(
                    path,
                    "each line must be `<sha256>  <asset name>`",
                ));
            };
            let digest = raw_digest.to_ascii_lowercase();
            if !is_valid_sha256_lower_hex(&digest) || !is_plain_segment(name) {
                return Err(ReleaseTufError::input(
                    path,
                    "each line must hold a SHA-256 digest and a plain asset name",
                ));
            }
            Ok((name.to_owned(), digest))
        })
        .collect()
}

fn read_key_from_stdin() -> Result<SigningKeypair, ReleaseTufError> {
    let cap = airgap_limits()?.max_key_file_bytes;
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(cap.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| {
            ReleaseTufError::Refused(format!("the key on standard input cannot be read: {e}"))
        })?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > cap {
        return Err(ReleaseTufError::Refused(
            "the key on standard input is larger than a key file may be".into(),
        ));
    }
    let text = std::str::from_utf8(&raw).map_err(|_| {
        ReleaseTufError::Refused("the key on standard input is not valid UTF-8".into())
    })?;
    SigningKeypair::from_seed_b64(text)
        .map_err(|_| ReleaseTufError::Refused("standard input does not hold a signing key".into()))
}

fn tuf_role(role: SignedRole) -> TufRole {
    match role {
        SignedRole::Binaries => TufRole::Binaries,
        SignedRole::Targets => TufRole::Targets,
        SignedRole::Snapshot => TufRole::Snapshot,
        SignedRole::Timestamp => TufRole::Timestamp,
    }
}

fn role_name(role: SignedRole) -> &'static str {
    match role {
        SignedRole::Binaries => "binaries",
        SignedRole::Targets => "targets",
        SignedRole::Snapshot => "snapshot",
        SignedRole::Timestamp => "timestamp",
    }
}
