// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr release tuf sign`: one custodian key adds its signature to one role of a built tree, and
//! signs a `binaries` target only when its own check approved that file.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use clap::Args;
use grdr_crypto::SigningKeypair;
use grdr_schema::limits::ReleaseTufLimits;
use grdr_update::{
    RootMetadata, TufRole, TufRootKind, countersign_dsse_envelope, countersign_metadata,
    decode_ed25519_pubkey, enforce_root_separation,
};
use jiff::Timestamp;
use zeroize::Zeroize;

use super::build::expiry;
use super::input::{read_attestation, read_root};
use super::tree::TufTree;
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
    /// The role this key signs; the key itself is read from standard input.
    #[arg(long, value_enum)]
    role: SignedRole,
    /// A file of SHA-256 digests, one a line, of the targets whose SLSA provenance was verified.
    #[arg(long)]
    verified_digests: Option<PathBuf>,
    /// The rebuilder's attestation: the targets it reproduced are the ones it approves.
    #[arg(long)]
    reproduced: Option<PathBuf>,
}

/// What a signer holds the tree to besides its own approvals: the pinned root, the lifetimes
/// the limits allow and the time it signs at.
pub(super) struct SignContext<'a> {
    pub(super) root: &'a RootMetadata,
    pub(super) limits: &'a ReleaseTufLimits,
    pub(super) now: Timestamp,
}

pub(super) fn run(args: &SignArgs) -> Result<(), ReleaseTufError> {
    let key = read_key_from_stdin()?;
    let root = read_root(&args.root)?.signed;
    let limits = &grdr_schema::limits::embedded_limits()
        .map_err(|e| ReleaseTufError::Check(e.to_string()))?
        .release_tuf;
    let ctx = SignContext {
        root: &root,
        limits,
        now: Timestamp::now(),
    };
    let approved = approved_digests(args)?;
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
    approved: Option<&BTreeSet<String>>,
) -> Result<usize, ReleaseTufError> {
    check_key_may_sign(ctx.root, key, tuf_role(role))?;
    tree.check_links()?;
    check_expiry_within_policy(tree, role, ctx)?;
    match role {
        SignedRole::Binaries => {
            let approved = approved.ok_or_else(|| {
                ReleaseTufError::Refused(
                    "a `binaries` signature needs --verified-digests or --reproduced".into(),
                )
            })?;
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
    approved: &BTreeSet<String>,
) -> Result<(), ReleaseTufError> {
    for (path, descriptor) in &tree.binaries.signed.targets {
        enforce_root_separation(TufRootKind::Project, TufRole::Binaries, descriptor)?;
        if !approved.contains(&descriptor.sha256) {
            return Err(ReleaseTufError::Refused(format!(
                "`{path}` ({}) is not among the files this signer approved",
                descriptor.sha256
            )));
        }
    }
    Ok(())
}

/// The digests this signer's own check approved: its verified-provenance list, the digests the
/// rebuilder reproduced, or both.
fn approved_digests(args: &SignArgs) -> Result<Option<BTreeSet<String>>, ReleaseTufError> {
    let mut approved: Option<BTreeSet<String>> = None;
    if let Some(path) = &args.verified_digests {
        approved
            .get_or_insert_with(BTreeSet::new)
            .extend(read_digest_list(path)?);
    }
    if let Some(path) = &args.reproduced {
        approved
            .get_or_insert_with(BTreeSet::new)
            .extend(read_attestation(path)?.assets.into_values());
    }
    Ok(approved)
}

fn read_digest_list(path: &Path) -> Result<Vec<String>, ReleaseTufError> {
    let text = read_bounded_utf8(path, airgap_limits()?.max_meta_json_bytes)
        .map_err(|e| ReleaseTufError::io(path, &e.to_string()))?;
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let digest = line.split_whitespace().next().unwrap_or(line);
            if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                Ok(digest.to_ascii_lowercase())
            } else {
                Err(ReleaseTufError::input(
                    path,
                    "a line is not a SHA-256 digest",
                ))
            }
        })
        .collect()
}

fn read_key_from_stdin() -> Result<SigningKeypair, ReleaseTufError> {
    let cap = airgap_limits()?.max_key_file_bytes;
    let mut raw = String::new();
    std::io::stdin()
        .take(cap.saturating_add(1))
        .read_to_string(&mut raw)
        .map_err(|e| {
            ReleaseTufError::Refused(format!("the key on standard input cannot be read: {e}"))
        })?;
    let key = if u64::try_from(raw.len()).unwrap_or(u64::MAX) > cap {
        Err(ReleaseTufError::Refused(
            "the key on standard input is larger than a key file may be".into(),
        ))
    } else {
        SigningKeypair::from_seed_b64(&raw).map_err(|_| {
            ReleaseTufError::Refused("standard input does not hold a signing key".into())
        })
    };
    raw.zeroize();
    key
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
