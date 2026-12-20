// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Verification helpers for phased root ceremony drafts and signer checks.

use std::collections::BTreeSet;

use jiff::{SignedDuration, Timestamp};

use crate::UpdateError;
use crate::ceremony_phases::{
    CeremonyContribution, RootDraft, SECONDS_PER_DAY, SignDraftRequest, normalize_env,
};
use crate::project_root_layout::{check_project_root_separation, project_roles};
use crate::tuf_types::{TufRole, TufRootKind};
use crate::updater_limits::ceremony_limits;

pub(crate) fn check_root_lifetime(
    expires: Timestamp,
    reference: Timestamp,
    max_days: u32,
) -> Result<(), UpdateError> {
    if expires <= reference {
        return Err(UpdateError::MetadataExpired {
            role: "root".into(),
            expired_at: expires.to_string(),
        });
    }
    let max_secs = i64::from(max_days)
        .checked_mul(SECONDS_PER_DAY)
        .ok_or_else(|| UpdateError::MalformedMetadata("root lifetime overflow".into()))?;
    let max_expires = reference
        .checked_add(SignedDuration::from_secs(max_secs))
        .map_err(|e| UpdateError::MalformedMetadata(format!("root expiry overflow: {e}")))?;
    if expires > max_expires {
        return Err(UpdateError::MalformedMetadata(format!(
            "root expires `{expires}` exceeds {max_days} days from `{reference}` (max `{max_expires}`)"
        )));
    }
    Ok(())
}

pub(crate) fn verify_sign_request(
    req: &SignDraftRequest<'_>,
    own_contribution: &CeremonyContribution,
) -> Result<(), UpdateError> {
    let limits = ceremony_limits()?;
    if req.expires_days == 0 || req.expires_days > limits.max_root_expires_days {
        return Err(UpdateError::MalformedMetadata(format!(
            "ceremony root expires_days {} must be between 1 and {}",
            req.expires_days, limits.max_root_expires_days
        )));
    }
    check_draft_clock(
        req.draft.created_at,
        req.now,
        limits.max_ceremony_draft_skew_s,
    )?;
    check_root_lifetime(req.draft.root.expires, req.now, req.expires_days)?;
    if req.draft.root.version < 1 {
        return Err(UpdateError::MalformedMetadata(
            "draft root version must be >= 1".into(),
        ));
    }
    if req.draft != req.expected {
        return Err(UpdateError::MixAndMatchDetected(
            "draft root differs from the root this ceremony's terms produce from its contributions"
                .into(),
        ));
    }
    verify_own_signer(req)?;
    verify_root_shape(req.draft)?;
    verify_env_contributions(req, own_contribution)
}

fn check_draft_clock(
    created_at: Timestamp,
    now: Timestamp,
    max_skew_s: u64,
) -> Result<(), UpdateError> {
    let skew_s = i64::try_from(max_skew_s)
        .map_err(|_| UpdateError::MalformedMetadata("ceremony draft skew limit overflow".into()))?;
    let skew = SignedDuration::from_secs(skew_s);
    let earliest = now
        .checked_sub(skew)
        .map_err(|e| UpdateError::MalformedMetadata(format!("signer clock underflow: {e}")))?;
    let latest = now
        .checked_add(skew)
        .map_err(|e| UpdateError::MalformedMetadata(format!("signer clock overflow: {e}")))?;
    if created_at < earliest || created_at > latest {
        return Err(UpdateError::MalformedMetadata(format!(
            "draft created_at `{created_at}` is outside +/-{max_skew_s}s of signer clock `{now}`"
        )));
    }
    Ok(())
}

fn verify_own_signer(req: &SignDraftRequest<'_>) -> Result<(), UpdateError> {
    let role = req.role.trim();
    let own = req
        .draft
        .contributions
        .iter()
        .find(|c| c.role == role)
        .ok_or_else(|| {
            UpdateError::UnauthorizedRoot(format!("draft root has no `{role}` contribution"))
        })?;
    if normalize_env(&own.environment) != normalize_env(req.environment) {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "`{role}` contributed from `{}`, not `{}`",
            own.environment, req.environment
        )));
    }
    if own.custody != req.custody {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "`{role}` contributed a key held as `{}`, but this signer holds it as `{}`",
            own.custody, req.custody
        )));
    }
    if own.key_id != req.keypair.key_id() || own.public_key_b64 != req.keypair.public_key_b64() {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "the key held for `{role}` is not the key `{role}` contributed"
        )));
    }
    let signs_root = req
        .draft
        .root
        .roles
        .get(&TufRole::Root)
        .is_some_and(|r| r.key_ids.iter().any(|k| k == req.keypair.key_id()));
    if !signs_root {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "`{role}` holds no root key of this draft"
        )));
    }
    Ok(())
}

fn verify_root_shape(draft: &RootDraft) -> Result<(), UpdateError> {
    let expected_keys = draft
        .contributions
        .len()
        .saturating_add(draft.online_keys.len());
    if draft.root.keys.len() != expected_keys {
        return Err(UpdateError::MixAndMatchDetected(
            "draft root key count does not match its contributions".into(),
        ));
    }
    for c in &draft.contributions {
        let Some(info) = draft.root.keys.get(&c.key_id) else {
            return Err(UpdateError::MixAndMatchDetected(format!(
                "draft root is missing key for contribution `{}`",
                c.role
            )));
        };
        if info.public_key_b64 != c.public_key_b64 {
            return Err(UpdateError::MixAndMatchDetected(format!(
                "draft root key `{}` public key disagrees with contribution `{}`",
                c.key_id, c.role
            )));
        }
    }
    crate::ceremony_online::verify_draft_online_keys(draft)?;
    if draft.root.root_kind == TufRootKind::Project {
        check_project_root_separation(&draft.root)?;
        let expected_roles = project_roles(&draft.contributions)?;
        if draft.root.roles != expected_roles {
            return Err(UpdateError::MixAndMatchDetected(
                "draft project root role assignments disagree with its contributions".into(),
            ));
        }
    }
    Ok(())
}

fn verify_env_contributions(
    req: &SignDraftRequest<'_>,
    own_contribution: &CeremonyContribution,
) -> Result<(), UpdateError> {
    for (digest_role, digest) in req.env_contribution_digests {
        if digest_role.trim().is_empty() || !is_sha256_hex(digest) {
            return Err(UpdateError::MalformedMetadata(format!(
                "invalid environment contribution digest for `{digest_role}`"
            )));
        }
    }
    let own_role = req.role.trim();
    let expected_own = own_contribution.sha256()?;
    if req.env_contribution_digests.get(own_role) != Some(&expected_own) {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "missing or mismatched environment digest for signer role `{own_role}`"
        )));
    }

    let signer_env = normalize_env(req.environment);
    let mut verified_roles = BTreeSet::new();
    for c in &req.draft.contributions {
        if normalize_env(&c.environment) != signer_env {
            continue;
        }
        let c_role = c.role.trim();
        if !verified_roles.insert(c_role) {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "duplicate contribution role `{c_role}` in environment `{}`",
                req.environment.trim()
            )));
        }
        let Some(expected_digest) = req.env_contribution_digests.get(c_role) else {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "no verified digest from environment `{}` for contribution `{c_role}`",
                req.environment.trim()
            )));
        };
        if c.sha256()? != *expected_digest {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "contribution `{c_role}` in environment `{}` does not match the key held by that environment",
                req.environment.trim()
            )));
        }
    }
    if verified_roles.len() != req.env_contribution_digests.len() {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "draft omitted one or more contributions held by environment `{}`",
            req.environment.trim()
        )));
    }
    Ok(())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
