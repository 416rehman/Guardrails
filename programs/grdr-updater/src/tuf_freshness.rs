// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Strict cryptographic verification of deployment-ID-bound `FreshnessStatement`s and
//! bundle freshness window checks for `grdr-updater`.

use std::collections::BTreeSet;

use grdr_crypto::{constant_time_eq, verify_bytes};
use grdr_update::tuf_types::canonical_json;
use grdr_update::{
    FreshnessStatement, RootMetadata, SignedMetadata, SnapshotMetadata, TufRole, TufRootKind,
    canonical_sha256, validate_deployment_id,
};
use jiff::Timestamp;

use crate::dsse_guard::decode_ed25519_pubkey_b64_strict;
use crate::error::UpdaterError;
use crate::verify::{CdnFreshnessStatus, StagedUpdateBundle};

const TUF_SIG_DOMAIN: &str = "tuf.metadata.v1";

pub(crate) fn verify_bundle_freshness_window(
    bundle: &StagedUpdateBundle<'_>,
    deployment_root: Option<&RootMetadata>,
    expected_deployment_id: Option<&str>,
    project_root_version: u64,
    max_cdn_lag_s: i64,
    now: Timestamp,
) -> Result<CdnFreshnessStatus, UpdaterError> {
    if bundle.targets.signed.expires <= now
        || bundle
            .binaries_targets
            .is_some_and(|b| b.signed.expires <= now)
    {
        return Err(UpdaterError::TufVerification {
            detail:
                "targets or binaries metadata expired; freshness statement cannot extend targets"
                    .to_string(),
        });
    }

    let max_skew_s =
        i64::try_from(crate::limits::limits()?.max_tuf_clock_skew_s).unwrap_or(i64::MAX);
    let effective_published_s = if let Some(freshness) = bundle.freshness {
        if bundle.root_kind != TufRootKind::Project {
            return Err(UpdaterError::TufVerification {
                detail: "FreshnessStatement applies only to Project TUF chains".to_string(),
            });
        }
        let dep_root = deployment_root.ok_or_else(|| UpdaterError::TufVerification {
            detail: "FreshnessStatement requires pinned deployment root".to_string(),
        })?;
        verify_freshness_statement_strict(
            dep_root,
            expected_deployment_id,
            freshness,
            &bundle.snapshot.signed,
            project_root_version,
            now,
        )?;
        let signed_s = freshness.signed.issued_at.as_second();
        if let Some(pub_s) = bundle.snapshot.signed.published_unix_s
            && pub_s > signed_s.saturating_add(max_skew_s)
        {
            return Err(UpdaterError::StaleOrRollback {
                detail: "snapshot.signed.published_unix_s postdates signed FreshnessStatement"
                    .to_string(),
            });
        }
        signed_s
    } else {
        let signed_pub_s = bundle.snapshot.signed.published_unix_s.ok_or_else(|| {
            UpdaterError::StaleOrRollback {
                detail: "snapshot missing signed published_unix_s without FreshnessStatement"
                    .to_string(),
            }
        })?;
        if signed_pub_s > bundle.snapshot.signed.expires.as_second()
            || signed_pub_s > bundle.timestamp.signed.expires.as_second()
        {
            return Err(UpdaterError::StaleOrRollback {
                detail: "snapshot published timestamp exceeds signed snapshot/timestamp expiration"
                    .to_string(),
            });
        }
        signed_pub_s
    };
    assess_cdn_lag_window(max_cdn_lag_s, effective_published_s, now.as_second())
}

pub(crate) fn assess_cdn_lag_window(
    max_cdn_lag_s: i64,
    snapshot_published_unix_s: i64,
    trusted_now_unix_s: i64,
) -> Result<CdnFreshnessStatus, UpdaterError> {
    let updater_lims = crate::limits::limits()?;
    let max_skew_s = i64::try_from(updater_lims.max_tuf_clock_skew_s).unwrap_or(i64::MAX);
    let warn_s = i64::try_from(updater_lims.cdn_lag_warn_s).unwrap_or(i64::MAX);
    if snapshot_published_unix_s > trusted_now_unix_s.saturating_add(max_skew_s) {
        return Err(UpdaterError::StaleOrRollback {
            detail: "snapshot timestamp lies beyond tolerated clock skew".to_string(),
        });
    }
    let lag_s = trusted_now_unix_s.saturating_sub(snapshot_published_unix_s);
    if lag_s > max_cdn_lag_s {
        return Err(UpdaterError::StaleOrRollback {
            detail: format!(
                "manifest lag {lag_s}s exceeds max tolerated CDN window {max_cdn_lag_s}s"
            ),
        });
    }
    if lag_s > warn_s {
        Ok(CdnFreshnessStatus::ToleratedCdnLag { lag_s })
    } else {
        Ok(CdnFreshnessStatus::Current)
    }
}

pub(crate) fn verify_freshness_statement_strict(
    deployment_root: &RootMetadata,
    expected_deployment_id: Option<&str>,
    stmt: &SignedMetadata<FreshnessStatement>,
    snapshot: &SnapshotMetadata,
    project_root_version: u64,
    now: Timestamp,
) -> Result<(), UpdaterError> {
    if deployment_root.expires <= now {
        return Err(UpdaterError::StaleOrRollback {
            detail: "deployment root expired; cannot verify FreshnessStatement".to_string(),
        });
    }
    let dep_id = stmt.signed.deployment_id.as_str();
    if validate_deployment_id(dep_id).is_err() {
        return Err(UpdaterError::TufVerification {
            detail: "FreshnessStatement requires non-empty canonical deployment_id".to_string(),
        });
    }
    let Some(expected) = expected_deployment_id else {
        return Err(UpdaterError::TufVerification {
            detail: "FreshnessStatement requires pinned deployment_id".to_string(),
        });
    };
    if !constant_time_eq(dep_id.as_bytes(), expected.as_bytes()) {
        return Err(UpdaterError::TufVerification {
            detail: format!(
                "FreshnessStatement deployment_id '{dep_id}' mismatches pinned '{expected}'"
            ),
        });
    }
    let role_def = deployment_root.roles.get(&TufRole::Fleet).ok_or_else(|| {
        UpdaterError::TufVerification {
            detail: "deployment root lacks Fleet role for FreshnessStatement".to_string(),
        }
    })?;
    if role_def.threshold == 0 || stmt.signatures.is_empty() {
        return Err(UpdaterError::TufVerification {
            detail: "FreshnessStatement missing required Fleet signatures".to_string(),
        });
    }
    let mut seen_role_kids = BTreeSet::new();
    let mut seen_role_pks: BTreeSet<[u8; 32]> = BTreeSet::new();
    for kid in &role_def.key_ids {
        if !seen_role_kids.insert(kid.as_str()) {
            return Err(UpdaterError::TufVerification {
                detail: format!("duplicate key_id '{kid}' in Fleet role"),
            });
        }
        let Some(info) = deployment_root.keys.get(kid) else {
            continue;
        };
        if info.key_id != *kid {
            return Err(UpdaterError::TufVerification {
                detail: format!(
                    "Fleet role keyid '{kid}' mismatches key entry '{}'",
                    info.key_id
                ),
            });
        }
        if let Ok(raw_pk) = decode_ed25519_pubkey_b64_strict(&info.public_key_b64)
            && !seen_role_pks.insert(raw_pk)
        {
            return Err(UpdaterError::TufVerification {
                detail: "duplicate Ed25519 public key registered under Fleet role".to_string(),
            });
        }
    }
    let unique_valid_keys = u32::try_from(seen_role_pks.len()).unwrap_or(u32::MAX);
    if unique_valid_keys < role_def.threshold {
        return Err(UpdaterError::TufVerification {
            detail: "Fleet role unique key count below threshold".to_string(),
        });
    }
    let canonical = canonical_json(&stmt.signed).map_err(|e| UpdaterError::TufVerification {
        detail: format!("serialize FreshnessStatement: {e}"),
    })?;
    let mut seen_kids = BTreeSet::new();
    let mut seen_pks = BTreeSet::new();
    let mut valid = 0u32;
    for sig in &stmt.signatures {
        if seen_kids.contains(sig.keyid.as_str())
            || !role_def.key_ids.iter().any(|k| k == &sig.keyid)
        {
            continue;
        }
        let Some(info) = deployment_root.keys.get(&sig.keyid) else {
            continue;
        };
        let Ok(raw_pk) = decode_ed25519_pubkey_b64_strict(&info.public_key_b64) else {
            continue;
        };
        if seen_pks.contains(&raw_pk) {
            continue;
        }
        if verify_bytes(&info.public_key_b64, TUF_SIG_DOMAIN, &canonical, &sig.sig).is_ok() {
            seen_kids.insert(sig.keyid.as_str());
            seen_pks.insert(raw_pk);
            valid = valid.saturating_add(1);
        }
    }
    if valid < role_def.threshold {
        return Err(UpdaterError::TufVerification {
            detail: "FreshnessStatement Fleet signature verification failed".to_string(),
        });
    }
    if stmt.signed.expires <= now {
        return Err(UpdaterError::StaleOrRollback {
            detail: "FreshnessStatement is expired".to_string(),
        });
    }
    let max_skew_s =
        i64::try_from(crate::limits::limits()?.max_tuf_clock_skew_s).unwrap_or(i64::MAX);
    if stmt.signed.issued_at > stmt.signed.expires
        || stmt.signed.issued_at.as_second() > now.as_second().saturating_add(max_skew_s)
    {
        return Err(UpdaterError::StaleOrRollback {
            detail: "FreshnessStatement issued_at exceeds expiry or tolerated clock skew"
                .to_string(),
        });
    }
    if stmt.signed.project_root_version != project_root_version
        || stmt.signed.project_snapshot_version != snapshot.version
    {
        return Err(UpdaterError::StaleOrRollback {
            detail: "FreshnessStatement snapshot or project root version mismatch".to_string(),
        });
    }
    let snap_bytes = canonical_json(snapshot).map_err(|e| UpdaterError::TufVerification {
        detail: format!("serialize SnapshotMetadata: {e}"),
    })?;
    if canonical_sha256(&snap_bytes) != stmt.signed.project_snapshot_sha256 {
        return Err(UpdaterError::StaleOrRollback {
            detail: "FreshnessStatement snapshot SHA-256 mismatch".to_string(),
        });
    }
    Ok(())
}
