// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_identity::VaultPolicy;
use grdr_model::{
    ActionAttempt, ArtifactEntry, CodedError, Device, IdentityMode, OrgPrivacyConfig, RiskTier,
    SessionSummary, UserProfile,
};
use jiff::Timestamp;

use super::StoreData;
use super::identity_vault::{
    MASKED_DEPARTMENT, MASKED_EMAIL, MASKED_IDP_SOURCE, OrgVaultKeys, org_vault_keys,
};
use super::surfaces_types::ReidLifecycle;
use super::users::DirectoryUserRecord;

pub(super) fn apply_privacy_mask_with_reid(
    profile: &mut UserProfile,
    privacy: &OrgPrivacyConfig,
    allow_reid: bool,
) {
    if privacy.identity_mode == IdentityMode::Pseudonymous {
        profile.id = profile.pseudonym_id.clone();
        if !allow_reid {
            profile.display_name = profile.pseudonym_id.clone();
            profile.email = MASKED_EMAIL.into();
            profile.department = MASKED_DEPARTMENT.into();
            profile.idp_source = MASKED_IDP_SOURCE.into();
        }
    }
    if !privacy.user_risk_scoring || privacy.identity_mode == IdentityMode::Pseudonymous {
        profile.risk_score = 0;
        profile.risk_tier = RiskTier::Low;
        profile.risk_factors.clear();
    }
}

pub(crate) fn find_active_reidentification<'a>(
    data: &'a StoreData,
    org_id: &str,
    pseudonym_id: &str,
    caller_principal: &str,
    now: Timestamp,
) -> Option<(&'a str, &'a str)> {
    let caller = caller_principal.trim();
    if caller.is_empty() || pseudonym_id.trim().is_empty() {
        return None;
    }
    let ttl_secs = VaultPolicy::default().quorum_ttl_secs;
    data.compliance_for(org_id).and_then(|comp| {
        comp.reid_requests
            .iter()
            .find(|r| {
                if r.status != ReidLifecycle::Approved
                    || r.organisation != org_id
                    || r.pseudonym_id != pseudonym_id
                    || !r.requester.eq_ignore_ascii_case(caller)
                {
                    return false;
                }
                let Ok(resolved_at) = r
                    .resolved_at
                    .as_deref()
                    .unwrap_or_default()
                    .parse::<Timestamp>()
                else {
                    return false;
                };
                matches!(
                    now.as_second().checked_sub(resolved_at.as_second()),
                    Some(age) if (0..=ttl_secs).contains(&age)
                )
            })
            .map(|r| (r.request_id.as_str(), r.requester.as_str()))
    })
}

pub(crate) fn pseudonym_for_id(
    data: &StoreData,
    org_id: &str,
    raw_user_id: &str,
) -> Result<String, CodedError> {
    Ok(org_vault_keys(data, org_id)?.pseudonym_for(raw_user_id))
}

fn mask_person_pair(
    user_id: &mut Option<String>,
    user_display: &mut Option<String>,
    keys: &OrgVaultKeys,
) {
    if let Some(uid) = user_id.as_deref() {
        let masked = keys.pseudonym_for(uid);
        *user_id = Some(masked.clone());
        *user_display = Some(masked);
    } else if let Some(display) = user_display.as_deref() {
        *user_display = Some(keys.pseudonym_for(display));
    }
}

pub(crate) fn mask_sessions(
    sessions: &mut [SessionSummary],
    data: &StoreData,
    org_id: &str,
) -> Result<(), CodedError> {
    if data.effective_privacy_for(org_id).identity_mode != IdentityMode::Pseudonymous {
        return Ok(());
    }
    let keys = org_vault_keys(data, org_id)?;
    for s in sessions {
        mask_person_pair(&mut s.user_id, &mut s.user_display, &keys);
    }
    Ok(())
}

pub(crate) fn mask_attempts(
    attempts: &mut [ActionAttempt],
    data: &StoreData,
    org_id: &str,
) -> Result<(), CodedError> {
    if data.effective_privacy_for(org_id).identity_mode != IdentityMode::Pseudonymous {
        return Ok(());
    }
    let keys = org_vault_keys(data, org_id)?;
    for a in attempts {
        mask_person_pair(&mut a.user_id, &mut a.user_display, &keys);
    }
    Ok(())
}

fn clear_artifact_user_ids(artifacts: &mut [ArtifactEntry]) {
    for artifact in artifacts {
        artifact.user_id = None;
    }
}

pub(crate) fn mask_devices(
    devices: &mut [Device],
    data: &StoreData,
    org_id: &str,
) -> Result<(), CodedError> {
    if data.effective_privacy_for(org_id).identity_mode != IdentityMode::Pseudonymous {
        return Ok(());
    }
    let keys = org_vault_keys(data, org_id)?;
    for d in devices {
        mask_person_pair(&mut d.user_id, &mut d.user_display, &keys);
        clear_artifact_user_ids(&mut d.artifacts);
    }
    Ok(())
}

pub(super) fn fallback_record(
    keys: &OrgVaultKeys,
    user_id: &str,
    display: Option<&str>,
) -> DirectoryUserRecord {
    let label = display
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(user_id)
        .to_string();
    DirectoryUserRecord {
        id: user_id.to_string(),
        display_name: label,
        email: format!("{user_id}@local.invalid"),
        department: "Unassigned".into(),
        idp_source: "local-observed".into(),
        pseudonym_id: keys.pseudonym_for(user_id),
    }
}
