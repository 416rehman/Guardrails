// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_model::{
    ActionAttempt, ArtifactEntry, Device, IdentityMode, OrgPrivacyConfig, RiskTier, SessionSummary,
    UserProfile,
};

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

pub(crate) fn has_approved_reidentification(
    data: &StoreData,
    org_id: &str,
    raw_user_id: &str,
    pseudonym_id: &str,
) -> bool {
    data.compliance_for(org_id).is_some_and(|comp| {
        comp.reid_requests.iter().any(|r| {
            r.status == ReidLifecycle::Approved
                && r.organisation == org_id
                && (r.pseudonym_id == pseudonym_id || r.pseudonym_id == raw_user_id)
        })
    })
}

pub(crate) fn pseudonym_for_id(data: &StoreData, org_id: &str, raw_user_id: &str) -> String {
    if !data.org_vault_keys.contains_key(org_id)
        && let Some(found) = data
            .user_directory
            .iter()
            .find(|u| u.id == raw_user_id && !u.pseudonym_id.trim().is_empty())
    {
        return found.pseudonym_id.clone();
    }
    org_vault_keys(data, org_id).pseudonym_for(raw_user_id)
}

fn pseudonym_map<'a>(data: &'a StoreData, org_id: &str) -> BTreeMap<&'a str, &'a str> {
    if data.org_vault_keys.contains_key(org_id) {
        return BTreeMap::new();
    }
    data.user_directory
        .iter()
        .filter(|u| !u.pseudonym_id.trim().is_empty())
        .map(|u| (u.id.as_str(), u.pseudonym_id.as_str()))
        .collect()
}

fn mask_person_pair(
    user_id: &mut Option<String>,
    user_display: &mut Option<String>,
    pseudo_by_id: &BTreeMap<&str, &str>,
    keys: &OrgVaultKeys,
) {
    if let Some(uid) = user_id.as_deref() {
        let masked = pseudo_by_id
            .get(uid)
            .copied()
            .map(str::to_owned)
            .unwrap_or_else(|| keys.pseudonym_for(uid));
        *user_id = Some(masked.clone());
        *user_display = Some(masked);
    } else if let Some(display) = user_display.as_deref() {
        *user_display = Some(keys.pseudonym_for(display));
    }
}

pub(crate) fn mask_sessions(sessions: &mut [SessionSummary], data: &StoreData, org_id: &str) {
    if data.effective_privacy_for(org_id).identity_mode != IdentityMode::Pseudonymous {
        return;
    }
    let pseudo_by_id = pseudonym_map(data, org_id);
    let keys = org_vault_keys(data, org_id);
    for s in sessions {
        mask_person_pair(&mut s.user_id, &mut s.user_display, &pseudo_by_id, &keys);
    }
}

pub(crate) fn mask_attempts(attempts: &mut [ActionAttempt], data: &StoreData, org_id: &str) {
    if data.effective_privacy_for(org_id).identity_mode != IdentityMode::Pseudonymous {
        return;
    }
    let pseudo_by_id = pseudonym_map(data, org_id);
    let keys = org_vault_keys(data, org_id);
    for a in attempts {
        mask_person_pair(&mut a.user_id, &mut a.user_display, &pseudo_by_id, &keys);
    }
}

fn clear_artifact_user_ids(artifacts: &mut [ArtifactEntry]) {
    for artifact in artifacts {
        artifact.user_id = None;
    }
}

pub(crate) fn mask_devices(devices: &mut [Device], data: &StoreData, org_id: &str) {
    if data.effective_privacy_for(org_id).identity_mode != IdentityMode::Pseudonymous {
        return;
    }
    let pseudo_by_id = pseudonym_map(data, org_id);
    let keys = org_vault_keys(data, org_id);
    for d in devices {
        mask_person_pair(&mut d.user_id, &mut d.user_display, &pseudo_by_id, &keys);
        clear_artifact_user_ids(&mut d.artifacts);
    }
}

pub(super) fn fallback_record(
    data: &StoreData,
    org_id: &str,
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
        pseudonym_id: org_vault_keys(data, org_id).pseudonym_for(user_id),
    }
}
