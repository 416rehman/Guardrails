// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use grdr_core::session::replay_session_states;
use grdr_identity::VaultUnsealAuth;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_model::{
    ActionAttempt, ArtifactEntry, AuditEntry, CodedError, Device, Finding, FindingSeverity,
    IdentityMode, OrgPrivacyConfig, UpdatePrivacyConfigInput, UserDetailResponse, UserProfile,
    Verdict, compute_user_risk, summarize_sessions,
};

use super::device_credentials::DeviceCredentials;
use super::identity_vault::{open_directory_user_identity, org_vault_keys};
use super::users_mask::{
    apply_privacy_mask_with_reid, fallback_record, find_active_reidentification,
};
pub(crate) use super::users_mask::{mask_attempts, mask_devices, mask_sessions, pseudonym_for_id};
use super::{AppState, StoreData};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserDetailScope<'a> {
    Console { principal_id: &'a str },
    McpAgent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryUserRecord {
    pub id: String,
    pub display_name: String,
    pub email: String,
    pub department: String,
    pub idp_source: String,
    pub pseudonym_id: String,
}

pub(crate) fn build_user_profiles_for(
    data: &StoreData,
    org_id: &str,
) -> Result<Vec<UserProfile>, CodedError> {
    build_user_profiles_inner(data, org_id, None)
}

fn build_user_profiles_inner(
    data: &StoreData,
    org_id: &str,
    reid_ctx: Option<(&str, &str, Timestamp)>,
) -> Result<Vec<UserProfile>, CodedError> {
    let privacy = data.effective_privacy_for(org_id);
    let keys = org_vault_keys(data, org_id)?;
    let mut records: BTreeMap<String, DirectoryUserRecord> = BTreeMap::new();
    for rec in &data.user_directory {
        let mut entry = rec.clone();
        entry.pseudonym_id = keys.pseudonym_for(&entry.id);
        records.insert(entry.id.clone(), entry);
    }
    for dev in &data.devices {
        if let Some(uid) = &dev.user_id {
            records
                .entry(uid.clone())
                .or_insert_with(|| fallback_record(&keys, uid, dev.user_display.as_deref()));
        }
    }
    for att in &data.attempts {
        if let Some(uid) = &att.user_id {
            records
                .entry(uid.clone())
                .or_insert_with(|| fallback_record(&keys, uid, att.user_display.as_deref()));
        }
    }

    let device_owner: BTreeMap<&str, &str> = data
        .devices
        .iter()
        .filter_map(|d| d.user_id.as_deref().map(|uid| (d.id.as_str(), uid)))
        .collect();
    let attempt_user: BTreeMap<&str, &str> = data
        .attempts
        .iter()
        .filter_map(|a| a.user_id.as_deref().map(|uid| (a.id.as_str(), uid)))
        .collect();
    let session_user: BTreeMap<&str, &str> = data
        .attempts
        .iter()
        .filter_map(|a| a.user_id.as_deref().map(|uid| (a.session_id.as_str(), uid)))
        .collect();

    let mut profiles: Vec<UserProfile> = Vec::with_capacity(records.len());
    for rec in records.values() {
        let uid = rec.id.as_str();
        let user_devices: Vec<&Device> = data
            .devices
            .iter()
            .filter(|d| d.user_id.as_deref() == Some(uid))
            .collect();
        let device_ids: Vec<String> = user_devices.iter().map(|d| d.id.clone()).collect();

        let mut agents = BTreeSet::new();
        let mut artifact_ids = BTreeSet::new();
        let mut risky_artifacts: u32 = 0;
        let mut unpinned_mcps: u32 = 0;
        for dev in &user_devices {
            for a in &dev.agents {
                agents.insert(a.name.clone());
            }
            for art in &dev.artifacts {
                if artifact_ids.insert(art.id.clone()) && !art.risk_signals.is_empty() {
                    risky_artifacts = risky_artifacts.saturating_add(1);
                }
            }
            for mcp in &dev.mcp_servers {
                if !mcp.pinned {
                    unpinned_mcps = unpinned_mcps.saturating_add(1);
                }
            }
        }

        let user_attempts: Vec<&ActionAttempt> = data
            .attempts
            .iter()
            .filter(|a| {
                a.user_id.as_deref() == Some(uid)
                    || device_owner.get(a.device_id.as_str()) == Some(&uid)
            })
            .collect();
        for att in &user_attempts {
            agents.insert(att.agent_name.clone());
        }

        let session_ids: BTreeSet<&str> = user_attempts
            .iter()
            .map(|a| a.session_id.as_str())
            .collect();

        let mut blocked: u32 = 0;
        let mut asked: u32 = 0;
        let mut watch: u32 = 0;
        for r in &data.receipts {
            let belongs = attempt_user.get(r.attempt_id.as_str()) == Some(&uid)
                || session_user.get(r.session_id.as_str()) == Some(&uid)
                || device_owner.get(r.device_id.as_str()) == Some(&uid);
            if !belongs {
                continue;
            }
            match r.verdict {
                Verdict::Deny => blocked = blocked.saturating_add(1),
                Verdict::StepUp => asked = asked.saturating_add(1),
                Verdict::Allow if r.mode_applied == Some(grdr_model::Mode::Watch) => {
                    watch = watch.saturating_add(1);
                }
                _ => {}
            }
        }

        let user_findings: Vec<&Finding> = data
            .findings
            .iter()
            .filter(|f| {
                session_user.get(f.session_id.as_str()) == Some(&uid)
                    || device_owner.get(f.device_id.as_str()) == Some(&uid)
            })
            .collect();
        let critical_findings = u32::try_from(
            user_findings
                .iter()
                .filter(|f| f.severity == FindingSeverity::Critical)
                .count(),
        )
        .unwrap_or(u32::MAX);
        let high_findings = u32::try_from(
            user_findings
                .iter()
                .filter(|f| f.severity == FindingSeverity::High)
                .count(),
        )
        .unwrap_or(u32::MAX);

        let last_active = user_attempts
            .iter()
            .map(|a| a.timestamp)
            .chain(user_devices.iter().map(|d| d.last_seen))
            .max()
            .unwrap_or(Timestamp::UNIX_EPOCH);

        let (risk_score, risk_tier, risk_factors) = compute_user_risk(
            blocked,
            asked,
            watch,
            critical_findings,
            high_findings,
            risky_artifacts,
            unpinned_mcps,
        );

        let mut display_name = rec.display_name.clone();
        let mut email = rec.email.clone();
        let reid_grant = reid_ctx.and_then(|(target_pseudo, caller, now)| {
            (target_pseudo == rec.pseudonym_id)
                .then(|| find_active_reidentification(data, org_id, &rec.pseudonym_id, caller, now))
                .flatten()
        });
        let allow_reid = reid_grant.is_some();
        let unseal_auth = if privacy.identity_mode == IdentityMode::Named {
            Some(VaultUnsealAuth::NamedMode)
        } else {
            reid_grant.map(
                |(request_id, requester_id)| VaultUnsealAuth::ApprovedReidentification {
                    request_id,
                    requester_id,
                },
            )
        };
        if let Some(auth) = unseal_auth {
            let sealed = data
                .identity_vault_subjects
                .get(org_id)
                .and_then(|m| m.get(&rec.id))
                .map(String::as_str);
            if let Some((opened_name, opened_email)) =
                open_directory_user_identity(&keys, org_id, &rec.pseudonym_id, sealed, Some(auth))?
            {
                display_name = opened_name;
                email = opened_email;
            }
        }

        let mut profile = UserProfile {
            id: rec.id.clone(),
            display_name,
            email,
            department: rec.department.clone(),
            idp_source: rec.idp_source.clone(),
            pseudonym_id: rec.pseudonym_id.clone(),
            device_ids,
            agent_names: agents.into_iter().collect(),
            artifact_count: artifact_ids.len(),
            session_count: session_ids.len(),
            blocked_count: blocked as usize,
            asked_count: asked as usize,
            watch_count: watch as usize,
            finding_count: user_findings.len(),
            risk_score,
            risk_tier,
            risk_factors,
            last_active,
        };

        apply_privacy_mask_with_reid(&mut profile, &privacy, allow_reid);
        profiles.push(profile);
    }

    profiles.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| b.last_active.cmp(&a.last_active))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(profiles)
}

impl AppState {
    pub async fn users_for(&self, org_id: &str) -> Result<Vec<UserProfile>, CodedError> {
        let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
        let guard = self.inner.read().await;
        let owned = super::surfaces_exports::tenant_evidence_for_org(&guard, org_id, local);
        build_user_profiles_for(&owned, org_id)
    }

    pub async fn user_detail_for(
        &self,
        org_id: &str,
        user_id: &str,
        scope: UserDetailScope<'_>,
    ) -> Result<UserDetailResponse, CodedError> {
        let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
        let now = Timestamp::now();
        let guard = self.inner.read().await;
        let owned = super::surfaces_exports::tenant_evidence_for_org(&guard, org_id, local);
        let is_pseudo =
            owned.effective_privacy_for(org_id).identity_mode == IdentityMode::Pseudonymous;
        let keys = org_vault_keys(&owned, org_id)?;
        let matches_id = |uid: &str| {
            let derived = keys.pseudonym_for(uid);
            derived == user_id || (!is_pseudo && uid == user_id)
        };
        let raw_uid = owned
            .user_directory
            .iter()
            .find(|u| matches_id(&u.id))
            .map(|u| u.id.clone())
            .or_else(|| {
                owned
                    .devices
                    .iter()
                    .filter_map(|d| d.user_id.as_deref())
                    .chain(owned.attempts.iter().filter_map(|a| a.user_id.as_deref()))
                    .find(|uid| matches_id(uid))
                    .map(str::to_owned)
            })
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    format!("User `{user_id}` was not found."),
                    "Pick an active user from Users.",
                )
            })?;
        let target_pseudo = keys.pseudonym_for(&raw_uid);
        let reid_ctx = match scope {
            UserDetailScope::Console { principal_id } => {
                Some((target_pseudo.as_str(), principal_id, now))
            }
            UserDetailScope::McpAgent => None,
        };
        let users = build_user_profiles_inner(&owned, org_id, reid_ctx)?;
        let user = users
            .into_iter()
            .find(|u| u.id == raw_uid || u.pseudonym_id == target_pseudo)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    format!("User `{user_id}` was not found."),
                    "Pick an active user from Users.",
                )
            })?;

        let uid = raw_uid;
        let mut devices: Vec<Device> = owned
            .devices
            .iter()
            .filter(|d| d.user_id.as_deref() == Some(uid.as_str()))
            .cloned()
            .collect();
        let dev_ids: BTreeSet<&str> = devices.iter().map(|d| d.id.as_str()).collect();

        let states = replay_session_states(&owned.attempts, &owned.receipts);
        let mut sessions = summarize_sessions(&owned.attempts, &owned.receipts);
        grdr_core::session::attach_session_labels(&mut sessions, &states);
        sessions.retain(|s| {
            s.user_id.as_deref() == Some(uid.as_str()) || dev_ids.contains(s.device_id.as_str())
        });
        mask_sessions(&mut sessions, &owned, org_id)?;

        let session_ids: BTreeSet<&str> = sessions.iter().map(|s| s.id.as_str()).collect();
        let mut recent_attempts: Vec<ActionAttempt> = owned
            .attempts
            .iter()
            .filter(|a| {
                a.user_id.as_deref() == Some(uid.as_str())
                    || session_ids.contains(a.session_id.as_str())
            })
            .cloned()
            .collect();
        recent_attempts.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
        mask_attempts(&mut recent_attempts, &owned, org_id)?;

        let receipts = owned
            .receipts
            .iter()
            .filter(|r| session_ids.contains(r.session_id.as_str()))
            .cloned()
            .collect();
        let findings = owned
            .findings
            .iter()
            .filter(|f| session_ids.contains(f.session_id.as_str()))
            .cloned()
            .collect();
        mask_devices(&mut devices, &owned, org_id)?;
        let artifacts: Vec<ArtifactEntry> = devices
            .iter()
            .flat_map(|d| d.artifacts.iter().cloned())
            .collect();

        Ok(UserDetailResponse {
            user,
            devices,
            sessions,
            recent_attempts,
            receipts,
            findings,
            artifacts,
            identity_mode: owned.effective_privacy_for(org_id).identity_mode,
            recent_session_details: Vec::new(),
        })
    }

    pub async fn privacy_config_for(&self, org_id: &str) -> OrgPrivacyConfig {
        let guard = self.inner.read().await;
        guard.effective_privacy_for(org_id)
    }

    pub async fn update_privacy_config_with_auth(
        &self,
        input: UpdatePrivacyConfigInput,
        auth: &crate::auth::AuthContext,
    ) -> Result<OrgPrivacyConfig, crate::connect_error::ApiError> {
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let actor = input
            .actor
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::auth::CONSOLE_ADMIN_ID)
            .to_string();

        let current = guard.org_privacy(&auth.tenant_id).clone();
        let identity_mode = input.identity_mode.unwrap_or(current.identity_mode);
        if identity_mode == IdentityMode::Pseudonymous && input.user_risk_scoring == Some(true) {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Per-user risk scoring cannot be enabled in works-council pseudonymous mode.",
                "Switch identity_mode to named first.",
            )
            .into());
        }
        if current.identity_mode == IdentityMode::Pseudonymous
            && identity_mode == IdentityMode::Named
        {
            crate::step_up::require_step_up(auth)?;
        }

        let updated = {
            let org_privacy = guard.org_privacy_mut(&auth.tenant_id);
            org_privacy.identity_mode = identity_mode;
            org_privacy.user_risk_scoring = identity_mode == IdentityMode::Named
                && input.user_risk_scoring.unwrap_or(current.user_risk_scoring);
            org_privacy.clone()
        };
        guard.audit.insert(
            0,
            AuditEntry {
                policy_change: None,
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: now,
                kind: "privacy.config.updated".into(),
                actor,
                summary: auth.with_confirm_note(format!(
                    "Privacy mode set to {:?} (user risk scoring: {})",
                    updated.identity_mode, updated.user_risk_scoring
                )),
                target: "org-privacy".into(),
                org_id: Some(auth.tenant_id.clone()),
            },
        );
        self.persist_store(&guard)?;
        auth.mark_confirm_audit_recorded();
        let effective = guard.effective_privacy_for(&auth.tenant_id);
        drop(guard);
        self.emit_live(
            &auth.tenant_id,
            crate::access::perm::PRIVACY_SETTINGS_READ,
            "privacy.updated",
            format!("Privacy mode changed to {:?}", updated.identity_mode),
            None,
        );
        Ok(effective)
    }
}

pub(super) fn collect_sorted_artifacts(devices: &[grdr_model::Device]) -> Vec<ArtifactEntry> {
    let mut list: Vec<ArtifactEntry> = devices
        .iter()
        .flat_map(|d| d.artifacts.iter().cloned())
        .collect();
    list.sort_by(|a, b| {
        b.risk_signals
            .len()
            .cmp(&a.risk_signals.len())
            .then_with(|| b.usage_count.cmp(&a.usage_count))
            .then_with(|| a.name.cmp(&b.name))
    });
    list
}

pub(super) fn collect_enrolled_devices(
    credentials: &DeviceCredentials,
    data: &StoreData,
    org_id: &str,
) -> Result<(Vec<Device>, IdentityMode), CodedError> {
    let identity_mode = data.effective_privacy_for(org_id).identity_mode;
    let mut devices: Vec<Device> = data
        .devices
        .iter()
        .filter(|device| {
            credentials
                .devices
                .get(&device.id)
                .is_some_and(|enrolled| enrolled.org_id == org_id)
        })
        .cloned()
        .collect();
    mask_devices(&mut devices, data, org_id)?;
    Ok((devices, identity_mode))
}
