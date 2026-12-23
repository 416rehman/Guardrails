// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_comply::format_utc_quarter;
use grdr_model::ApprovalState;

use crate::store::StoreData;
use crate::store::surfaces_exports::tenant_evidence_for_org;
use crate::store::surfaces_types::DisclosureRecord;

const REDACTED_SUBJECT_LABEL: &str = "[erased under GDPR Art. 17]";

pub(crate) fn collect_subject_targets(
    data: &StoreData,
    subject_ref: &str,
) -> (Vec<String>, Vec<String>) {
    let target = subject_ref.trim();
    let mut user_ids = BTreeSet::new();
    let mut pseudonyms = BTreeSet::new();
    if target.starts_with("prn_") {
        pseudonyms.insert(target.to_owned());
    }
    for u in &data.user_directory {
        if u.id == target || u.email == target || u.pseudonym_id == target {
            user_ids.insert(u.id.clone());
            if !u.pseudonym_id.is_empty() {
                pseudonyms.insert(u.pseudonym_id.clone());
            }
        }
    }
    if user_ids.is_empty() && !target.is_empty() {
        user_ids.insert(target.to_owned());
    }

    let owned_devices: BTreeSet<&str> = data
        .devices
        .iter()
        .filter(|d| {
            d.user_id
                .as_deref()
                .is_some_and(|uid| user_ids.contains(uid))
        })
        .map(|d| d.id.as_str())
        .collect();

    let mut sessions = BTreeSet::new();
    for att in &data.attempts {
        if att
            .user_id
            .as_deref()
            .is_some_and(|uid| user_ids.contains(uid))
            || owned_devices.contains(att.device_id.as_str())
        {
            sessions.insert(att.session_id.clone());
        }
    }
    for apr in &data.approvals {
        if owned_devices.contains(apr.device_id.as_str()) {
            sessions.insert(apr.session_id.clone());
        }
    }
    for g in &data.grants {
        if owned_devices.contains(g.device_id.as_str()) {
            sessions.insert(g.session_id.clone());
        }
    }
    for rcp in &data.receipts {
        if owned_devices.contains(rcp.device_id.as_str()) {
            sessions.insert(rcp.session_id.clone());
        }
    }
    for f in &data.findings {
        if owned_devices.contains(f.device_id.as_str()) {
            sessions.insert(f.session_id.clone());
        }
    }

    (
        pseudonyms.into_iter().collect(),
        sessions.into_iter().collect(),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "Internal store erasure cascade over explicit org scope"
)]
pub(super) fn apply_store_erasure_cascade(
    data: &mut StoreData,
    organisation: &str,
    local: bool,
    subject_ref: &str,
    pseudonyms: &[String],
    sessions: &[String],
    req_id: &str,
    now: Timestamp,
) -> usize {
    let scoped = tenant_evidence_for_org(data, organisation, local);
    let org_users: BTreeSet<String> = scoped.user_directory.into_iter().map(|u| u.id).collect();
    let org_devices: BTreeSet<String> = scoped.devices.into_iter().map(|d| d.id).collect();
    let org_attempts: BTreeSet<String> = scoped.attempts.into_iter().map(|a| a.id).collect();
    let org_receipts: BTreeSet<String> =
        scoped.receipts.into_iter().map(|r| r.receipt_id).collect();
    let org_approvals: BTreeSet<String> = scoped.approvals.into_iter().map(|a| a.id).collect();
    let org_grants: BTreeSet<String> = scoped.grants.into_iter().map(|g| g.grant_id).collect();
    let org_findings: BTreeSet<String> = scoped.findings.into_iter().map(|f| f.id).collect();

    let ps_set: BTreeSet<&str> = pseudonyms.iter().map(String::as_str).collect();
    let sess_set: BTreeSet<&str> = sessions.iter().map(String::as_str).collect();
    let target = subject_ref.trim();
    let uid_set: BTreeSet<String> = data
        .user_directory
        .iter()
        .filter(|u| {
            org_users.contains(&u.id)
                && (u.id == target || u.email == target || ps_set.contains(u.pseudonym_id.as_str()))
        })
        .map(|u| u.id.clone())
        .collect();

    let mut scrubbed = 0usize;
    let before_dir = data.user_directory.len();
    data.user_directory.retain(|u| {
        !(org_users.contains(&u.id)
            && (u.id == target || u.email == target || ps_set.contains(u.pseudonym_id.as_str())))
    });
    scrubbed = scrubbed.saturating_add(before_dir.saturating_sub(data.user_directory.len()));
    if let Some(org_vault) = data.identity_vault_subjects.get_mut(organisation) {
        for uid in &uid_set {
            if org_vault.remove(uid).is_some() {
                scrubbed = scrubbed.saturating_add(1);
            }
        }
        if !target.is_empty() && org_vault.remove(target).is_some() {
            scrubbed = scrubbed.saturating_add(1);
        }
        if org_vault.is_empty() {
            data.identity_vault_subjects.remove(organisation);
        }
    }

    for dev in &mut data.devices {
        if !org_devices.contains(&dev.id) {
            continue;
        }
        if dev
            .user_id
            .as_deref()
            .is_some_and(|uid| uid == target || uid_set.contains(uid))
        {
            dev.user_id = None;
            dev.user_display = None;
            scrubbed = scrubbed.saturating_add(1);
        }
        for art in &mut dev.artifacts {
            if art
                .user_id
                .as_deref()
                .is_some_and(|uid| uid == target || uid_set.contains(uid))
            {
                art.user_id = None;
                scrubbed = scrubbed.saturating_add(1);
            }
        }
    }
    for att in &mut data.attempts {
        if !org_attempts.contains(&att.id) {
            continue;
        }
        let matched = sess_set.contains(att.session_id.as_str())
            || att
                .user_id
                .as_deref()
                .is_some_and(|uid| uid == target || uid_set.contains(uid));
        if matched {
            att.user_id = None;
            att.user_display = None;
            att.target = REDACTED_SUBJECT_LABEL.to_owned();
            att.summary = REDACTED_SUBJECT_LABEL.to_owned();
            scrubbed = scrubbed.saturating_add(1);
        }
    }
    for rcp in &mut data.receipts {
        if org_receipts.contains(&rcp.receipt_id) && sess_set.contains(rcp.session_id.as_str()) {
            rcp.target = REDACTED_SUBJECT_LABEL.to_owned();
            rcp.reason = REDACTED_SUBJECT_LABEL.to_owned();
            rcp.next_step = REDACTED_SUBJECT_LABEL.to_owned();
            rcp.signature = None;
            rcp.key_id = None;
            rcp.signature_verified = None;
            scrubbed = scrubbed.saturating_add(1);
        }
    }
    for apr in &mut data.approvals {
        if org_approvals.contains(&apr.id) && sess_set.contains(apr.session_id.as_str()) {
            apr.target = REDACTED_SUBJECT_LABEL.to_owned();
            apr.reason = REDACTED_SUBJECT_LABEL.to_owned();
            match &mut apr.state {
                ApprovalState::Approved { note, .. } | ApprovalState::Denied { note, .. } => {
                    *note = REDACTED_SUBJECT_LABEL.to_owned();
                }
                ApprovalState::Pending { .. } | ApprovalState::Expired { .. } => {}
            }
            scrubbed = scrubbed.saturating_add(1);
        }
    }
    for gr in &mut data.grants {
        if org_grants.contains(&gr.grant_id) && sess_set.contains(gr.session_id.as_str()) {
            gr.target_pattern = REDACTED_SUBJECT_LABEL.to_owned();
            gr.note = REDACTED_SUBJECT_LABEL.to_owned();
            scrubbed = scrubbed.saturating_add(1);
        }
    }
    for f in &mut data.findings {
        if org_findings.contains(&f.id) && sess_set.contains(f.session_id.as_str()) {
            f.title = REDACTED_SUBJECT_LABEL.to_owned();
            f.summary = REDACTED_SUBJECT_LABEL.to_owned();
            f.target = REDACTED_SUBJECT_LABEL.to_owned();
            scrubbed = scrubbed.saturating_add(1);
        }
    }
    if let Some(comp) = data.compliance_mut(organisation) {
        for r in &mut comp.reid_requests {
            if r.organisation == organisation
                && (ps_set.contains(r.pseudonym_id.as_str()) || r.pseudonym_id == target)
            {
                r.resolved_identity = None;
                r.pseudonym_id = "[unlinked]".to_owned();
                scrubbed = scrubbed.saturating_add(1);
            }
        }
        for sr in &mut comp.subject_requests {
            let sr_ref = sr.subject_ref.trim();
            if sr.organisation == organisation
                && (sr_ref == target || ps_set.contains(sr_ref) || uid_set.contains(sr_ref))
            {
                sr.subject_ref = "[erased]".to_owned();
                scrubbed = scrubbed.saturating_add(1);
            }
        }
        comp.disclosures.insert(
            0,
            DisclosureRecord {
                id: format!("disc_{}", Uuid::now_v7().simple()),
                organisation: organisation.to_owned(),
                kind: "erasure".to_owned(),
                actor: "dsar-engine".to_owned(),
                target_ref: format!("request:{req_id}"),
                legal_basis: "GDPR Art. 17(3)(b)".to_owned(),
                timestamp: now.to_string(),
                quarter: format_utc_quarter(now),
                summary: format!(
                    "Unlinked {} pseudonym(s) and destroyed {} session key(s)",
                    pseudonyms.len(),
                    sessions.len()
                ),
            },
        );
    }
    scrubbed
}
