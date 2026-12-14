// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use uuid::Uuid;

use grdr_comply::{
    DrillDownAuditRecord, NoticeLocale, OversightQualityReport, PrivacyCeilingProfile,
    RecordOfProcessing, format_utc_quarter, parse_privacy_profile,
    validate_purpose_bound_drill_down,
};
use grdr_export::redaction::{RedactionPolicy, redact_untrusted_text};
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{AuditEntry, CodedError, IdentityMode, InstallProfile};
use grdr_ports::{OrgId, SingleCtx};
use grdr_proto::api::surfaces::{
    CompleteFirstRunRequest, FirstRunState, GetComplianceWorkspaceResponse, RetentionStateSummary,
    UpdateCompliancePolicyRequest,
};
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::{AuthContext, DEFAULT_TENANT};

use super::defaults_source::{
    collect_recorded_bases_and_resolve, parse_preset_list, record_compliance_policy_sources,
    validate_option_value,
};
use super::surfaces_comply_helpers::{
    build_first_run_state, clean_customer_basis, comply_to_coded, retention_summary_from_policy,
};
use super::surfaces_comply_seed::ensure_compliance_seeded_for;
use super::surfaces_exports::{
    OutboxMode, org_owns_device, org_owns_record, outbox::OutboxWorker, tenant_evidence,
    tenant_evidence_for_org,
};
use super::surfaces_types::DisclosureRecord;
use super::{AppState, StoreData};

#[path = "surfaces_comply_dsar.rs"]
mod dsar;

#[path = "surfaces_comply_ops.rs"]
#[allow(dead_code)]
pub(crate) mod ops;

#[path = "surfaces_comply_policy.rs"]
mod policy;

#[path = "surfaces_comply_workspace.rs"]
mod workspace;

#[cfg(test)]
#[path = "surfaces_comply_tests.rs"]
mod tests;

impl AppState {
    pub async fn get_compliance_workspace(
        &self,
        tenant_id: &str,
    ) -> GetComplianceWorkspaceResponse {
        let now = Timestamp::now();
        let mut persist_error: Option<String> = None;
        {
            let mut guard = self.inner.write().await;
            ensure_compliance_seeded_for(&mut guard, tenant_id, now);
            let prev_snapshot = guard
                .compliance_for(tenant_id)
                .map(|c| (c.capture_level.clone(), c.pending_capture_change.clone()));
            let audit_len_before = guard.audit.len();
            if ops::activate_due_capture_and_audit(&mut guard, tenant_id, now)
                && let Err(err) = self.persist_store(&guard)
            {
                if let (Some((prev_cap, prev_pending)), Some(comp)) =
                    (prev_snapshot, guard.compliance_mut(tenant_id))
                {
                    comp.capture_level = prev_cap;
                    comp.pending_capture_change = prev_pending;
                }
                if guard.audit.len() > audit_len_before && !guard.audit.is_empty() {
                    guard.audit.remove(0);
                }
                persist_error = Some(err.message);
            }
        }
        let org_id = OrgId::new(tenant_id).ok();
        let local = self.outbox_mode() != OutboxMode::Shared;
        let lake_result = match &self.storage {
            _ if !local || tenant_id != DEFAULT_TENANT => Ok(None),
            Some(s) => match s.lake_manifest() {
                Ok(manifest) => Ok(manifest),
                Err(_) => Err(()),
            },
            None => Ok(None),
        };
        let guard = self.inner.read().await;
        let evidence = org_id.as_ref().map_or_else(StoreData::default, |org| {
            tenant_evidence(&guard, &SingleCtx::new(org.clone()), local)
        });
        let mut workspace = workspace::assemble_workspace_response(
            &guard,
            &evidence,
            &self.signing_key,
            tenant_id,
            lake_result.as_ref().map(Option::as_ref).map_err(|_| ()),
            persist_error.as_deref(),
            now,
        );
        drop(guard);
        if self.outbox_mode() != OutboxMode::Disabled
            && let Some(org) = org_id
            && let Ok(worker) = OutboxWorker::for_app_state(self)
        {
            for connector in &mut workspace.connectors {
                let status = worker.snapshot_destination(&org, &connector.id);
                connector.queued_items = u32::try_from(status.queued_count).unwrap_or(u32::MAX);
                connector.delivered_items =
                    u32::try_from(status.delivered_count).unwrap_or(u32::MAX);
                connector.last_delivery_at = status.last_delivery_at.map(|time| time.to_string());
                connector.circuit_state = match status.circuit_state {
                    grdr_integrations::outbox::CircuitState::Closed { .. } => {
                        match status.plugin_health {
                            Some(
                                grdr_integrations::manifest::ConnectorHealth::Degraded
                                | grdr_integrations::manifest::ConnectorHealth::Lagging
                                | grdr_integrations::manifest::ConnectorHealth::AtRisk,
                            ) => "degraded".into(),
                            Some(
                                grdr_integrations::manifest::ConnectorHealth::Failing
                                | grdr_integrations::manifest::ConnectorHealth::Misconfigured
                                | grdr_integrations::manifest::ConnectorHealth::Paused,
                            ) => "open".into(),
                            _ => "closed".into(),
                        }
                    }
                    grdr_integrations::outbox::CircuitState::Open { .. } => "open".into(),
                    grdr_integrations::outbox::CircuitState::HalfOpen { .. } => "half_open".into(),
                };
                if let Some(reason) = status.last_error {
                    connector.summary = redact_untrusted_text(&reason, RedactionPolicy::StrictP8);
                }
            }
        }
        workspace
    }

    pub async fn update_compliance_policy(
        &self,
        req: UpdateCompliancePolicyRequest,
        auth: &AuthContext,
    ) -> Result<RetentionStateSummary, CodedError> {
        let now = Timestamp::now();
        let profile = parse_privacy_profile(&req.privacy_profile).map_err(comply_to_coded)?;
        let presets = parse_preset_list(&req.presets, &self.defaults)?;

        let caller_basis = req
            .override_legal_basis
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(sanitize_inert_text);

        let (recorded_updates, resolved) = collect_recorded_bases_and_resolve(
            &presets,
            profile,
            &auth.tenant_id,
            caller_basis.as_deref(),
            &self.defaults,
        )?;

        let requested_capture = req
            .capture_level
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ops::parse_capture_level)
            .transpose()?;

        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);

        if let Some(comp) = guard.compliance_mut(&auth.tenant_id)
            && let Some(pending) = ops::activate_due_capture_change(comp, now)
        {
            guard.audit.insert(
                0,
                AuditEntry {
                    policy_change: None,
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "compliance.capture.activated".to_owned(),
                    actor: pending.actor,
                    summary: format!(
                        "Activated scheduled capture increase to `{}` after advance notice",
                        pending.target_capture_level
                    ),
                    target: "compliance-capture".to_owned(),
                    org_id: pending
                        .organisation
                        .or_else(|| Some(auth.tenant_id.clone())),
                },
            );
        }

        let current_profile = guard
            .compliance_for(&auth.tenant_id)
            .map(|c| c.privacy_profile)
            .unwrap_or(PrivacyCeilingProfile::Standard);
        let next_mode = match profile {
            PrivacyCeilingProfile::Standard => IdentityMode::Named,
            PrivacyCeilingProfile::WorksCouncil => IdentityMode::Pseudonymous,
        };
        let is_downgrade = (guard.org_privacy(&auth.tenant_id).identity_mode
            == IdentityMode::Pseudonymous
            || current_profile == PrivacyCeilingProfile::WorksCouncil)
            && next_mode == IdentityMode::Named;
        if is_downgrade && (!auth.confirmation.is_step_up() || caller_basis.is_none()) {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Downgrading privacy ceiling from works-council to standard requires step-up verification and a recorded legal basis.",
                "Provide override_legal_basis and step-up approval before switching off works-council pseudonymous mode.",
            ));
        }

        let requested_capture_str = requested_capture.map(|c| ops::capture_level_str(c).to_owned());
        let actor = auth.principal_id.clone();
        if is_downgrade {
            let staged_summary = policy::stage_or_complete_downgrade(
                &mut guard,
                policy::DowngradeProposal {
                    tenant_id: &auth.tenant_id,
                    actor: &actor,
                    auth,
                    presets: &presets,
                    caller_basis: &caller_basis,
                    requested_capture_str: &requested_capture_str,
                    now,
                },
            )?;
            if let Some(summary) = staged_summary {
                self.persist_store(&guard)?;
                auth.mark_confirm_audit_recorded();
                drop(guard);
                self.emit_live(
                    &auth.tenant_id,
                    crate::access::perm::PRIVACY_SETTINGS_READ,
                    "privacy.updated",
                    "Proposed works-council downgrade awaiting co-approver quorum".to_owned(),
                    None,
                );
                return Ok(summary);
            }
        } else if let Some(comp) = guard.compliance_mut(&auth.tenant_id) {
            comp.pending_profile_downgrade = None;
        }

        {
            let org_privacy = guard.org_privacy_mut(&auth.tenant_id);
            org_privacy.identity_mode = next_mode;
            if profile == PrivacyCeilingProfile::WorksCouncil {
                org_privacy.user_risk_scoring = false;
            }
        }

        let mut notice_note = String::new();
        let mut effective_capture = self.defaults.config.capture.level.clone();
        if let Some(comp) = guard.compliance_mut(&auth.tenant_id) {
            let prev_profile = comp.privacy_profile;
            let prev_presets = comp.presets.clone();
            let prev_capture = comp.capture_level.clone();
            notice_note = policy::apply_capture_schedule_update(
                comp,
                &auth.tenant_id,
                profile,
                requested_capture,
                &actor,
                now,
            )?;
            comp.privacy_profile = profile;
            comp.presets = presets;
            comp.override_legal_basis = caller_basis;
            comp.recorded_legal_bases.extend(recorded_updates);
            record_compliance_policy_sources(comp, prev_profile, &prev_presets, &prev_capture);
            effective_capture = comp.capture_level.clone();
            comp.disclosures.insert(
                0,
                DisclosureRecord {
                    id: format!("disc_{}", Uuid::now_v7().simple()),
                    organisation: auth.tenant_id.clone(),
                    kind: "retention_policy".to_owned(),
                    actor: actor.clone(),
                    target_ref: format!("{profile:?}"),
                    legal_basis: clean_customer_basis(&resolved.legal_basis.join("; ")),
                    timestamp: now.to_string(),
                    quarter: format_utc_quarter(now),
                    summary: format!(
                        "Updated retention ({}d activity / {}d audit){notice_note}",
                        resolved.activity_days, resolved.audit_days
                    ),
                },
            );
        }

        let summary = retention_summary_from_policy(&resolved, &effective_capture);
        guard.audit.insert(
            0,
            AuditEntry {
                policy_change: None,
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: now,
                kind: "compliance.retention.updated".to_owned(),
                actor,
                summary: auth.with_confirm_note(format!(
                    "Privacy profile `{}` applied ({}d activity ceiling){notice_note}",
                    summary.privacy_profile, summary.activity_days
                )),
                target: "compliance-retention".to_owned(),
                org_id: Some(auth.tenant_id.clone()),
            },
        );
        self.persist_store(&guard)?;
        auth.mark_confirm_audit_recorded();
        drop(guard);
        self.emit_live(
            &auth.tenant_id,
            crate::access::perm::PRIVACY_SETTINGS_READ,
            "privacy.updated",
            "Updated compliance privacy profile and retention windows".to_owned(),
            None,
        );
        Ok(summary)
    }

    pub async fn complete_first_run(
        &self,
        req: CompleteFirstRunRequest,
        auth: &AuthContext,
    ) -> Result<FirstRunState, CodedError> {
        let now = Timestamp::now();
        let profile = validate_option_value(
            &self.defaults.config.options.install_profiles,
            &req.profile,
            "onboarding profile",
        )?;

        let local = self.outbox_mode() != OutboxMode::Shared;
        let mut guard = self.inner.write().await;
        {
            let fr = guard.org_first_run_mut(&auth.tenant_id);
            fr.selected_profile = profile.clone();
            fr.confirmed = req.confirm_protection;
            fr.step_up_enabled = req.step_up_enabled;
        }
        let next_profile = if profile == "protected" {
            InstallProfile::Protected
        } else {
            InstallProfile::User
        };
        let owned_devices: std::collections::BTreeSet<String> = guard
            .devices
            .iter()
            .filter(|dev| org_owns_device(&guard, &auth.tenant_id, &dev.id, local))
            .map(|dev| dev.id.clone())
            .collect();
        for dev in &mut guard.devices {
            if owned_devices.contains(&dev.id) {
                dev.install_profile = next_profile;
            }
        }
        guard.audit.insert(
            0,
            AuditEntry {
                policy_change: None,
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: now,
                kind: "onboarding.profile.updated".to_owned(),
                actor: auth.principal_id.clone(),
                summary: auth.with_confirm_note(format!(
                    "First-run profile set to {profile} (confirmed={}, step_up={})",
                    req.confirm_protection, req.step_up_enabled
                )),
                target: "first-run".to_owned(),
                org_id: Some(auth.tenant_id.clone()),
            },
        );
        self.persist_store(&guard)?;
        auth.mark_confirm_audit_recorded();
        let evidence = tenant_evidence_for_org(&guard, &auth.tenant_id, local);
        let out = build_first_run_state(&guard, &evidence, &auth.tenant_id);
        drop(guard);
        self.emit_live(
            &auth.tenant_id,
            crate::access::perm::INVENTORY_READ,
            "inventory.device",
            "Updated local endpoint protection profile".to_owned(),
            None,
        );
        Ok(out)
    }

    #[allow(dead_code)]
    pub async fn build_server_ropa(
        &self,
        tenant_id: &str,
        controller: &str,
        dpo: &str,
    ) -> Result<RecordOfProcessing, CodedError> {
        let now = Timestamp::now();
        {
            let mut g = self.inner.write().await;
            ensure_compliance_seeded_for(&mut g, tenant_id, now);
            if ops::activate_due_capture_and_audit(&mut g, tenant_id, now) {
                self.persist_store(&g)?;
            }
        }
        let guard = self.inner.read().await;
        let comp = guard.effective_compliance_for(tenant_id).ok_or_else(|| {
            CodedError::new(
                CODE_INVALID_INPUT,
                "Missing compliance state.",
                "Initialize workspace.",
            )
        })?;
        ops::build_server_ropa_doc(&guard, &comp, tenant_id, controller, dpo, now)
    }

    #[allow(dead_code)]
    pub(crate) async fn build_server_privacy_docs(
        &self,
        tenant_id: &str,
        locale: NoticeLocale,
    ) -> Result<ops::ServerPrivacyDocsBundle, CodedError> {
        let now = Timestamp::now();
        {
            let mut g = self.inner.write().await;
            ensure_compliance_seeded_for(&mut g, tenant_id, now);
            if ops::activate_due_capture_and_audit(&mut g, tenant_id, now) {
                self.persist_store(&g)?;
            }
        }
        let guard = self.inner.read().await;
        let comp = guard.effective_compliance_for(tenant_id).ok_or_else(|| {
            CodedError::new(
                CODE_INVALID_INPUT,
                "Missing compliance state.",
                "Initialize workspace.",
            )
        })?;
        ops::build_server_privacy_docs(&guard, &comp, tenant_id, locale, now)
    }

    #[allow(dead_code)]
    pub async fn build_server_oversight_report(
        &self,
        tenant_id: &str,
    ) -> Result<OversightQualityReport, CodedError> {
        let now = Timestamp::now();
        let local = self.outbox_mode() != OutboxMode::Shared;
        let guard = self.inner.read().await;
        let audit = self.audit_snapshot_for(&guard, tenant_id)?;
        let scoped_approvals: Vec<_> = guard
            .approvals
            .iter()
            .filter(|apr| {
                org_owns_record(&guard, tenant_id, &apr.session_id, &apr.device_id, local)
            })
            .cloned()
            .collect();
        ops::build_server_oversight_doc(&guard, &scoped_approvals, &audit, tenant_id, now)
    }

    #[allow(dead_code)]
    pub async fn validate_and_log_drill_down(
        &self,
        target_ref: &str,
        incident_ref: Option<&str>,
        assigned_finding_id: Option<&str>,
        purpose: &str,
        auth: &AuthContext,
    ) -> Result<DrillDownAuditRecord, CodedError> {
        let now = Timestamp::now();
        let local = self.outbox_mode() != OutboxMode::Shared;
        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);
        let profile = guard
            .effective_compliance_for(&auth.tenant_id)
            .map(|c| c.privacy_profile)
            .unwrap_or_else(|| {
                guard
                    .operator_ceiling()
                    .privacy_profile(PrivacyCeilingProfile::Standard)
            });
        let rec = validate_purpose_bound_drill_down(
            profile,
            &auth.principal_id,
            target_ref,
            incident_ref,
            assigned_finding_id,
            purpose,
            now,
        )
        .map_err(comply_to_coded)?;
        let evidence = tenant_evidence_for_org(&guard, &auth.tenant_id, local);
        ops::validate_live_incident_and_finding_refs(&evidence, &rec)?;
        guard.audit.insert(
            0,
            AuditEntry {
                policy_change: None,
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: now,
                kind: rec.audit_kind.clone(),
                actor: auth.principal_id.clone(),
                summary: format!(
                    "Purpose-bound drill-down: {}",
                    sanitize_inert_text(&rec.purpose)
                ),
                target: sanitize_inert_text(&rec.target_ref),
                org_id: Some(auth.tenant_id.clone()),
            },
        );
        self.persist_store(&guard)?;
        Ok(rec)
    }
}
