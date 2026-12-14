// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "../outbox.rs"]
pub(crate) mod outbox;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_comply::{
    export_assessment_results, export_component_definition, export_evidence_csv,
    export_evidence_markdown, format_utc_quarter, load_embedded_compliance_pack,
    validate_oscal_assessment_json, validate_oscal_component_json,
};
use grdr_crypto::sha256_hex;
use grdr_integrations::{GrcEvidenceInput, GrcTarget, build_grc_evidence_push};
use grdr_model::error::{CODE_INVALID_INPUT, CODE_POLICY_DENIED};
use grdr_model::{AssuranceLevel, CodedError, Verdict};
use grdr_ports::{OrgId, SingleCtx};
use grdr_proto::api::surfaces::{ExportComplianceArtifactResponse, PushGrcEvidenceResponse};

use self::outbox::OutboxWorker;
use self::outbox::dispatch::OutboxDispatchPayload;
use self::outbox::egress::DESTINATIONS_FILE_ACTOR;
use crate::auth::{AuthContext, AuthPlane};

use super::surfaces_comply_helpers::{comply_to_coded, evaluate_live_evidence_with_lake};
use super::surfaces_comply_seed::ensure_compliance_seeded_for;
use super::surfaces_holds::push_compliance_audit;
use super::surfaces_respond_hunts::record_belongs_to_org;
use super::surfaces_types::DisclosureRecord;
use super::{AppState, StorageBackend, StoreData};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutboxMode {
    Disabled,
    Ephemeral,
    Embedded,
    Shared,
}

impl OutboxMode {
    pub(crate) const fn supports_live_feed(self) -> bool {
        matches!(self, Self::Embedded | Self::Ephemeral)
    }

    pub(crate) fn status(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Ephemeral => "ephemeral",
            Self::Embedded => "embedded",
            Self::Shared => "shared",
        }
    }
}

/// Only `server_org` on a server with a local outbox owns unassigned records.
pub(crate) fn owns_unassigned(org: &str, server_org: &str, local: bool) -> bool {
    local && org == server_org
}

pub(crate) fn org_owns_device(
    data: &StoreData,
    org: &str,
    server_org: &str,
    device_id: &str,
    local: bool,
) -> bool {
    data.respond.device_orgs.get(device_id).map_or_else(
        || owns_unassigned(org, server_org, local),
        |owner| owner == org,
    )
}

pub(crate) fn org_owns_record(
    data: &StoreData,
    org: &str,
    server_org: &str,
    session_id: &str,
    device_id: &str,
    local: bool,
) -> bool {
    if data
        .respond
        .device_orgs
        .get(device_id)
        .is_some_and(|owner| owner != org)
    {
        return false;
    }
    record_belongs_to_org(
        org,
        session_id,
        device_id,
        &data.respond.session_orgs,
        &data.respond.device_orgs,
    ) || (owns_unassigned(org, server_org, local)
        && !data.respond.session_orgs.contains_key(session_id)
        && !data.respond.device_orgs.contains_key(device_id))
}

pub(super) fn tenant_evidence(
    data: &StoreData,
    ctx: &SingleCtx,
    server_org: &OrgId,
    local: bool,
) -> StoreData {
    let org = ctx.organisation_id().as_str();
    let server_org = server_org.as_str();
    let owns_unassigned = owns_unassigned(org, server_org, local);
    let owns = |session: &str, device: &str| {
        org_owns_record(data, org, server_org, session, device, local)
    };
    let mut scoped = StoreData {
        packs: data.packs_for(org).to_vec(),
        privacy: data.org_privacy(org).clone(),
        kill_switch: data.kill_switch_for(org).clone(),
        integrations: data.integrations_for(org).to_vec(),
        operator_ceiling: data.operator_ceiling.clone(),
        ..StoreData::default()
    };
    scoped.devices.extend(
        data.devices
            .iter()
            .filter(|d| org_owns_device(data, org, server_org, &d.id, local))
            .cloned(),
    );
    scoped.attempts.extend(
        data.attempts
            .iter()
            .filter(|r| owns(&r.session_id, &r.device_id))
            .cloned(),
    );
    scoped.receipts.extend(
        data.receipts
            .iter()
            .filter(|r| owns(&r.session_id, &r.device_id))
            .cloned(),
    );
    scoped.approvals.extend(
        data.approvals
            .iter()
            .filter(|r| owns(&r.session_id, &r.device_id))
            .cloned(),
    );
    scoped.grants.extend(
        data.grants
            .iter()
            .filter(|r| owns(&r.session_id, &r.device_id))
            .cloned(),
    );
    scoped.findings.extend(
        data.findings
            .iter()
            .filter(|r| owns(&r.session_id, &r.device_id))
            .cloned(),
    );
    let owned_users: std::collections::BTreeSet<&str> = scoped
        .devices
        .iter()
        .filter_map(|d| d.user_id.as_deref())
        .chain(scoped.attempts.iter().filter_map(|a| a.user_id.as_deref()))
        .collect();
    let foreign_users: std::collections::BTreeSet<&str> = data
        .devices
        .iter()
        .filter(|d| !org_owns_device(data, org, server_org, &d.id, local))
        .filter_map(|d| d.user_id.as_deref())
        .chain(
            data.attempts
                .iter()
                .filter(|r| !owns(&r.session_id, &r.device_id))
                .filter_map(|a| a.user_id.as_deref()),
        )
        .collect();
    scoped.user_directory.extend(
        data.user_directory
            .iter()
            .filter(|u| {
                let id = u.id.as_str();
                owned_users.contains(id) || (owns_unassigned && !foreign_users.contains(id))
            })
            .cloned(),
    );
    scoped
}

pub(super) fn tenant_evidence_for_org(
    data: &StoreData,
    org_id: &str,
    server_org: &str,
    local: bool,
) -> StoreData {
    let Ok(server_org_id) = OrgId::new(server_org) else {
        return StoreData::default();
    };
    grdr_ports::OrgId::new(org_id)
        .map(|id| tenant_evidence(data, &SingleCtx::new(id), &server_org_id, local))
        .unwrap_or_default()
}

impl AppState {
    pub(crate) fn outbox_mode(&self) -> OutboxMode {
        match self.backend {
            StorageBackend::Memory if self.ephemeral_outbox => OutboxMode::Ephemeral,
            StorageBackend::Memory => OutboxMode::Disabled,
            StorageBackend::Disk(_) => OutboxMode::Embedded,
            StorageBackend::Ha { .. } | StorageBackend::Distributed { .. } => OutboxMode::Shared,
        }
    }

    pub(crate) async fn apply_shared_outbox_config(&self) -> Result<(), CodedError> {
        if self.outbox_mode() != OutboxMode::Shared {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Applying shared delivery settings requires HA or Distributed storage.",
                "Select the shared server storage profile.",
            ));
        }
        OutboxWorker::apply_shared_declaration(self).await
    }

    pub async fn provision_outbox_secret(
        &self,
        org_and_key: &str,
        value: &str,
    ) -> Result<(), CodedError> {
        let Some((org, key)) = org_and_key.split_once(':') else {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Outbox secret target must be ORG:KEY.",
                "Pass the organisation and the SecretRef key separated by a colon.",
            ));
        };
        let org_id = self::outbox::bootstrap::resolve_org_id(org)?;
        OutboxWorker::for_app_state(self)?
            .provision_secret(&org_id, key, value)
            .await
    }

    /// Starts the delivery worker for a newly opened organisation, first bringing the
    /// destinations file's egress settings into force, each change audited before it is saved.
    pub async fn start_organisation_outbox_delivery(&self) -> Result<(), CodedError> {
        if !self
            .organisation_directory
            .current(self.org_id())?
            .is_some_and(|org| org.has_tenant_data())
        {
            return Ok(());
        }
        if self.outbox_mode() == OutboxMode::Disabled {
            self.start_outbox_delivery(None);
            return Ok(());
        }
        let worker = OutboxWorker::for_app_state(self)?;
        if self.outbox_mode() != OutboxMode::Shared {
            self.apply_egress_settings(&worker, worker.declared_egress(), DESTINATIONS_FILE_ACTOR)
                .await?;
        }
        self.start_outbox_delivery(Some(&worker));
        Ok(())
    }
    /// Records the store as it is now, so only records written after startup reach destinations.
    pub async fn start_event_feed(&self) -> Result<(), CodedError> {
        let data = self.inner.read().await;
        self.feed.baseline(&data)
    }

    pub async fn export_compliance_artifact(
        &self,
        format: &str,
        auth: &AuthContext,
    ) -> Result<ExportComplianceArtifactResponse, CodedError> {
        if auth.plane != AuthPlane::Console {
            return Err(console_export_required());
        }
        let now = Timestamp::now();
        let format_norm = format.trim().to_ascii_lowercase();
        let loaded = load_embedded_compliance_pack().map_err(comply_to_coded)?;
        let registry = &loaded.registry;
        let org_id = self::outbox::bootstrap::resolve_org_id(&auth.tenant_id)?;
        let local = self.outbox_mode() != OutboxMode::Shared;
        let lake_result = match &self.storage {
            _ if !local || &org_id != self.org_id() => Ok(None),
            Some(s) => match s.lake_manifest() {
                Ok(manifest) => Ok(manifest),
                Err(_) => Err(()),
            },
            None => Ok(None),
        };

        let (items, mut guard) = {
            let mut g = self.inner.write().await;
            ensure_compliance_seeded_for(&mut g, &auth.tenant_id, now);
            let scoped = tenant_evidence(&g, &SingleCtx::new(org_id), self.org_id(), local);
            let evaluated = evaluate_live_evidence_with_lake(
                &scoped,
                &self.signing_key,
                &auth.tenant_id,
                lake_result.as_ref().map(Option::as_ref).map_err(|_| ()),
                now,
            )?;
            (evaluated, g)
        };

        let (filename, content_type, payload, oscal_version) = match format_norm.as_str() {
            "oscal-component" | "oscal_component" => {
                let doc = export_component_definition(
                    registry,
                    "Guardrails ADR Control Definition",
                    &loaded.manifest.version,
                    now,
                );
                let json = serde_json::to_string_pretty(&doc).map_err(|e| {
                    CodedError::new(
                        CODE_INVALID_INPUT,
                        format!("Failed encoding OSCAL component definition: {e}"),
                        "Retry OSCAL export.",
                    )
                })?;
                validate_oscal_component_json(&json).map_err(comply_to_coded)?;
                (
                    "guardrails-oscal-component-definition.json".to_owned(),
                    "application/json".to_owned(),
                    json,
                    grdr_comply::oscal::OSCAL_VERSION.to_owned(),
                )
            }
            "oscal-assessment" | "oscal_assessment" => {
                let doc = export_assessment_results(&auth.tenant_id, &items, now)
                    .map_err(comply_to_coded)?;
                let json = serde_json::to_string_pretty(&doc).map_err(|e| {
                    CodedError::new(
                        CODE_INVALID_INPUT,
                        format!("Failed encoding OSCAL assessment results: {e}"),
                        "Retry OSCAL assessment export.",
                    )
                })?;
                validate_oscal_assessment_json(&json).map_err(comply_to_coded)?;
                (
                    "guardrails-oscal-assessment-results.json".to_owned(),
                    "application/json".to_owned(),
                    json,
                    grdr_comply::oscal::OSCAL_VERSION.to_owned(),
                )
            }
            "csv" => (
                "guardrails-compliance-evidence.csv".to_owned(),
                "text/csv".to_owned(),
                export_evidence_csv(&items),
                "1.0".to_owned(),
            ),
            "markdown" | "md" => (
                "guardrails-compliance-evidence.md".to_owned(),
                "text/markdown".to_owned(),
                export_evidence_markdown(&auth.tenant_id, &items),
                "1.0".to_owned(),
            ),
            _ => {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    format!("Unsupported compliance export format `{format_norm}`."),
                    "Use oscal-component, oscal-assessment, csv, or markdown.",
                ));
            }
        };

        let digest = sha256_hex(payload.as_bytes());
        let short_dig: String = digest.chars().take(12).collect();
        let actor_label = auth.principal_id.clone();

        if let Some(comp) = guard.compliance_mut(&auth.tenant_id) {
            comp.disclosures.insert(
                0,
                DisclosureRecord {
                    id: format!("disc_{}", Uuid::now_v7().simple()),
                    organisation: auth.tenant_id.clone(),
                    kind: "export".to_owned(),
                    actor: actor_label.clone(),
                    target_ref: filename.clone(),
                    legal_basis: "Audit and regulator evidence disclosure".to_owned(),
                    timestamp: now.to_string(),
                    quarter: format_utc_quarter(now),
                    summary: format!("Exported {filename} ({format_norm}, sha256:{short_dig})"),
                },
            );
        }
        push_compliance_audit(
            &mut guard,
            &auth.tenant_id,
            now,
            "compliance.artifact.exported",
            actor_label,
            format!("Exported {filename}"),
            format_norm.clone(),
        );
        self.persist_store(&mut guard)?;

        Ok(ExportComplianceArtifactResponse {
            format: format_norm,
            filename,
            content_type,
            payload,
            oscal_version,
            digest,
        })
    }

    pub async fn push_grc_evidence(
        &self,
        target_raw: &str,
        auth: &AuthContext,
    ) -> Result<PushGrcEvidenceResponse, CodedError> {
        if auth.plane != AuthPlane::Console {
            return Err(console_export_required());
        }
        if self.outbox_mode() == OutboxMode::Disabled {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "The delivery worker is disabled with memory storage.",
                "Pass --ephemeral-outbox to acknowledge that deliveries are lost on restart, or use persistent storage.",
            ));
        }
        let now = Timestamp::now();
        let target_norm = target_raw.trim().to_ascii_lowercase();
        let target = match target_norm.as_str() {
            "ciso-assistant" | "ciso_assistant" => GrcTarget::CisoAssistant,
            "probo" => GrcTarget::Probo,
            _ => {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    format!("Unknown GRC target `{target_norm}`."),
                    "Choose ciso-assistant or probo.",
                ));
            }
        };

        let org_id = self::outbox::bootstrap::resolve_org_id(&auth.tenant_id)?;
        let ctx = SingleCtx::new(org_id.clone());
        let local = self.outbox_mode() != OutboxMode::Shared;
        let lake_result = match &self.storage {
            _ if !local || &org_id != self.org_id() => Ok(None),
            Some(s) => match s.lake_manifest() {
                Ok(manifest) => Ok(manifest),
                Err(_) => Err(()),
            },
            None => Ok(None),
        };
        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);
        let evidence = tenant_evidence(&guard, &ctx, self.org_id(), local);
        let evaluated = evaluate_live_evidence_with_lake(
            &evidence,
            &self.signing_key,
            &auth.tenant_id,
            lake_result.as_ref().map(Option::as_ref).map_err(|_| ()),
            now,
        )?;
        let evidence_bytes = serde_json::to_vec(&evaluated).map_err(|e| {
            CodedError::new(
                CODE_INVALID_INPUT,
                format!("Failed canonicalizing compliance evidence: {e}"),
                "Verify evidence queries and retry.",
            )
        })?;
        let evidence_digest = sha256_hex(&evidence_bytes);

        let blocked_count = u64::try_from(
            evidence
                .receipts
                .iter()
                .filter(|r| matches!(r.verdict, Verdict::Deny))
                .count(),
        )
        .unwrap_or(0);
        let assurance_level = evidence
            .devices
            .iter()
            .flat_map(|d| d.agents.iter())
            .map(|a| a.assurance_level)
            .min()
            .unwrap_or(AssuranceLevel::Al0Inventoried);
        let finding_count = u64::try_from(evidence.findings.len()).unwrap_or(0);
        let envelope = build_grc_evidence_push(
            target,
            &GrcEvidenceInput {
                organization_id: auth.tenant_id.clone(),
                control_id: "CC7.2".to_owned(),
                framework: "aicpa-tsc-2017".to_owned(),
                control_title: "Tamper-evident monitoring of security events".to_owned(),
                summary: format!(
                    "Evidence digest prepared: {finding_count} findings, {blocked_count} denied actions"
                ),
                assurance_level,
                finding_count,
                blocked_count,
                evidence_digest,
                collected_at: now,
                artifact_refs: vec![
                    "cap.preexec.enforce".to_owned(),
                    "cap.receipts.signed".to_owned(),
                ],
            },
        )
        .map_err(|e| {
            CodedError::new(
                CODE_INVALID_INPUT,
                e.to_string(),
                "Verify GRC payload fields.",
            )
        })?;

        let preview = serde_json::to_string_pretty(&envelope).map_err(|e| {
            CodedError::new(
                CODE_INVALID_INPUT,
                format!("Failed encoding GRC envelope preview: {e}"),
                "Verify GRC payload fields.",
            )
        })?;
        let envelope_id = envelope.dedup_key.clone();
        let worker = OutboxWorker::for_app_state(self)?;
        push_compliance_audit(
            &mut guard,
            &auth.tenant_id,
            now,
            "compliance.grc.requested",
            auth.principal_id.clone(),
            format!("GRC evidence delivery requested for envelope {envelope_id}"),
            target_norm.clone(),
        );
        self.persist_store(&mut guard)?;
        drop(guard);

        let _job_id = worker.enqueue_dispatch(
            &target_norm,
            &envelope_id,
            &auth.tenant_id,
            OutboxDispatchPayload::GrcEnvelope(envelope),
        )?;

        let snap = worker.snapshot_destination(&org_id, &target_norm);
        let summary = if snap.configured && !snap.paused {
            format!(
                "Signed GRC evidence envelope {envelope_id} queued for delivery to {target_norm}"
            )
        } else {
            format!(
                "Signed GRC evidence envelope {envelope_id} queued for {target_norm} (awaiting a configured destination)"
            )
        };
        let outbox_state = "queued".to_owned();

        let circuit_state = match snap.circuit_state {
            grdr_integrations::outbox::CircuitState::Closed { .. } => "closed".to_owned(),
            grdr_integrations::outbox::CircuitState::Open { .. } => "open".to_owned(),
            grdr_integrations::outbox::CircuitState::HalfOpen { .. } => "half_open".to_owned(),
        };
        Ok(PushGrcEvidenceResponse {
            target: target_norm,
            envelope_id,
            outbox_state,
            circuit_state,
            summary,
            payload_preview: preview,
        })
    }
}

fn console_export_required() -> CodedError {
    CodedError::new(
        CODE_POLICY_DENIED,
        "Exporting evidence requires the organisation Console.",
        "Use an organisation Console credential with export access.",
    )
}
