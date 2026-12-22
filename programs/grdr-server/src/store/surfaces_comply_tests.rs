// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_comply::{
    HoldNotice, HoldScope, HoldsLedger, NoticeLocale, PlaceHoldInput, PrivacyCeilingProfile,
    SubjectRequestKind, SubjectRequestLifecycle as ComplySubjectLifecycle, format_utc_quarter,
    validate_oscal_assessment_json, validate_oscal_component_json,
};
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, ControlPoint,
    DecisionReceipt, Device, Finding, FindingClass, FindingLifecycle, FindingSeverity, Grant,
    GrantScope, IdentityMode, InstallProfile, ProvenanceSource, SpanKind, Verdict,
};
use grdr_ports::LakeQueryIr;
use grdr_proto::api::operator::StageConfigRevisionRequest;
use grdr_proto::api::surfaces::{
    ApproveLegalHoldRequest, ApproveReidentificationRequest, CreateLegalHoldRequest,
    RequestReidentificationRequest, UpdateCompliancePolicyRequest,
};

use super::super::AppState;
use super::super::StorageBackend;
use super::super::surfaces_comply_seed::ensure_compliance_seeded_for;
use super::super::surfaces_types::{ReidLifecycle, ReidentificationRecord};
use super::super::users::DirectoryUserRecord;
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion};

fn test_auth(tenant_id: &str, principal_id: &str) -> AuthContext {
    AuthContext {
        principal_id: principal_id.to_owned(),
        tenant_id: tenant_id.to_owned(),
        plane: AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: vec!["privacy-officer".to_owned()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    }
}

fn test_scratch_dir(tag: &str) -> std::path::PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .or_else(|| std::env::var_os("HOME"))
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join(format!("{tag}-{}", Uuid::now_v7().simple()))
}

#[tokio::test]
async fn compliance_honesty_lag_not_evaluable_and_works_council_drill_down() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let ws = state.get_compliance_workspace("org-default").await;
    assert!(ws.legal_holds.is_empty());
    assert!(ws.subject_requests.is_empty());
    assert!(ws.reid_requests.is_empty());
    assert!(ws.disclosures.is_empty());
    assert!(ws.connectors.iter().all(|c| c.delivered_items == 0));
    assert!(ws.evidence_items.iter().all(|e| e.result == "not-met"));
    assert_eq!(
        ws.disclosure_metrics.as_ref().map(|m| m.quarter.as_str()),
        Some(format_utc_quarter(Timestamp::now()).as_str())
    );

    // Un-receipted attempt aged > 300s drives pipeline lag -> `not-evaluable`.
    let stale_ts =
        Timestamp::from_second(Timestamp::now().as_second().saturating_sub(600)).unwrap();
    {
        let mut g = state.inner.write().await;
        g.attempts.push(ActionAttempt {
            id: "att-lag-1".into(),
            session_id: "sess-lag".into(),
            device_id: "dev-lag".into(),
            device_name: "host-lag".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "echo hi".into(),
            summary: "Lagging attempt".into(),
            timestamp: stale_ts,
            user_id: None,
            user_display: None,
            turn_index: 1,
            span_id: None,
            parent_span_id: None,
            span_kind: SpanKind::ExecuteTool,
            duration_ms: 10,
            provenance: ProvenanceSource::Observed,
            secondary_actions: vec![],
            skill_used: None,
            compaction: false,
            ..Default::default()
        });
    }
    let lagged = state.get_compliance_workspace("org-default").await;
    assert!(
        lagged
            .evidence_items
            .iter()
            .all(|e| e.result == "not-evaluable")
    );

    // Works-council mode enforces purpose-bound drill-down with audit.access logging.
    let auth = test_auth("org-default", "responder@acme.example");
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "works-council".into(),
                presets: vec!["default".into()],
                override_legal_basis: None,
                capture_level: Some("metadata-and-signals".into()),
            },
            &auth,
        )
        .await
        .unwrap();
    assert!(
        state
            .validate_and_log_drill_down("prn_alice", None, None, "check", &auth)
            .await
            .is_err()
    );
    // Non-existent or resolved incident/finding IDs are rejected fail-closed.
    assert!(
        state
            .validate_and_log_drill_down(
                "prn_alice",
                Some("inc-42"),
                None,
                "Check fake incident",
                &auth,
            )
            .await
            .is_err()
    );

    let open_fnd_id = "fnd-drill-open".to_owned();
    let resolved_fnd_id = "fnd-drill-closed".to_owned();
    {
        let mut g = state.inner.write().await;
        let now = Timestamp::now();
        g.findings.push(Finding {
            organisation: None,
            id: open_fnd_id.clone(),
            session_id: "sess-drill-open".into(),
            device_id: "dev-drill".into(),
            device_name: "host-drill".into(),
            agent_name: "claude-code".into(),
            class: FindingClass::Threat,
            finding_class_other: None,
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: "Active secret leak".into(),
            summary: "Open drill-down test finding".into(),
            target: ".env".into(),
            detected_at: now,
        });
        g.findings.push(Finding {
            organisation: None,
            id: resolved_fnd_id.clone(),
            session_id: "sess-drill-closed".into(),
            device_id: "dev-drill".into(),
            device_name: "host-drill".into(),
            agent_name: "claude-code".into(),
            class: FindingClass::Threat,
            finding_class_other: None,
            severity: FindingSeverity::Low,
            lifecycle: FindingLifecycle::Resolved,
            rule_id: None,
            title: "Resolved leak".into(),
            summary: "Closed finding".into(),
            target: ".env".into(),
            detected_at: now,
        });
        state.persist_store(&mut g).unwrap();
    }
    let live_incidents = state.incidents_for("org-default").await;
    let open_inc = live_incidents
        .iter()
        .find(|inc| inc.session_id == "sess-drill-open")
        .expect("open incident");
    let closed_inc = live_incidents
        .iter()
        .find(|inc| inc.session_id == "sess-drill-closed")
        .expect("closed incident");
    assert!(
        state
            .validate_and_log_drill_down(
                "prn_alice",
                Some(&closed_inc.id),
                None,
                "Closed incident",
                &auth,
            )
            .await
            .is_err()
    );
    assert!(
        state
            .validate_and_log_drill_down(
                "prn_alice",
                None,
                Some(&resolved_fnd_id),
                "Closed finding",
                &auth,
            )
            .await
            .is_err()
    );

    let rec = state
        .validate_and_log_drill_down(
            "prn_alice",
            Some(&open_inc.id),
            None,
            "Contain leaked credential",
            &auth,
        )
        .await
        .unwrap();
    assert_eq!(rec.audit_kind, "audit.access");
    let rec_fnd = state
        .validate_and_log_drill_down(
            "prn_alice",
            None,
            Some(&open_fnd_id),
            "Triage open finding",
            &auth,
        )
        .await
        .unwrap();
    assert_eq!(rec_fnd.audit_kind, "audit.access");
}

#[tokio::test]
async fn server_dsar_hold_deferral_release_and_parquet_lake_erasure_cascade() {
    let dir = test_scratch_dir("grdr-comply-dsar-lake");
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let now = Timestamp::now();
    let now_ms = now.as_millisecond();
    let auth = test_auth("org-default", "dpo@acme.example");

    {
        let mut g = state.inner.write().await;
        ensure_compliance_seeded_for(&mut g, "org-default", now);
        g.user_directory.push(DirectoryUserRecord {
            id: "usr-eva".into(),
            display_name: "Eva".into(),
            email: "eva@acme.example".into(),
            department: "Security".into(),
            idp_source: "scim".into(),
            pseudonym_id: "prn_eva_01".into(),
        });
        g.devices.push(Device {
            id: "dev-eva".into(),
            hostname: "eva-mbp".into(),
            os: "macOS".into(),
            arch: "arm64".into(),
            install_profile: InstallProfile::Protected,
            daemon_version: "0.1.0".into(),
            online: true,
            hook_effective: true,
            agents: vec![],
            mcp_servers: vec![],
            artifacts: vec![],
            user_id: Some("usr-eva".into()),
            user_display: Some("Eva".into()),
            last_seen: now,
            public_key: None,
            last_refusal: None,
        });
        g.attempts.push(ActionAttempt {
            id: "att-eva-1".into(),
            session_id: "sess-eva-01".into(),
            device_id: "dev-eva".into(),
            device_name: "eva-mbp".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "secret prompt payload".into(),
            summary: "Read secret file".into(),
            timestamp: now,
            user_id: Some("usr-eva".into()),
            user_display: Some("Eva".into()),
            turn_index: 1,
            span_id: None,
            parent_span_id: None,
            span_kind: SpanKind::ExecuteTool,
            duration_ms: 15,
            provenance: ProvenanceSource::Mediated,
            secondary_actions: vec![],
            skill_used: None,
            compaction: false,
            ..Default::default()
        });
        g.receipts.push(DecisionReceipt {
            receipt_id: "rcp-eva-1".into(),
            attempt_id: "att-eva-1".into(),
            session_id: "sess-eva-01".into(),
            device_id: "dev-eva".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "secret prompt payload".into(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: "Allowed read of secret.txt".into(),
            next_step: "Open secret.txt".into(),
            receipt_digest: "dig-eva".into(),
            decided_at: now,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        });
        g.approvals.push(ApprovalRequest {
            organisation: None,
            requested_by: None,
            id: "apr-eva-1".into(),
            receipt_id: "rcp-eva-1".into(),
            session_id: "sess-eva-01".into(),
            device_id: "dev-eva".into(),
            device_name: "eva-mbp".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            target: "secret.txt".into(),
            rule_id: "r1".into(),
            rule_title: "Read secret".into(),
            required_grade: ApprovalGrade::G1,
            reason: "Eva needs secret.txt".into(),
            requested_at: now,
            state: ApprovalState::Approved {
                grant_id: "gr-eva-1".into(),
                scope: GrantScope::Once,
                decided_at: now,
                note: "Approved for Eva".into(),
            },
        });
        g.grants.push(Grant {
            grant_id: "gr-eva-1".into(),
            rule_id: "r1".into(),
            session_id: "sess-eva-01".into(),
            device_id: "dev-eva".into(),
            action_class: ActionClass::FileRead,
            target_pattern: "secret.txt".into(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: None,
            remaining_uses: Some(1),
            note: "Eva secret grant".into(),
            key_id: None,
            signature: None,
        });
        g.findings.push(Finding {
            organisation: None,
            id: "fnd-eva-1".into(),
            session_id: "sess-eva-01".into(),
            device_id: "dev-eva".into(),
            device_name: "eva-mbp".into(),
            agent_name: "claude-code".into(),
            class: FindingClass::Threat,
            finding_class_other: None,
            severity: FindingSeverity::Medium,
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: "Eva opened secret.txt".into(),
            summary: "Eva summary".into(),
            target: "secret.txt".into(),
            detected_at: now,
        });

        let mut ledger = HoldsLedger::default();
        let hold = ledger
            .place_hold(PlaceHoldInput {
                organisation: "org-default".into(),
                scope: HoldScope {
                    pseudonyms: vec!["prn_eva_01".into()],
                    session_ids: vec![],
                    incident_id: None,
                    classes: vec!["decision".into(), "audit".into()],
                    from: None,
                    to: None,
                },
                matter_ref: "MATTER-EVA-9".into(),
                reason: "Hold while preserving incident chain".into(),
                created_by: "dpo@acme.example".into(),
                approvers: vec!["dpo@acme.example".into(), "owner@acme.example".into()],
                created_at: now,
                review_by: Timestamp::from_second(now.as_second() + 30 * 86_400).unwrap(),
                notice: HoldNotice::Deferred {
                    until: Timestamp::from_second(now.as_second() + 14 * 86_400).unwrap(),
                    renewals: 0,
                },
            })
            .unwrap();
        if let Some(comp) = g.compliance_mut("org-default") {
            comp.legal_holds.push(hold.clone());
            if state.storage.is_some() {
                state
                    .place_lake_hold(
                        &grdr_ports::OrgId::new("org-default").unwrap(),
                        &grdr_ports::LegalHoldRequest {
                            hold_id: hold.hold_id.clone(),
                            scope: grdr_ports::LegalHoldScope {
                                tables: Vec::new(),
                                day_start: None,
                                day_end: None,
                                device_ids: Vec::new(),
                                root_session_ids: hold.scope.session_ids.clone(),
                            },
                            reason: hold.reason.clone(),
                            incident_ref: Some(hold.matter_ref.clone()),
                            created_by: hold.created_by.clone(),
                            created_at_ms: hold.created_at.as_millisecond(),
                            expires_at_ms: Some(hold.review_by.as_millisecond()),
                        },
                    )
                    .unwrap();
                comp.synced_lake_holds.insert(hold.hold_id.clone());
            }
            comp.reid_requests.push(ReidentificationRecord {
                request_id: "reid-iso-other".into(),
                organisation: "org-other".into(),
                pseudonym_id: "prn_eva_01".into(),
                requester: "other@other.example".into(),
                reason: "Other org".into(),
                legal_basis: "Art. 6(1)(f)".into(),
                status: ReidLifecycle::Approved,
                approvers: vec!["a@other.example".into(), "b@other.example".into()],
                quorum_evidence: Vec::new(),
                resolved_identity: Some("Other Eva".into()),
                created_at: now.to_string(),
                resolved_at: Some(now.to_string()),
            });
            comp.reid_requests.push(ReidentificationRecord {
                request_id: "reid-same-org".into(),
                organisation: "org-default".into(),
                pseudonym_id: "prn_eva_01".into(),
                requester: "dpo@acme.example".into(),
                reason: "Same org".into(),
                legal_basis: "Art. 6(1)(f)".into(),
                status: ReidLifecycle::Approved,
                approvers: vec!["dpo@acme.example".into(), "owner@acme.example".into()],
                quorum_evidence: Vec::new(),
                resolved_identity: Some("Eva <eva@acme.example>".into()),
                created_at: now.to_string(),
                resolved_at: Some(now.to_string()),
            });
        }
    }

    let payload = br#"{"receipt_id":"rcp_eva_1","session_id":"sess-eva-01","target":"secret prompt payload","content":"sensitive"}"#;
    state
        .storage
        .as_ref()
        .unwrap()
        .append_and_commit_event("dev-eva", payload)
        .unwrap();
    let flushed = state.flush_lake(now_ms.saturating_add(1_000)).unwrap();
    assert!(flushed.rows_flushed >= 1);

    // Held erasure stays PendingHeld and does not disclose deferred hold IDs.
    let held_exec = state
        .execute_server_subject_request(SubjectRequestKind::Erasure, "eva@acme.example", &auth)
        .await
        .unwrap();
    assert!(matches!(
        held_exec.record.lifecycle,
        ComplySubjectLifecycle::PendingHeld {
            disclose_hold: false,
            ..
        }
    ));

    // Releasing the legal hold via release_legal_hold triggers atomic post-hold DSAR cascade.
    let hid = {
        let g = state.inner.read().await;
        g.compliance_for("org-default")
            .unwrap()
            .legal_holds
            .first()
            .unwrap()
            .hold_id
            .clone()
    };
    let owner_auth = test_auth("org-default", "owner@acme.example");
    let (pending_release, pending_processed) = state
        .release_legal_hold(&hid, "Matter concluded", &auth)
        .await
        .unwrap();
    assert_eq!(pending_release.lifecycle, "pending_release");
    assert_eq!(pending_processed, 0);
    let (released_entry, processed) = state
        .release_legal_hold(&hid, "Matter concluded", &owner_auth)
        .await
        .unwrap();
    assert_eq!(released_entry.lifecycle, "released");
    assert_eq!(processed, 1);

    let g = state.inner.read().await;
    assert!(g.user_directory.is_empty());
    assert_eq!(
        g.attempts.first().unwrap().target,
        "[erased under GDPR Art. 17]"
    );
    assert_eq!(
        g.receipts.first().unwrap().reason,
        "[erased under GDPR Art. 17]"
    );
    assert_eq!(
        g.approvals.first().unwrap().target,
        "[erased under GDPR Art. 17]"
    );
    assert_eq!(
        g.grants.first().unwrap().target_pattern,
        "[erased under GDPR Art. 17]"
    );
    assert_eq!(
        g.findings.first().unwrap().title,
        "[erased under GDPR Art. 17]"
    );
    let comp = g.compliance_for("org-default").unwrap();
    assert_eq!(
        comp.subject_requests.first().unwrap().subject_ref,
        "[erased]"
    );
    assert_eq!(
        comp.reid_requests
            .iter()
            .find(|r| r.request_id == "reid-same-org")
            .unwrap()
            .pseudonym_id,
        "[unlinked]"
    );
    // Cross-tenant re-identification records must remain untouched.
    assert_eq!(
        comp.reid_requests
            .iter()
            .find(|r| r.request_id == "reid-iso-other")
            .unwrap()
            .pseudonym_id,
        "prn_eva_01"
    );
    drop(g);

    let timeline = state
        .query_lake(&LakeQueryIr::Timeline {
            root_session_id: "sess-eva-01".into(),
            time_window: None,
            include_content: true,
            limit: 10,
        })
        .unwrap();
    assert!(
        timeline
            .rows
            .iter()
            .all(|r| r.content_redacted || !r.columns.contains_key("content"))
    );

    // P8 k-anonymity rejects oversight report when approvals exist and distinct reviewers < 5, even if user_directory >= 5.
    {
        let mut g = state.inner.write().await;
        for idx in 0..5 {
            g.user_directory.push(DirectoryUserRecord {
                id: format!("usr-cohort-{idx}"),
                display_name: format!("User {idx}"),
                email: format!("u{idx}@acme.example"),
                department: "Eng".into(),
                idp_source: "scim".into(),
                pseudonym_id: format!("prn_cohort_{idx}"),
            });
        }
    }
    assert!(
        state
            .build_server_oversight_report("org-default")
            .await
            .is_err()
    );
    {
        let mut g = state.inner.write().await;
        let comp = g.compliance_mut("org-default").unwrap();
        for idx in 0..5 {
            comp.co_approver_group
                .push(format!("reviewer-{idx}@acme.example"));
        }
    }
    let oversight = state
        .build_server_oversight_report("org-default")
        .await
        .unwrap();
    assert_eq!(oversight.organisation, "org-default");

    let ropa = state
        .build_server_ropa("org-default", "Acme GmbH", "dpo@acme.example")
        .await
        .unwrap();
    assert_eq!(ropa.controller_name, "Acme GmbH");
    let restr = state
        .execute_server_subject_request(SubjectRequestKind::Restriction, "prn_cohort_1", &auth)
        .await
        .unwrap();
    assert!(!restr.exclusion_added.is_empty());
    let docs = state
        .build_server_privacy_docs("org-default", NoticeLocale::De)
        .await
        .unwrap();
    assert!(docs.worker_notice.title.contains("Datenschutzhinweis"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn policy_schedule_basis_works_council_quorum_and_lake_error_fail_closed() {
    let dir = test_scratch_dir("grdr-comply-quorum");
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let dpo_a = test_auth("org-default", "dpo-a@acme.example");
    let dpo_c = test_auth("org-default", "dpo-c@acme.example");
    let rep_b = test_auth("org-default", "council-rep@acme.example");
    let non_group = test_auth("org-default", "outsider@acme.example");

    // 1. Capture increase under Standard stays deferred until effective_at.
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "standard".into(),
                presets: vec!["default".into()],
                override_legal_basis: None,
                capture_level: Some("metadata-and-signals".into()),
            },
            &dpo_a,
        )
        .await
        .unwrap();
    {
        let mut g = state.inner.write().await;
        let comp = g.compliance_mut("org-default").unwrap();
        assert_eq!(comp.capture_level, "metadata-only");
        let pending = comp.pending_capture_change.as_mut().unwrap();
        pending.effective_at =
            Timestamp::from_second(Timestamp::now().as_second().saturating_sub(60))
                .unwrap()
                .to_string();
    }
    let _ = state.get_compliance_workspace("org-default").await;
    {
        let g = state.inner.read().await;
        let comp = g.compliance_for("org-default").unwrap();
        assert_eq!(comp.capture_level, "metadata-and-signals");
        assert!(comp.pending_capture_change.is_none());
    }

    // 2. Regulated preset requiring recorded legal basis fails closed without explicit basis.
    assert!(
        state
            .update_compliance_policy(
                UpdateCompliancePolicyRequest {
                    privacy_profile: "standard".into(),
                    presets: vec!["eu-ai-act-deployer".into()],
                    override_legal_basis: None,
                    capture_level: None,
                },
                &dpo_a,
            )
            .await
            .is_err()
    );
    let mut reg_map = BTreeMap::new();
    reg_map.insert("preset", "eu-ai-act-deployer");
    assert!(!reg_map.is_empty());
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "standard".into(),
                presets: vec!["eu-ai-act-deployer".into()],
                override_legal_basis: Some("EU AI Act Art. 26 deployer mandate".into()),
                capture_level: None,
            },
            &dpo_a,
        )
        .await
        .unwrap();

    // 3. WorksCouncil quorum requires co_approver_group across holds, re-id, and downgrade.
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "works-council".into(),
                presets: vec!["default".into()],
                override_legal_basis: None,
                capture_level: Some("metadata-only".into()),
            },
            &dpo_a,
        )
        .await
        .unwrap();
    {
        let mut g = state.inner.write().await;
        g.compliance_mut("org-default")
            .unwrap()
            .co_approver_group
            .push("council-rep@acme.example".into());
    }

    let pending_hold = state
        .create_legal_hold(
            CreateLegalHoldRequest {
                matter_ref: "M-WC-1".into(),
                reason: "WC hold".into(),
                pseudonym_or_session: "prn_wc_1".into(),
            },
            &dpo_a,
        )
        .await
        .unwrap();
    let outsider2 = test_auth("org-default", "outsider2@acme.example");
    let dpo_signed = state
        .approve_legal_hold(
            ApproveLegalHoldRequest {
                hold_id: pending_hold.hold_id.clone(),
                note: None,
            },
            &dpo_c,
        )
        .await
        .unwrap();
    assert_eq!(dpo_signed.lifecycle, "pending_quorum");
    let second_signed = state
        .approve_legal_hold(
            ApproveLegalHoldRequest {
                hold_id: pending_hold.hold_id.clone(),
                note: None,
            },
            &non_group,
        )
        .await
        .unwrap();
    assert_eq!(second_signed.lifecycle, "pending_quorum");
    assert!(
        state
            .approve_legal_hold(
                ApproveLegalHoldRequest {
                    hold_id: pending_hold.hold_id.clone(),
                    note: None,
                },
                &outsider2,
            )
            .await
            .is_err()
    );
    let active_hold = state
        .approve_legal_hold(
            ApproveLegalHoldRequest {
                hold_id: pending_hold.hold_id,
                note: None,
            },
            &rep_b,
        )
        .await
        .unwrap();
    assert_eq!(active_hold.lifecycle, "active");

    let reid_req = state
        .request_reidentification(
            RequestReidentificationRequest {
                pseudonym_id: "prn_wc_1".into(),
                reason: "Incident escalation".into(),
                legal_basis: "Art. 6(1)(f)".into(),
            },
            &dpo_a,
        )
        .await
        .unwrap();
    assert_eq!(reid_req.required_approvals, 3);
    assert!(
        state
            .approve_reidentification(
                ApproveReidentificationRequest {
                    request_id: reid_req.request_id.clone(),
                    note: None,
                },
                &non_group,
            )
            .await
            .is_ok()
    );
    let reid_two = state
        .approve_reidentification(
            ApproveReidentificationRequest {
                request_id: reid_req.request_id.clone(),
                note: None,
            },
            &dpo_c,
        )
        .await
        .unwrap();
    assert!(reid_two.resolved_identity.is_none());
    // Completing 3-approver quorum requires at least one co_approver_group member.
    assert!(
        state
            .approve_reidentification(
                ApproveReidentificationRequest {
                    request_id: reid_req.request_id.clone(),
                    note: None,
                },
                &outsider2,
            )
            .await
            .is_err()
    );
    let approved_reid = state
        .approve_reidentification(
            ApproveReidentificationRequest {
                request_id: reid_req.request_id,
                note: None,
            },
            &rep_b,
        )
        .await
        .unwrap();
    assert!(approved_reid.resolved_identity.is_some());

    // WorksCouncil -> Standard downgrade stages 1/3 and 2/3, binds parameters, and completes on 3rd co-approver call.
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "standard".into(),
                presets: vec!["default".into()],
                override_legal_basis: Some("DPO approved".into()),
                capture_level: None,
            },
            &dpo_a,
        )
        .await
        .unwrap();
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "standard".into(),
                presets: vec!["default".into()],
                override_legal_basis: Some("DPO approved".into()),
                capture_level: None,
            },
            &dpo_c,
        )
        .await
        .unwrap();
    {
        let g = state.inner.read().await;
        assert_eq!(
            g.effective_privacy_for("org-default").identity_mode,
            IdentityMode::Pseudonymous
        );
        assert_eq!(
            g.compliance_for("org-default").unwrap().privacy_profile,
            PrivacyCeilingProfile::WorksCouncil
        );
    }
    assert!(
        state
            .update_compliance_policy(
                UpdateCompliancePolicyRequest {
                    privacy_profile: "standard".into(),
                    presets: vec!["default".into()],
                    override_legal_basis: Some("Outsider attempt".into()),
                    capture_level: None,
                },
                &non_group,
            )
            .await
            .is_err()
    );
    // Mismatched parameters from co-approver must fail closed.
    assert!(
        state
            .update_compliance_policy(
                UpdateCompliancePolicyRequest {
                    privacy_profile: "standard".into(),
                    presets: vec!["default".into()],
                    override_legal_basis: Some("Substituted basis".into()),
                    capture_level: None,
                },
                &rep_b,
            )
            .await
            .is_err()
    );
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "standard".into(),
                presets: vec!["default".into()],
                override_legal_basis: Some("DPO approved".into()),
                capture_level: None,
            },
            &rep_b,
        )
        .await
        .unwrap();
    {
        let g = state.inner.read().await;
        assert_eq!(
            g.effective_privacy_for("org-default").identity_mode,
            IdentityMode::Named
        );
    }

    // 4. Corrupt lake manifest on disk fails closed -> evidence becomes not-evaluable.
    let manifest_path = dir.join("lake").join("manifest.json");
    if manifest_path.exists() {
        std::fs::write(&manifest_path, b"{corrupt").unwrap();
        let ws = state.get_compliance_workspace("org-default").await;
        assert!(
            ws.evidence_items
                .iter()
                .all(|e| e.result == "not-evaluable")
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn session_hold_notice_extension_operator_parity_and_oscal_validation_work() {
    let dir = test_scratch_dir("grdr-comply-b2-b4");
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let now = Timestamp::now();
    let dpo_a = test_auth("org-default", "dpo-a@acme.example");
    let rep_b = test_auth("org-default", "council-rep@acme.example");

    // 1. Server legal hold targeting a session ID populates scope.session_ids and blocks DSAR erasure + lake DEKs.
    {
        let mut g = state.inner.write().await;
        ensure_compliance_seeded_for(&mut g, "org-default", now);
        g.user_directory.push(DirectoryUserRecord {
            id: "usr-bob".into(),
            display_name: "Bob".into(),
            email: "bob@acme.example".into(),
            department: "Eng".into(),
            idp_source: "scim".into(),
            pseudonym_id: "prn_bob_01".into(),
        });
        g.devices.push(Device {
            id: "dev-bob".into(),
            hostname: "bob-mbp".into(),
            os: "macOS".into(),
            arch: "arm64".into(),
            install_profile: InstallProfile::Protected,
            daemon_version: "0.1.0".into(),
            online: true,
            hook_effective: true,
            agents: vec![],
            mcp_servers: vec![],
            artifacts: vec![],
            user_id: Some("usr-bob".into()),
            user_display: Some("Bob".into()),
            last_seen: now,
            public_key: None,
            last_refusal: None,
        });
        g.attempts.push(ActionAttempt {
            id: "att-bob-1".into(),
            session_id: "sess-bob-hold".into(),
            device_id: "dev-bob".into(),
            device_name: "bob-mbp".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "bob secret".into(),
            summary: "Bob summary".into(),
            timestamp: now,
            user_id: Some("usr-bob".into()),
            user_display: Some("Bob".into()),
            turn_index: 1,
            span_id: None,
            parent_span_id: None,
            span_kind: SpanKind::ExecuteTool,
            duration_ms: 10,
            provenance: ProvenanceSource::Mediated,
            secondary_actions: vec![],
            skill_used: None,
            compaction: false,
            ..Default::default()
        });
    }
    let proposed = state
        .create_legal_hold(
            CreateLegalHoldRequest {
                matter_ref: "M-SESS-1".into(),
                reason: "Session hold".into(),
                pseudonym_or_session: "sess-bob-hold".into(),
            },
            &dpo_a,
        )
        .await
        .unwrap();
    let counsel_c = test_auth("org-default", "dpo-c@acme.example");
    let _first = state
        .approve_legal_hold(
            ApproveLegalHoldRequest {
                hold_id: proposed.hold_id.clone(),
                note: None,
            },
            &counsel_c,
        )
        .await
        .unwrap();
    let active = state
        .approve_legal_hold(
            ApproveLegalHoldRequest {
                hold_id: proposed.hold_id,
                note: None,
            },
            &rep_b,
        )
        .await
        .unwrap();
    assert_eq!(active.scope_summary, "sess-bob-hold");
    let held_dsar = state
        .execute_server_subject_request(SubjectRequestKind::Erasure, "bob@acme.example", &dpo_a)
        .await
        .unwrap();
    assert!(matches!(
        held_dsar.record.lifecycle,
        ComplySubjectLifecycle::PendingHeld { .. }
    ));

    // Also queue a second DSAR under the same hold to exercise per-request H6 checkpointing on release.
    let held_dsar2 = state
        .execute_server_subject_request(SubjectRequestKind::Erasure, "prn_bob_01", &dpo_a)
        .await
        .unwrap();
    assert!(matches!(
        held_dsar2.record.lifecycle,
        ComplySubjectLifecycle::PendingHeld { .. }
    ));
    let (pending_rel, pending_reproc) = state
        .release_legal_hold(&active.hold_id, "Hold cleared", &dpo_a)
        .await
        .unwrap();
    assert_eq!(pending_rel.lifecycle, "pending_release");
    assert_eq!(pending_reproc, 0);
    let (_, reprocessed) = state
        .release_legal_hold(&active.hold_id, "Hold cleared", &rep_b)
        .await
        .unwrap();
    assert_eq!(reprocessed, 2);

    // 2. B3: Transitioning to WorksCouncil with a 7d Standard PendingCaptureChange extends notice to 14d.
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "standard".into(),
                presets: vec!["default".into()],
                override_legal_basis: None,
                capture_level: Some("metadata-and-signals".into()),
            },
            &dpo_a,
        )
        .await
        .unwrap();
    let before_ext = {
        let g = state.inner.read().await;
        g.compliance_for("org-default")
            .unwrap()
            .pending_capture_change
            .as_ref()
            .unwrap()
            .effective_at
            .parse::<Timestamp>()
            .unwrap()
    };
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "works-council".into(),
                presets: vec!["default".into()],
                override_legal_basis: None,
                capture_level: None,
            },
            &dpo_a,
        )
        .await
        .unwrap();
    {
        let g = state.inner.read().await;
        let pending = g
            .compliance_for("org-default")
            .unwrap()
            .pending_capture_change
            .as_ref()
            .unwrap();
        let after_ext = pending.effective_at.parse::<Timestamp>().unwrap();
        assert!(after_ext > before_ext);
        assert!(pending.notice_rule.contains("14d"));
    }

    // Reset back to Standard cleanly to verify D-70 isolation between Operator runtime config and
    // customer Compliance co-approver quorum.
    let (audit_before_operator, otlp_before_operator) = {
        let mut g = state.inner.write().await;
        g.org_privacy_mut("org-default").identity_mode = IdentityMode::Named;
        let comp = g.compliance_mut("org-default").unwrap();
        comp.privacy_profile = PrivacyCeilingProfile::Standard;
        comp.pending_capture_change = None;
        comp.co_approver_group = vec!["council-rep@acme.example".into()];
        (g.audit.len(), g.otlp_config.enabled)
    };

    // 3. Operator config revisions stay strictly isolated from customer privacy and Compliance state (D-70).
    let op_rev_eu = state
        .operator_plane
        .stage_config_revision(
            StageConfigRevisionRequest {
                capture_level: "metadata-only".into(),
                privacy_profile: "standard".into(),
                retention_preset: "eu-ai-act-deployer".into(),
                otlp_enabled: false,
                release_channel: "stable".into(),
                summary: "Operator metadata preset independent of tenant Compliance".into(),
            },
            &dpo_a,
            None,
        )
        .await
        .unwrap()
        .0;
    assert_eq!(op_rev_eu.config.unwrap().privacy_profile, "standard");

    let wc_rev = state
        .operator_plane
        .stage_config_revision(
            StageConfigRevisionRequest {
                capture_level: "metadata-only".into(),
                privacy_profile: "works-council".into(),
                retention_preset: "default".into(),
                otlp_enabled: !otlp_before_operator,
                release_channel: "stable".into(),
                summary: "Operator works-council profile".into(),
            },
            &dpo_a,
            None,
        )
        .await
        .unwrap()
        .0;
    state
        .operator_plane
        .apply_config_revision(&wc_rev.revision_id, &dpo_a, None)
        .await
        .unwrap();
    {
        // The operator's works-council profile and OTLP switch never touch tenant state or audit.
        let g = state.inner.read().await;
        assert_eq!(
            g.org_privacy("org-default").identity_mode,
            IdentityMode::Named
        );
        assert_eq!(
            g.compliance_for("org-default").unwrap().privacy_profile,
            PrivacyCeilingProfile::Standard
        );
        assert_eq!(g.audit.len(), audit_before_operator);
        assert_eq!(g.otlp_config.enabled, otlp_before_operator);
    }

    // Customer Compliance enforces its own WorksCouncil -> Standard co-approver quorum.
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "works-council".into(),
                presets: vec!["default".into()],
                override_legal_basis: Some("Works council agreement".into()),
                capture_level: None,
            },
            &dpo_a,
        )
        .await
        .unwrap();
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "standard".into(),
                presets: vec!["default".into()],
                override_legal_basis: Some("Quorum basis".into()),
                capture_level: None,
            },
            &dpo_a,
        )
        .await
        .unwrap();
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "standard".into(),
                presets: vec!["default".into()],
                override_legal_basis: Some("Quorum basis".into()),
                capture_level: None,
            },
            &counsel_c,
        )
        .await
        .unwrap();
    {
        let g = state.inner.read().await;
        assert_eq!(
            g.org_privacy("org-default").identity_mode,
            IdentityMode::Pseudonymous
        );
        assert_eq!(
            g.compliance_for("org-default").unwrap().privacy_profile,
            PrivacyCeilingProfile::WorksCouncil
        );
    }
    state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "standard".into(),
                presets: vec!["default".into()],
                override_legal_basis: Some("Quorum basis".into()),
                capture_level: None,
            },
            &rep_b,
        )
        .await
        .unwrap();
    {
        let g = state.inner.read().await;
        assert_eq!(
            g.org_privacy("org-default").identity_mode,
            IdentityMode::Named
        );
        assert_eq!(
            g.compliance_for("org-default").unwrap().privacy_profile,
            PrivacyCeilingProfile::Standard
        );
    }
    assert!(
        state.operator_plane.operator_audit_entries().is_ok(),
        "the signed operator ledger verifies across operator actions"
    );

    // 4. H4: OSCAL exports validate against strict structural validator.
    let comp_export = state
        .export_compliance_artifact("oscal-component", &dpo_a)
        .await
        .unwrap();
    validate_oscal_component_json(&comp_export.payload).unwrap();
    let assess_export = state
        .export_compliance_artifact("oscal-assessment", &dpo_a)
        .await
        .unwrap();
    validate_oscal_assessment_json(&assess_export.payload).unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

fn open_disk_org(dir: &std::path::Path, id: &str, owner: &str) -> AppState {
    let org_dir = crate::store::organisation::OrganisationDirectory::open_embedded(None).unwrap();
    let mut record = crate::store::organisation::Organisation::new(
        id,
        crate::store::organisation::OwnerOfRecord::Customer,
        owner.into(),
    )
    .unwrap();
    record.id = grdr_ports::OrgId::new(id).unwrap();
    org_dir.insert_initial(&record).unwrap();
    AppState::open_organisation(
        StorageBackend::Disk(dir.to_path_buf()),
        record,
        std::sync::Arc::new(org_dir),
        false,
    )
    .unwrap()
}

async fn apply_operator_profile(
    state: &AppState,
    auth: &AuthContext,
    capture_level: &str,
    privacy_profile: &str,
) {
    let rev = state
        .stage_config_revision(
            StageConfigRevisionRequest {
                capture_level: capture_level.to_owned(),
                privacy_profile: privacy_profile.to_owned(),
                retention_preset: "default".into(),
                otlp_enabled: false,
                release_channel: "stable".into(),
                summary: format!("Operator {privacy_profile}"),
            },
            auth,
            None,
        )
        .await
        .unwrap()
        .0;
    state
        .apply_config_revision(&rev.revision_id, auth, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn drill_down_enforces_active_operator_works_council_ceiling() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let auth = test_auth("org-default", "responder@acme.example");
    let _ = state.get_compliance_workspace("org-default").await;

    apply_operator_profile(&state, &auth, "metadata-and-signals", "standard").await;

    let baseline = state
        .validate_and_log_drill_down("prn_alice", None, None, "Baseline review", &auth)
        .await
        .unwrap();
    assert_eq!(baseline.audit_kind, "audit.access");

    // Raw tenant profile remains Standard while operator applies WorksCouncil.
    apply_operator_profile(&state, &auth, "metadata-only", "works-council").await;
    assert_eq!(
        state
            .inner
            .read()
            .await
            .compliance_for("org-default")
            .unwrap()
            .privacy_profile,
        PrivacyCeilingProfile::Standard
    );

    assert!(
        state
            .validate_and_log_drill_down("prn_alice", None, None, "Unscoped check", &auth)
            .await
            .is_err(),
        "operator WorksCouncil ceiling must block unscoped drill-down"
    );

    let open_fnd_id = "fnd-op-ceiling-open".to_owned();
    {
        let mut g = state.inner.write().await;
        g.findings.push(Finding {
            organisation: None,
            id: open_fnd_id.clone(),
            session_id: "sess-op-ceiling".into(),
            device_id: "dev-op".into(),
            device_name: "host-op".into(),
            agent_name: "claude-code".into(),
            class: FindingClass::Threat,
            finding_class_other: None,
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: "Active leak".into(),
            summary: "Open finding for operator ceiling drill-down test".into(),
            target: ".env".into(),
            detected_at: Timestamp::now(),
        });
    }
    let scoped = state
        .validate_and_log_drill_down(
            "prn_alice",
            None,
            Some(&open_fnd_id),
            "Triage open finding",
            &auth,
        )
        .await
        .unwrap();
    assert_eq!(scoped.audit_kind, "audit.access");

    apply_operator_profile(&state, &auth, "metadata-and-signals", "standard").await;
    assert!(
        state
            .validate_and_log_drill_down("prn_alice", None, None, "Standard restored", &auth)
            .await
            .is_ok()
    );

    state.mark_operator_ceiling_stale().await;
    assert!(
        state
            .validate_and_log_drill_down("prn_alice", None, None, "Blocked when stale", &auth)
            .await
            .is_err(),
        "stale operator ceiling must fall back fail-closed to WorksCouncil"
    );
}

#[tokio::test]
async fn multi_org_compliance_review_privacy_egress_and_feed_audits_are_org_scoped() {
    use grdr_egress::OrgEgressSettings;
    use grdr_model::{Mode, UpdatePrivacyConfigInput};
    use grdr_proto::api::surfaces::DecideReviewClusterRequest;

    use super::super::organisation_tests::FIXTURE_ID as DEFAULT_ORG;
    use super::super::surfaces_comply_seed::ensure_compliance_seeded_for;

    let other_org = "org_other";
    let dir = test_scratch_dir("grdr-multi-org-audit");
    let other_dir = test_scratch_dir("grdr-multi-org-audit-other");
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let other_state = open_disk_org(&other_dir, other_org, "rev-1@other.example");
    let now = Timestamp::now();
    let cluster_id = {
        let mut g = other_state.inner.write().await;
        g.respond
            .register_tenant_binding(other_org, Some("sess-rev-other"), Some("dev-other"))
            .unwrap();
        ensure_compliance_seeded_for(&mut g, other_org, now);
        g.user_directory.push(DirectoryUserRecord {
            id: "usr-other-target".into(),
            display_name: "Other Target".into(),
            email: "target@other.example".into(),
            department: "Eng".into(),
            idp_source: "scim".into(),
            pseudonym_id: "prn_other_01".into(),
        });
        g.attempts.push(ActionAttempt {
            id: "att-rev-other".into(),
            session_id: "sess-rev-other".into(),
            device_id: "dev-other".into(),
            device_name: "host-other".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "cat .env".into(),
            summary: "Watch hit".into(),
            timestamp: now,
            user_id: None,
            user_display: None,
            turn_index: 1,
            span_id: None,
            parent_span_id: None,
            span_kind: SpanKind::ExecuteTool,
            duration_ms: 5,
            provenance: ProvenanceSource::Observed,
            secondary_actions: vec![],
            skill_used: None,
            compaction: false,
            ..Default::default()
        });
        g.receipts.push(DecisionReceipt {
            receipt_id: "rcp-rev-other".into(),
            attempt_id: "att-rev-other".into(),
            session_id: "sess-rev-other".into(),
            device_id: "dev-other".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "cat .env".into(),
            verdict: Verdict::Allow,
            would_be: Some(Verdict::Deny),
            rule_id: Some("essentials.baseline-activity".into()),
            pack_id: None,
            mode_applied: Some(Mode::Watch),
            grant_id: None,
            reason: "Watch observation".into(),
            next_step: "Inspect".into(),
            receipt_digest: "dig-rev-other".into(),
            decided_at: now,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        });
        g.findings.push(Finding {
            organisation: Some(other_org.into()),
            id: "fnd-other-open".into(),
            session_id: "sess-rev-other".into(),
            device_id: "dev-other".into(),
            device_name: "host-other".into(),
            agent_name: "claude-code".into(),
            class: FindingClass::Threat,
            finding_class_other: None,
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: "Open finding".into(),
            summary: "Open".into(),
            target: "cat .env".into(),
            detected_at: now,
        });
        g.approvals.push(ApprovalRequest {
            organisation: Some(other_org.into()),
            requested_by: None,
            id: "apr-other-1".into(),
            receipt_id: "rcp-rev-other".into(),
            session_id: "sess-rev-other".into(),
            device_id: "dev-other".into(),
            device_name: "host-other".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            target: "cat .env".into(),
            rule_id: "essentials.baseline-activity".into(),
            rule_title: "Baseline".into(),
            required_grade: ApprovalGrade::G1,
            reason: "Review command".into(),
            requested_at: now,
            state: ApprovalState::Approved {
                grant_id: "gr-other-1".into(),
                scope: GrantScope::Once,
                decided_at: now,
                note: "Approved".into(),
            },
        });
        drop(g);
        let queue = other_state.list_review_queue(other_org, "all", "").await;
        queue.clusters[0].id.clone()
    };

    let auth_1 = test_auth(other_org, "rev-1@other.example");
    let auth_2 = test_auth(other_org, "rev-2@other.example");
    let auth_3 = test_auth(other_org, "rev-3@other.example");
    let auth_4 = test_auth(other_org, "rev-4@other.example");
    let auth_5 = test_auth(other_org, "rev-5@other.example");

    let hold = other_state
        .create_legal_hold(
            CreateLegalHoldRequest {
                matter_ref: "MATTER-OTHER-1".into(),
                reason: "Isolate audit entries".into(),
                pseudonym_or_session: "prn_other_01".into(),
            },
            &auth_1,
        )
        .await
        .unwrap();
    other_state
        .approve_legal_hold(
            ApproveLegalHoldRequest {
                hold_id: hold.hold_id.clone(),
                note: Some("Co-signed".into()),
            },
            &auth_2,
        )
        .await
        .unwrap();
    other_state
        .approve_legal_hold(
            ApproveLegalHoldRequest {
                hold_id: hold.hold_id,
                note: Some("Second co-sign".into()),
            },
            &auth_3,
        )
        .await
        .unwrap();

    let reid = other_state
        .request_reidentification(
            RequestReidentificationRequest {
                pseudonym_id: "prn_other_01".into(),
                reason: "Compliance review".into(),
                legal_basis: "Art. 6(1)(f)".into(),
            },
            &auth_3,
        )
        .await
        .unwrap();
    other_state
        .approve_reidentification(
            ApproveReidentificationRequest {
                request_id: reid.request_id,
                note: Some("First co-approval".into()),
            },
            &auth_4,
        )
        .await
        .unwrap();

    other_state
        .execute_server_subject_request(SubjectRequestKind::Restriction, "prn_other_01", &auth_1)
        .await
        .unwrap();
    other_state
        .export_compliance_artifact("oscal-component", &auth_1)
        .await
        .unwrap();
    other_state
        .update_compliance_policy(
            UpdateCompliancePolicyRequest {
                privacy_profile: "works-council".into(),
                presets: vec!["default".into()],
                override_legal_basis: None,
                capture_level: Some("metadata-and-signals".into()),
            },
            &auth_1,
        )
        .await
        .unwrap();
    let drill = other_state
        .validate_and_log_drill_down(
            "prn_other_01",
            None,
            Some("fnd-other-open"),
            "Investigate alert",
            &auth_1,
        )
        .await
        .unwrap();
    other_state
        .decide_review_cluster(
            DecideReviewClusterRequest {
                id: cluster_id,
                decision: "dismiss".into(),
                target_mode: None,
                note: Some("Reviewed".into()),
                actor: None,
            },
            &auth_5,
        )
        .await
        .unwrap();
    other_state
        .update_privacy_config_with_auth(
            UpdatePrivacyConfigInput {
                identity_mode: Some(IdentityMode::Pseudonymous),
                user_risk_scoring: Some(false),
                actor: Some("rev-5@other.example".into()),
            },
            &auth_5,
        )
        .await
        .unwrap();
    other_state
        .record_feed_audit(
            other_org,
            "feed.sync.test",
            "src-other",
            "Synced external feed".into(),
        )
        .await
        .unwrap();
    let changed_egress = other_state
        .apply_egress_declaration(
            vec![(
                other_org,
                OrgEgressSettings {
                    allowed_internal_ranges: vec!["127.0.0.0/8".into()],
                    ..OrgEgressSettings::default()
                },
            )],
            "egress-ops@other.example",
        )
        .await
        .unwrap();
    assert_eq!(changed_egress, 1);

    let g = state.inner.read().await;
    let other_g = other_state.inner.read().await;
    let other_audit = other_state.audit_snapshot_for(&other_g, other_org).unwrap();
    let default_audit = state.audit_snapshot_for(&g, DEFAULT_ORG).unwrap();
    assert!(!other_audit.is_empty());
    assert!(
        other_audit
            .iter()
            .all(|entry| entry.organisation.as_deref() == Some(other_org))
    );
    let expected_kinds = [
        "compliance.hold.proposed",
        "compliance.hold.created",
        "privacy.reidentification.requested",
        "privacy.reidentification.approved",
        "compliance.dsar.exclusion_recorded",
        "compliance.artifact.exported",
        "compliance.retention.updated",
        drill.audit_kind.as_str(),
        "review.dismiss",
        "privacy.config.updated",
        "feed.sync.test",
        "egress.settings.changed",
    ];
    for kind in expected_kinds {
        assert!(
            other_audit.iter().any(|entry| entry.kind == kind),
            "missing `{kind}` in audit_snapshot_for({other_org})"
        );
        assert!(
            !default_audit.iter().any(|entry| entry.kind == kind),
            "unexpected `{kind}` leaked into DEFAULT_ORG audit_snapshot_for"
        );
    }
    assert!(
        !default_audit
            .iter()
            .any(|entry| entry.organisation.as_deref() == Some(other_org))
    );
    drop(g);
    drop(other_g);

    let third_org = "org_third";
    let mut default_rx = state.live_tx.subscribe();
    let other_oversight = other_state
        .build_server_oversight_report(other_org)
        .await
        .unwrap();
    assert_eq!(other_oversight.organisation, other_org);
    assert_eq!(other_oversight.rule_class_stats.len(), 1);
    assert!(
        state.privacy_config_for(DEFAULT_ORG).await.identity_mode == IdentityMode::Named,
        "DEFAULT_ORG privacy must remain Named when {other_org} switched to Pseudonymous"
    );
    assert_eq!(
        state.privacy_config_for(third_org).await.identity_mode,
        IdentityMode::Named
    );

    let default_oversight_empty = state
        .build_server_oversight_report(DEFAULT_ORG)
        .await
        .expect("empty oversight report for DEFAULT_ORG");
    assert!(
        default_oversight_empty.rule_class_stats.is_empty(),
        "DEFAULT_ORG must not include approvals owned by {other_org}"
    );
    {
        let mut g = state.inner.write().await;
        ensure_compliance_seeded_for(&mut g, DEFAULT_ORG, now);
        let comp = g.compliance_mut(DEFAULT_ORG).unwrap();
        for idx in 0..5 {
            comp.co_approver_group
                .push(format!("default-reviewer-{idx}@acme.example"));
        }
    }
    let default_oversight_isolated = state
        .build_server_oversight_report(DEFAULT_ORG)
        .await
        .expect("oversight report with reviewers still excludes foreign org approvals");
    assert!(default_oversight_isolated.rule_class_stats.is_empty());

    let default_auth = test_auth(DEFAULT_ORG, "admin@default.example");
    let updated_default = state
        .update_privacy_config_with_auth(
            UpdatePrivacyConfigInput {
                identity_mode: Some(IdentityMode::Pseudonymous),
                user_risk_scoring: Some(false),
                actor: Some("admin@default.example".into()),
            },
            &default_auth,
        )
        .await
        .unwrap();
    assert_eq!(updated_default.identity_mode, IdentityMode::Pseudonymous);
    assert_eq!(
        state.privacy_config_for(third_org).await.identity_mode,
        IdentityMode::Named
    );
    let mut live_seen = Vec::new();
    while let Ok(ev) = default_rx.try_recv() {
        live_seen.push(ev);
    }
    assert!(
        live_seen.iter().all(|ev| ev.tenant == DEFAULT_ORG),
        "live events must match caller tenant"
    );

    drop(other_state);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&other_dir);
}

#[tokio::test]
async fn tenant_evidence_includes_baseline_packs_for_non_default_org() {
    use super::super::organisation_tests::{FIXTURE_ID as DEFAULT_ORG, tenant_with_id};

    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let beta_org = "org-beta";
    let now = Timestamp::now();
    let (beta_items, default_items) = {
        let guard = state.inner.read().await;
        assert!(!guard.packs.is_empty());
        assert!(!guard.packs_by_org.contains_key(beta_org));
        let beta_scoped = super::super::surfaces_exports::tenant_evidence_for_org(
            &guard,
            beta_org,
            state.org_id().as_str(),
            false,
        );
        assert_eq!(beta_scoped.packs, guard.packs);
        let default_scoped = super::super::surfaces_exports::tenant_evidence_for_org(
            &guard,
            DEFAULT_ORG,
            state.org_id().as_str(),
            true,
        );
        assert_eq!(beta_scoped.packs, default_scoped.packs);
        let b_items = super::super::surfaces_comply_helpers::evaluate_live_evidence_with_lake(
            &beta_scoped,
            &state.signing_key,
            beta_org,
            Ok(None),
            now,
        )
        .unwrap();
        let d_items = super::super::surfaces_comply_helpers::evaluate_live_evidence_with_lake(
            &default_scoped,
            &state.signing_key,
            DEFAULT_ORG,
            Ok(None),
            now,
        )
        .unwrap();
        (b_items, d_items)
    };
    let beta_digests: Vec<String> = beta_items
        .iter()
        .map(|item| item.pack_digest.clone())
        .collect();
    let default_digests: Vec<String> = default_items
        .iter()
        .map(|item| item.pack_digest.clone())
        .collect();
    let empty_packs_digest = grdr_crypto::sha256_hex(
        grdr_comply::default_compliance_pack_digest()
            .unwrap()
            .as_bytes(),
    );
    assert!(!beta_digests.is_empty());
    assert_ne!(beta_digests[0], empty_packs_digest);
    assert_eq!(beta_digests, default_digests);

    let beta_state = tenant_with_id("Beta", "compliance@beta.example", beta_org);
    let beta_auth = test_auth(beta_org, "compliance@beta.example");
    let exported = beta_state
        .export_compliance_artifact("oscal-component", &beta_auth)
        .await
        .expect("export oscal-component for non-default org");
    assert!(!exported.payload.is_empty());
}

#[tokio::test]
async fn multi_org_dsar_erasure_and_reprocess_preserve_foreign_org_records() {
    use super::super::organisation_tests::{FIXTURE_ID as DEFAULT_ORG, tenant_with_id};

    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let now = Timestamp::now();
    let alpha_org = DEFAULT_ORG;
    let beta_org = "org-beta";
    let beta_state = tenant_with_id("Beta", "dpo@beta.example", beta_org);
    let alpha_auth = test_auth(alpha_org, "dpo@alpha.example");
    let beta_auth = test_auth(beta_org, "dpo@beta.example");

    for target in [&state, &beta_state] {
        let mut g = target.inner.write().await;
        ensure_compliance_seeded_for(&mut g, alpha_org, now);
        ensure_compliance_seeded_for(&mut g, beta_org, now);
        g.respond
            .register_tenant_binding(alpha_org, Some("sess-alpha-01"), Some("dev-alpha"))
            .unwrap();
        g.respond
            .register_tenant_binding(beta_org, Some("sess-beta-01"), Some("dev-beta"))
            .unwrap();

        for (uid, name, pseudonym, dev_id, host, sess_id, att_id, rcp_id, apr_id, gr_id, fnd_id) in [
            (
                "usr-alpha",
                "Alpha Shared",
                "prn_alpha_01",
                "dev-alpha",
                "alpha-mbp",
                "sess-alpha-01",
                "att-alpha-1",
                "rcp-alpha-1",
                "apr-alpha-1",
                "gr-alpha-1",
                "fnd-alpha-1",
            ),
            (
                "usr-beta",
                "Beta Shared",
                "prn_beta_01",
                "dev-beta",
                "beta-mbp",
                "sess-beta-01",
                "att-beta-1",
                "rcp-beta-1",
                "apr-beta-1",
                "gr-beta-1",
                "fnd-beta-1",
            ),
        ] {
            g.user_directory.push(DirectoryUserRecord {
                id: uid.into(),
                display_name: name.into(),
                email: "shared@acme.example".into(),
                department: "Security".into(),
                idp_source: "scim".into(),
                pseudonym_id: pseudonym.into(),
            });
            g.devices.push(Device {
                id: dev_id.into(),
                hostname: host.into(),
                os: "macOS".into(),
                arch: "arm64".into(),
                install_profile: InstallProfile::Protected,
                daemon_version: "0.1.0".into(),
                online: true,
                hook_effective: true,
                agents: vec![],
                mcp_servers: vec![],
                artifacts: vec![],
                user_id: Some(uid.into()),
                user_display: Some(name.into()),
                last_seen: now,
                public_key: None,
                last_refusal: None,
            });
            g.attempts.push(ActionAttempt {
                id: att_id.into(),
                session_id: sess_id.into(),
                device_id: dev_id.into(),
                device_name: host.into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::FileRead,
                control_point: ControlPoint::Hook,
                target: "secret.txt".into(),
                summary: "Read secret file".into(),
                timestamp: now,
                user_id: Some(uid.into()),
                user_display: Some(name.into()),
                turn_index: 1,
                span_id: None,
                parent_span_id: None,
                span_kind: SpanKind::ExecuteTool,
                duration_ms: 10,
                provenance: ProvenanceSource::Mediated,
                secondary_actions: vec![],
                skill_used: None,
                compaction: false,
                ..Default::default()
            });
            g.receipts.push(DecisionReceipt {
                receipt_id: rcp_id.into(),
                attempt_id: att_id.into(),
                session_id: sess_id.into(),
                device_id: dev_id.into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::FileRead,
                control_point: ControlPoint::Hook,
                target: "secret.txt".into(),
                verdict: Verdict::Allow,
                would_be: None,
                rule_id: None,
                pack_id: None,
                mode_applied: None,
                grant_id: None,
                reason: "Allowed read".into(),
                next_step: "Proceed".into(),
                receipt_digest: format!("dig-{rcp_id}"),
                decided_at: now,
                key_id: None,
                signature: None,
                signature_verified: None,
                claimed_session_id: None,
                root_session_id: None,
            });
            g.approvals.push(ApprovalRequest {
                organisation: None,
                requested_by: None,
                id: apr_id.into(),
                receipt_id: rcp_id.into(),
                session_id: sess_id.into(),
                device_id: dev_id.into(),
                device_name: host.into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::FileRead,
                target: "secret.txt".into(),
                rule_id: "r1".into(),
                rule_title: "Read secret".into(),
                required_grade: ApprovalGrade::G1,
                reason: "Needs access".into(),
                requested_at: now,
                state: ApprovalState::Approved {
                    grant_id: gr_id.into(),
                    scope: GrantScope::Once,
                    decided_at: now,
                    note: "Approved".into(),
                },
            });
            g.grants.push(Grant {
                grant_id: gr_id.into(),
                rule_id: "r1".into(),
                session_id: sess_id.into(),
                device_id: dev_id.into(),
                action_class: ActionClass::FileRead,
                target_pattern: "secret.txt".into(),
                scope: GrantScope::Once,
                grade: ApprovalGrade::G1,
                granted_at: now,
                expires_at: None,
                remaining_uses: Some(1),
                note: "Secret grant".into(),
                key_id: None,
                signature: None,
            });
            g.findings.push(Finding {
                organisation: None,
                id: fnd_id.into(),
                session_id: sess_id.into(),
                device_id: dev_id.into(),
                device_name: host.into(),
                agent_name: "claude-code".into(),
                class: FindingClass::Threat,
                finding_class_other: None,
                severity: FindingSeverity::Medium,
                lifecycle: FindingLifecycle::Open,
                rule_id: None,
                title: "Sensitive read".into(),
                summary: "Summary".into(),
                target: "secret.txt".into(),
                detected_at: now,
            });
        }

        let mut ledger = HoldsLedger::default();
        let hold = ledger
            .place_hold(PlaceHoldInput {
                organisation: alpha_org.into(),
                scope: HoldScope {
                    pseudonyms: vec!["prn_alpha_01".into()],
                    session_ids: vec![],
                    incident_id: None,
                    classes: vec!["decision".into(), "audit".into()],
                    from: None,
                    to: None,
                },
                matter_ref: "MATTER-ALPHA-HOLD".into(),
                reason: "Active preservation hold".into(),
                created_by: "dpo@alpha.example".into(),
                approvers: vec!["dpo@alpha.example".into(), "owner@alpha.example".into()],
                created_at: now,
                review_by: Timestamp::from_second(now.as_second() + 30 * 86_400).unwrap(),
                notice: HoldNotice::Immediate,
            })
            .unwrap();
        let alpha_comp = g.compliance_mut(alpha_org).unwrap();
        alpha_comp.legal_holds.push(hold);
        alpha_comp.reid_requests.push(ReidentificationRecord {
            request_id: "reid-alpha".into(),
            organisation: alpha_org.into(),
            pseudonym_id: "prn_alpha_01".into(),
            requester: "dpo@alpha.example".into(),
            reason: "Alpha case".into(),
            legal_basis: "Art. 6(1)(f)".into(),
            status: ReidLifecycle::Approved,
            approvers: vec!["a@alpha.example".into(), "b@alpha.example".into()],
            quorum_evidence: Vec::new(),
            resolved_identity: Some("Alpha Shared".into()),
            created_at: now.to_string(),
            resolved_at: Some(now.to_string()),
        });
        let beta_comp = g.compliance_mut(beta_org).unwrap();
        beta_comp.reid_requests.push(ReidentificationRecord {
            request_id: "reid-beta".into(),
            organisation: beta_org.into(),
            pseudonym_id: "prn_beta_01".into(),
            requester: "dpo@beta.example".into(),
            reason: "Beta case".into(),
            legal_basis: "Art. 6(1)(f)".into(),
            status: ReidLifecycle::Approved,
            approvers: vec!["a@beta.example".into(), "b@beta.example".into()],
            quorum_evidence: Vec::new(),
            resolved_identity: Some("Beta Shared".into()),
            created_at: now.to_string(),
            resolved_at: Some(now.to_string()),
        });
    }

    let alpha_held = state
        .execute_server_subject_request(
            SubjectRequestKind::Erasure,
            "shared@acme.example",
            &alpha_auth,
        )
        .await
        .unwrap();
    assert!(matches!(
        alpha_held.record.lifecycle,
        ComplySubjectLifecycle::PendingHeld { .. }
    ));

    let beta_exec = beta_state
        .execute_server_subject_request(
            SubjectRequestKind::Erasure,
            "shared@acme.example",
            &beta_auth,
        )
        .await
        .unwrap();
    assert!(matches!(
        beta_exec.record.lifecycle,
        ComplySubjectLifecycle::Fulfilled { .. }
    ));
    let _ = beta_state
        .execute_server_subject_request(SubjectRequestKind::Erasure, "prn_alpha_01", &beta_auth)
        .await
        .unwrap();
    assert_eq!(
        beta_state
            .reprocess_held_erasures(&beta_auth)
            .await
            .unwrap(),
        0
    );

    let g = beta_state.inner.read().await;
    // Beta's own user and tenant-bound records were erased.
    assert!(!g.user_directory.iter().any(|u| u.id == "usr-beta"));
    assert_eq!(
        g.devices
            .iter()
            .find(|d| d.id == "dev-beta")
            .unwrap()
            .user_id,
        None
    );
    assert_eq!(
        g.attempts
            .iter()
            .find(|a| a.id == "att-beta-1")
            .unwrap()
            .target,
        "[erased under GDPR Art. 17]"
    );
    assert_eq!(
        g.receipts
            .iter()
            .find(|r| r.receipt_id == "rcp-beta-1")
            .unwrap()
            .target,
        "[erased under GDPR Art. 17]"
    );
    assert_eq!(
        g.findings
            .iter()
            .find(|f| f.id == "fnd-beta-1")
            .unwrap()
            .title,
        "[erased under GDPR Art. 17]"
    );
    assert_eq!(
        g.compliance_for(beta_org)
            .unwrap()
            .reid_requests
            .iter()
            .find(|r| r.request_id == "reid-beta")
            .unwrap()
            .pseudonym_id,
        "[unlinked]"
    );

    // Alpha's user, device, telemetry, compliance re-id, and held DSAR request remain untouched.
    assert!(g.user_directory.iter().any(|u| u.id == "usr-alpha"));
    assert_eq!(
        g.devices
            .iter()
            .find(|d| d.id == "dev-alpha")
            .unwrap()
            .user_id
            .as_deref(),
        Some("usr-alpha")
    );
    assert_eq!(
        g.attempts
            .iter()
            .find(|a| a.id == "att-alpha-1")
            .unwrap()
            .target,
        "secret.txt"
    );
    assert_eq!(
        g.receipts
            .iter()
            .find(|r| r.receipt_id == "rcp-alpha-1")
            .unwrap()
            .target,
        "secret.txt"
    );
    assert_eq!(
        g.approvals
            .iter()
            .find(|a| a.id == "apr-alpha-1")
            .unwrap()
            .target,
        "secret.txt"
    );
    assert_eq!(
        g.grants
            .iter()
            .find(|gr| gr.grant_id == "gr-alpha-1")
            .unwrap()
            .target_pattern,
        "secret.txt"
    );
    assert_eq!(
        g.findings
            .iter()
            .find(|f| f.id == "fnd-alpha-1")
            .unwrap()
            .title,
        "Sensitive read"
    );
    let alpha_comp = g.compliance_for(alpha_org).unwrap();
    let alpha_reid = alpha_comp
        .reid_requests
        .iter()
        .find(|r| r.request_id == "reid-alpha")
        .unwrap();
    assert_eq!(alpha_reid.pseudonym_id, "prn_alpha_01");
    assert_eq!(
        alpha_reid.resolved_identity.as_deref(),
        Some("Alpha Shared")
    );
    let alpha_own_g = state.inner.read().await;
    let alpha_own_comp = alpha_own_g.compliance_for(alpha_org).unwrap();
    assert_eq!(alpha_own_comp.subject_requests.len(), 1);
    assert_eq!(
        alpha_own_comp.subject_requests[0].subject_ref,
        "shared@acme.example"
    );
}

#[tokio::test]
async fn overdue_hold_blocks_trim_raises_finding_renews_releases_and_enforces_floor_and_dsar_isolation()
 {
    let dir = test_scratch_dir("grdr-comply-687");
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let org_a = "org-default";
    let org_b = "org-beta-687";
    let a1 = test_auth(org_a, "dpo-a1@acme.example");
    let a2 = test_auth(org_a, "dpo-a2@acme.example");
    let a3 = test_auth(org_a, "dpo-a3@acme.example");
    let b1 = test_auth(org_b, "dpo-b1@beta.example");
    let now = Timestamp::now();
    let past_review = Timestamp::from_second(now.as_second().saturating_sub(3600)).unwrap();
    let future_review =
        Timestamp::from_second(now.as_second().saturating_add(86_400 * 30)).unwrap();

    let proposed = state
        .create_legal_hold(
            CreateLegalHoldRequest {
                matter_ref: "M-HOLD-687".into(),
                reason: "Litigation preservation".into(),
                pseudonym_or_session: "sess-held-687".into(),
            },
            &a1,
        )
        .await
        .unwrap();
    state
        .approve_legal_hold(
            ApproveLegalHoldRequest {
                hold_id: proposed.hold_id.clone(),
                note: None,
            },
            &a2,
        )
        .await
        .unwrap();
    let active = state
        .approve_legal_hold(
            ApproveLegalHoldRequest {
                hold_id: proposed.hold_id,
                note: None,
            },
            &a3,
        )
        .await
        .unwrap();
    assert_eq!(active.lifecycle, "active");

    {
        let mut g = state.inner.write().await;
        if let Some(comp) = g.compliance_mut(org_a)
            && let Some(hold) = comp
                .legal_holds
                .iter_mut()
                .find(|h| h.hold_id == active.hold_id)
        {
            hold.review_by = past_review;
        }
        g.respond
            .session_orgs
            .insert("sess-held-687".into(), org_a.into());
        g.attempts.push(ActionAttempt {
            id: "att-held-687".into(),
            session_id: "sess-held-687".into(),
            device_id: "dev-held".into(),
            device_name: "held-host".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "echo keep".into(),
            summary: "Held attempt".into(),
            timestamp: past_review,
            ..Default::default()
        });
        for i in 0..crate::store::MAX_RETAINED_EVENTS {
            g.attempts.push(ActionAttempt {
                id: format!("att-flood-{i}"),
                session_id: format!("sess-flood-{i}"),
                device_id: "dev-flood".into(),
                device_name: "flood-host".into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::Exec,
                control_point: ControlPoint::Hook,
                target: "echo flood".into(),
                summary: "Flood".into(),
                timestamp: now,
                ..Default::default()
            });
        }
        crate::store::decision_state::trim_retained(&mut g);
        assert!(g.attempts.iter().any(|a| a.id == "att-held-687"));
    }

    let overdue_count = state.flag_overdue_legal_holds(org_a, now).await.unwrap();
    assert_eq!(overdue_count, 1);
    {
        let g = state.inner.read().await;
        assert!(g.findings.iter().any(|f| f.rule_id.as_deref()
            == Some("compliance.hold.review_overdue")
            && f.target == active.hold_id));
        let hold = g
            .compliance_for(org_a)
            .unwrap()
            .legal_holds
            .iter()
            .find(|h| h.hold_id == active.hold_id)
            .unwrap();
        assert_eq!(hold.lifecycle, grdr_comply::HoldLifecycle::ReviewOverdue);
    }

    // Org B cannot renew or release org A's hold, and org B DSAR is not blocked by org A's hold.
    assert!(
        state
            .renew_legal_hold(&active.hold_id, future_review, None, &b1)
            .await
            .is_err()
    );
    assert!(
        state
            .release_legal_hold(&active.hold_id, "cross-org attempt", &b1)
            .await
            .is_err()
    );
    let cross_org_dsar = state
        .execute_server_subject_request(SubjectRequestKind::Erasure, "sess-held-687", &b1)
        .await;
    assert_eq!(
        cross_org_dsar.unwrap_err().code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );
    let beta_state =
        crate::store::organisation_tests::tenant_with_id("Beta", "dpo-b1@beta.example", org_b);
    let org_b_dsar = beta_state
        .execute_server_subject_request(SubjectRequestKind::Erasure, "sess-held-687", &b1)
        .await
        .unwrap();
    assert!(matches!(
        org_b_dsar.record.lifecycle,
        ComplySubjectLifecycle::Fulfilled { .. }
    ));

    // Single principal cannot unilaterally renew or release; duplicate approval is refused.
    let pending_renew = state
        .renew_legal_hold(&active.hold_id, future_review, None, &a2)
        .await
        .unwrap();
    assert_eq!(pending_renew.lifecycle, "pending_renewal");
    {
        let g = state.inner.read().await;
        let hold = g
            .compliance_for(org_a)
            .unwrap()
            .legal_holds
            .iter()
            .find(|h| h.hold_id == active.hold_id)
            .unwrap();
        assert_eq!(hold.lifecycle, grdr_comply::HoldLifecycle::ReviewOverdue);
    }
    assert!(
        state
            .renew_legal_hold(&active.hold_id, future_review, None, &a2)
            .await
            .is_err()
    );
    let renewed = state
        .renew_legal_hold(&active.hold_id, future_review, None, &a3)
        .await
        .unwrap();
    assert_eq!(renewed.lifecycle, "active");

    let (pending_rel, pending_count) = state
        .release_legal_hold(&active.hold_id, "matter closed", &a2)
        .await
        .unwrap();
    assert_eq!(pending_rel.lifecycle, "pending_release");
    assert_eq!(pending_count, 0);
    {
        let g = state.inner.read().await;
        let hold = g
            .compliance_for(org_a)
            .unwrap()
            .legal_holds
            .iter()
            .find(|h| h.hold_id == active.hold_id)
            .unwrap();
        assert_eq!(hold.lifecycle, grdr_comply::HoldLifecycle::Active);
    }
    assert!(
        state
            .release_legal_hold(&active.hold_id, "matter closed", &a2)
            .await
            .is_err()
    );
    let (released, _) = state
        .release_legal_hold(&active.hold_id, "matter closed", &a3)
        .await
        .unwrap();
    assert_eq!(released.lifecycle, "released");
    {
        let mut g = state.inner.write().await;
        g.attempts.push(ActionAttempt {
            id: "att-post-release".into(),
            session_id: "sess-post-release".into(),
            device_id: "dev-flood".into(),
            device_name: "flood-host".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "echo after".into(),
            summary: "Post release".into(),
            timestamp: now,
            ..Default::default()
        });
        crate::store::decision_state::trim_retained(&mut g);
        assert!(!g.attempts.iter().any(|a| a.id == "att-held-687"));
    }

    // 5-principal disclosure floor: 4 principals suppress counts, 5 publish them.
    let sample_entries = vec![grdr_proto::api::surfaces::DisclosureLedgerEntry {
        id: "d1".into(),
        kind: "legal_hold".into(),
        actor: "a".into(),
        target_ref: "t".into(),
        legal_basis: "b".into(),
        timestamp: now.to_string(),
        quarter: format_utc_quarter(now),
        summary: "s".into(),
    }];
    let suppressed =
        crate::store::surfaces_comply_helpers::compute_disclosure_metrics(&sample_entries, 4, now);
    assert_eq!(suppressed.total_holds, 0);
    let published =
        crate::store::surfaces_comply_helpers::compute_disclosure_metrics(&sample_entries, 5, now);
    assert_eq!(published.total_holds, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn r2_hold_scope_org_isolation_and_pseudonym_trim_protection() {
    let dir = test_scratch_dir("grdr-comply-687-r2");
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let org_a = "org-default";
    let org_b = "org-beta-687";
    let org_a_id = grdr_ports::OrgId::new(org_a).unwrap();
    let org_b_id = grdr_ports::OrgId::new(org_b).unwrap();
    let a1 = test_auth(org_a, "dpo-a1@acme.example");
    let a2 = test_auth(org_a, "dpo-a2@acme.example");
    let a3 = test_auth(org_a, "dpo-a3@acme.example");
    let now = Timestamp::now();
    let now_ms = now.as_millisecond();
    let past_review = Timestamp::from_second(now.as_second().saturating_sub(3600)).unwrap();

    // B2a: Unmapped pseudonym-only hold never emits a wildcard lake hold.
    let proposed = state
        .create_legal_hold(
            CreateLegalHoldRequest {
                matter_ref: "M-PSEUDO-EMPTY".into(),
                reason: "Subject not yet active".into(),
                pseudonym_or_session: "prn_unmapped_687".into(),
            },
            &a1,
        )
        .await
        .unwrap();
    state
        .approve_legal_hold(
            ApproveLegalHoldRequest {
                hold_id: proposed.hold_id.clone(),
                note: None,
            },
            &a2,
        )
        .await
        .unwrap();
    let active = state
        .approve_legal_hold(
            ApproveLegalHoldRequest {
                hold_id: proposed.hold_id,
                note: None,
            },
            &a3,
        )
        .await
        .unwrap();
    assert_eq!(active.lifecycle, "active");
    {
        let g = state.inner.read().await;
        assert!(
            !g.compliance_for(org_a)
                .unwrap()
                .synced_lake_holds
                .contains(&active.hold_id)
        );
    }
    let unheld_payload = br#"{"receipt_id":"rcp_unheld_687","session_id":"sess-unheld-687","target":"ok","content":"clear"}"#;
    state
        .storage
        .as_ref()
        .unwrap()
        .append_and_commit_event("dev-unheld", unheld_payload)
        .unwrap();
    let col_a_payload = br#"{"receipt_id":"rcp_col_a_687","session_id":"sess-col-a","target":"hold","content":"keep"}"#;
    state
        .storage
        .as_ref()
        .unwrap()
        .append_and_commit_event("dev-col-a", col_a_payload)
        .unwrap();
    state.flush_lake(now_ms.saturating_add(500)).unwrap();
    state
        .erase_lake_session(
            "sess-unheld-687",
            "verify-no-wildcard",
            now_ms.saturating_add(1_000),
        )
        .unwrap();

    // B2b: Identical hold_id values in distinct organisations stay isolated in the lake.
    let collision_req = |sid: &str| grdr_ports::LegalHoldRequest {
        hold_id: "hold-collision-687".into(),
        scope: grdr_ports::LegalHoldScope {
            tables: Vec::new(),
            day_start: None,
            day_end: None,
            device_ids: Vec::new(),
            root_session_ids: vec![sid.into()],
        },
        reason: "Org-scoped preservation".into(),
        incident_ref: Some("M-COL-687".into()),
        created_by: "dpo@acme.example".into(),
        created_at_ms: now_ms,
        expires_at_ms: Some(now_ms.saturating_add(86_400_000)),
    };
    state
        .place_lake_hold(&org_a_id, &collision_req("sess-col-a"))
        .unwrap();
    state
        .place_lake_hold(&org_b_id, &collision_req("sess-col-b"))
        .unwrap();
    let released_b = state
        .release_lake_hold(
            &org_b_id,
            "hold-collision-687",
            now_ms.saturating_add(1_500),
        )
        .unwrap();
    assert_eq!(released_b.organisation_id, org_b_id);
    assert_eq!(released_b.scope.root_session_ids, vec!["sess-col-b"]);
    let err_a = state
        .erase_lake_session(
            "sess-col-a",
            "still-held-in-org-a",
            now_ms.saturating_add(2_000),
        )
        .unwrap_err();
    assert_eq!(err_a.code, grdr_ports::CODE_LAKE_HOLD_ACTIVE);
    state
        .release_lake_hold(
            &org_a_id,
            "hold-collision-687",
            now_ms.saturating_add(2_500),
        )
        .unwrap();
    state
        .erase_lake_session(
            "sess-col-a",
            "released-in-org-a",
            now_ms.saturating_add(3_000),
        )
        .unwrap();

    // B3: Overdue-hold findings stay scoped to owning org in both local and Shared modes.
    let beta_state =
        crate::store::organisation_tests::tenant_with_id("Beta", "dpo-b@beta.example", org_b);
    {
        let mut g = beta_state.inner.write().await;
        ensure_compliance_seeded_for(&mut g, org_b, now);
        let beta_hold = HoldsLedger::default()
            .place_hold(PlaceHoldInput {
                organisation: org_b.into(),
                scope: HoldScope {
                    pseudonyms: vec!["prn_beta_687".into()],
                    session_ids: vec![],
                    incident_id: None,
                    classes: vec!["decision".into(), "audit".into()],
                    from: None,
                    to: None,
                },
                matter_ref: "M-BETA\u{1b}[31m-687".into(),
                reason: "Beta legal hold".into(),
                created_by: "dpo-b@beta.example".into(),
                approvers: vec!["dpo-b1@beta.example".into(), "dpo-b2@beta.example".into()],
                created_at: Timestamp::from_second(now.as_second().saturating_sub(7200)).unwrap(),
                review_by: past_review,
                notice: HoldNotice::Immediate,
            })
            .unwrap();
        g.compliance_mut(org_b).unwrap().legal_holds.push(beta_hold);
    }
    assert_eq!(state.flag_overdue_legal_holds(org_b, now).await.unwrap(), 0);
    assert_eq!(
        beta_state
            .flag_overdue_legal_holds(org_b, now)
            .await
            .unwrap(),
        1
    );
    let beta_finding_id = {
        let g = beta_state.inner.read().await;
        let beta_finding = g
            .findings
            .iter()
            .find(|f| f.rule_id.as_deref() == Some("compliance.hold.review_overdue"))
            .unwrap();
        assert!(!beta_finding.summary.contains('\u{1b}'));
        for local in [true, false] {
            let scoped_b = crate::store::surfaces_exports::tenant_evidence_for_org(
                &g,
                org_b,
                beta_state.org_id().as_str(),
                local,
            );
            let scoped_a = crate::store::surfaces_exports::tenant_evidence_for_org(
                &g,
                org_a,
                beta_state.org_id().as_str(),
                local,
            );
            assert!(scoped_b.findings.iter().any(|f| f.id == beta_finding.id));
            assert!(!scoped_a.findings.iter().any(|f| f.id == beta_finding.id));
        }
        beta_finding.id.clone()
    };
    assert!(
        beta_state
            .findings_for(org_b)
            .await
            .iter()
            .any(|f| f.id == beta_finding_id)
    );
    assert!(
        !beta_state
            .findings_for(org_a)
            .await
            .iter()
            .any(|f| f.id == beta_finding_id)
    );
    assert!(
        beta_state
            .incidents_for(org_b)
            .await
            .iter()
            .any(|inc| inc.finding_ids.contains(&beta_finding_id))
    );
    assert!(
        !beta_state
            .incidents_for(org_a)
            .await
            .iter()
            .any(|inc| inc.finding_ids.contains(&beta_finding_id))
    );

    // H2: Pseudonym-only hold protects matching attempts and receipts in trim_retained.
    {
        let mut g = state.inner.write().await;
        g.user_directory.push(DirectoryUserRecord {
            id: "usr-pseudo".into(),
            display_name: "Pseudo".into(),
            email: "pseudo@acme.example".into(),
            department: "Legal".into(),
            idp_source: "scim".into(),
            pseudonym_id: "prn_pseudo_only".into(),
        });
        g.devices.push(Device {
            id: "dev-pseudo".into(),
            hostname: "pseudo-host".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            install_profile: InstallProfile::Protected,
            daemon_version: "0.1.0".into(),
            online: true,
            hook_effective: true,
            agents: vec![],
            mcp_servers: vec![],
            artifacts: vec![],
            user_id: Some("usr-pseudo".into()),
            user_display: Some("Pseudo".into()),
            last_seen: now,
            public_key: None,
            last_refusal: None,
        });
        g.respond
            .device_orgs
            .insert("dev-pseudo".into(), org_a.into());
        let pseudo_hold = HoldsLedger::default()
            .place_hold(PlaceHoldInput {
                organisation: org_a.into(),
                scope: HoldScope {
                    pseudonyms: vec!["prn_pseudo_only".into()],
                    session_ids: vec![],
                    incident_id: None,
                    classes: vec!["decision".into(), "audit".into()],
                    from: None,
                    to: None,
                },
                matter_ref: "M-PSEUDO-TRIM".into(),
                reason: "Protect pseudonym-only records".into(),
                created_by: "dpo@acme.example".into(),
                approvers: vec!["dpo-a2@acme.example".into(), "dpo-a3@acme.example".into()],
                created_at: now,
                review_by: Timestamp::from_second(now.as_second().saturating_add(86_400)).unwrap(),
                notice: HoldNotice::Immediate,
            })
            .unwrap();
        g.compliance_mut(org_a)
            .unwrap()
            .legal_holds
            .push(pseudo_hold);
        g.attempts.push(ActionAttempt {
            id: "att-pseudo-687".into(),
            session_id: "sess-pseudo-687".into(),
            device_id: "dev-pseudo".into(),
            device_name: "pseudo-host".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "echo keep-pseudo".into(),
            summary: "Held by pseudonym".into(),
            timestamp: past_review,
            user_id: None,
            ..Default::default()
        });
        g.receipts.push(DecisionReceipt {
            receipt_id: "rcp-pseudo-687".into(),
            attempt_id: "att-pseudo-687".into(),
            session_id: "sess-pseudo-687".into(),
            device_id: "dev-pseudo".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "echo keep-pseudo".into(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: "keep".into(),
            next_step: String::new(),
            receipt_digest: "dig-pseudo".into(),
            decided_at: past_review,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        });
        for i in 0..crate::store::MAX_RETAINED_EVENTS {
            g.attempts.push(ActionAttempt {
                id: format!("att-pflood-{i}"),
                session_id: format!("sess-pflood-{i}"),
                device_id: "dev-pflood".into(),
                device_name: "flood-host".into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::Exec,
                control_point: ControlPoint::Hook,
                target: "echo flood".into(),
                summary: "Flood".into(),
                timestamp: now,
                ..Default::default()
            });
            g.receipts.push(DecisionReceipt {
                receipt_id: format!("rcp-pflood-{i}"),
                attempt_id: format!("att-pflood-{i}"),
                session_id: format!("sess-pflood-{i}"),
                device_id: "dev-pflood".into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::Exec,
                control_point: ControlPoint::Hook,
                target: "echo flood".into(),
                verdict: Verdict::Allow,
                would_be: None,
                rule_id: None,
                pack_id: None,
                mode_applied: None,
                grant_id: None,
                reason: "flood".into(),
                next_step: String::new(),
                receipt_digest: format!("dig-pflood-{i}"),
                decided_at: now,
                key_id: None,
                signature: None,
                signature_verified: None,
                claimed_session_id: None,
                root_session_id: None,
            });
        }
        crate::store::decision_state::trim_retained(&mut g);
        assert!(g.attempts.iter().any(|a| a.id == "att-pseudo-687"));
        assert!(g.receipts.iter().any(|r| r.receipt_id == "rcp-pseudo-687"));
    }

    let _ = std::fs::remove_dir_all(&dir);
}
