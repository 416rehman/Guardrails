// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The audit history keeps every entry for its retention period, names who acted and exports a
//! chosen period (issue 542).

use grdr_model::error::CODE_UNAUTHORIZED;
use grdr_model::{
    AuditActorKind, AuditEntry, Finding, FindingClass, FindingLifecycle, FindingSeverity,
    UpdateFindingInput,
};
use grdr_ports::{OrgId, SingleCtx};
use jiff::{SignedDuration, Timestamp};
use serde_json::Value;

use crate::audit_export::{ExportCursor, ExportPage, ExportWindow};
use crate::auth::{AuthContext, DEFAULT_TENANT};
use crate::store::{AppState, AuditActor, StorageBackend};

fn state() -> AppState {
    AppState::init(StorageBackend::Memory, false).expect("state")
}

fn alice() -> AuditActor {
    AuditActor::person("acc_alice")
}

async fn listed(state: &AppState) -> Vec<AuditEntry> {
    let data = state.inner.read().await;
    state
        .audit_snapshot_for(&data, DEFAULT_TENANT)
        .expect("snapshot")
}

async fn export_page(state: &AppState, window: ExportWindow) -> ExportPage {
    let tenant = SingleCtx::new(OrgId::new(DEFAULT_TENANT).expect("org id"));
    state
        .org_audit_jsonl(&tenant, DEFAULT_TENANT, &window)
        .await
        .expect("export")
}

fn window(limit: usize) -> ExportWindow {
    ExportWindow {
        from: None,
        until: None,
        after: None,
        limit,
    }
}

/// Every audit entry line of the export of `window`, following the cursor to the end.
async fn exported_entries(state: &AppState, mut window: ExportWindow) -> Vec<Value> {
    let mut entries = Vec::new();
    loop {
        let page = export_page(
            state,
            ExportWindow {
                after: window.after.take(),
                ..copy(&window)
            },
        )
        .await;
        entries.extend(
            page.payload
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).expect("json line"))
                .filter(|line| line["record_type"] == "audit_entry"),
        );
        match page.next {
            Some(cursor) => window.after = Some(cursor),
            None => return entries,
        }
    }
}

fn copy(window: &ExportWindow) -> ExportWindow {
    ExportWindow {
        from: window.from,
        until: window.until,
        after: None,
        limit: window.limit,
    }
}

fn hours_ago(hours: i64) -> Timestamp {
    Timestamp::now()
        .checked_sub(SignedDuration::from_hours(hours))
        .expect("past instant")
}

#[tokio::test]
async fn two_thousand_audited_actions_are_all_listed_and_exported() {
    let state = state();
    for i in 0..2_000 {
        state
            .audit_org_endpoint(
                DEFAULT_TENANT,
                "policy.rule.updated",
                &alice(),
                &format!("rule-{i}"),
                "Changed a rule",
            )
            .await
            .expect("record");
    }

    assert_eq!(listed(&state).await.len(), 2_000);
    let exported = exported_entries(&state, window(750)).await;
    assert_eq!(exported.len(), 2_000);
}

#[tokio::test]
async fn a_period_export_returns_only_its_entries_and_resumes_from_a_cursor() {
    let state = state();
    let first = hours_ago(100);
    let mut ids = Vec::new();
    for hour in 0..10 {
        let at = first
            .checked_add(SignedDuration::from_hours(hour))
            .expect("instant");
        let entry = alice().entry(
            at,
            "policy.rule.updated",
            format!("rule-{hour}"),
            "Changed a rule",
            Some(DEFAULT_TENANT.to_owned()),
        );
        ids.push(entry.id.clone());
        state.record_audit(entry).await.expect("record");
    }
    let from = first
        .checked_add(SignedDuration::from_hours(3))
        .expect("from");
    let until = first
        .checked_add(SignedDuration::from_hours(8))
        .expect("until");

    let page_one = export_page(
        &state,
        ExportWindow {
            from: Some(from),
            until: Some(until),
            after: None,
            limit: 2,
        },
    )
    .await;
    assert_eq!(page_one.payload.lines().count(), 2);
    let cursor = page_one.next.expect("more entries follow");
    let resumed = ExportCursor::decode(&cursor.encode()).expect("cursor round trip");
    assert_eq!(resumed, cursor);

    let exported_ids: Vec<String> = exported_entries(
        &state,
        ExportWindow {
            from: Some(from),
            until: Some(until),
            after: None,
            limit: 2,
        },
    )
    .await
    .iter()
    .map(|line| line["entry"]["id"].as_str().unwrap_or_default().to_owned())
    .collect();
    assert_eq!(exported_ids, ids[3..8], "only the period, oldest first");

    let rest = export_page(
        &state,
        ExportWindow {
            from: Some(from),
            until: Some(until),
            after: Some(cursor),
            limit: 10,
        },
    )
    .await;
    assert_eq!(rest.payload.lines().count(), 3);
    assert!(rest.next.is_none());
}

#[test]
fn a_page_token_that_is_not_ours_is_refused() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    assert!(ExportCursor::decode("not a cursor").is_err());
    assert!(ExportCursor::decode(&"a".repeat(513)).is_err());
    let ctrl = URL_SAFE_NO_PAD.encode("1700000000000000000:bad\nid");
    assert!(ExportCursor::decode(&ctrl).is_err());
    let empty_id = URL_SAFE_NO_PAD.encode("1700000000000000000:");
    assert!(ExportCursor::decode(&empty_id).is_err());
    let long_id = URL_SAFE_NO_PAD.encode(format!("1700000000000000000:{}", "x".repeat(257)));
    assert!(ExportCursor::decode(&long_id).is_err());
}

#[tokio::test]
async fn routine_limiting_isolates_orgs_and_reanchors_missing_entry() {
    let state = state();
    let actor = AuditActor::device("dev_shared");
    state
        .audit_org_endpoint(
            DEFAULT_TENANT,
            "device.token_denied",
            &actor,
            "dev_shared",
            "GRDR-AUTH-0001",
        )
        .await
        .expect("org a first");
    state
        .audit_org_endpoint(
            "org_other",
            "device.token_denied",
            &actor,
            "dev_shared",
            "GRDR-AUTH-0001",
        )
        .await
        .expect("org b first");
    state
        .audit_org_endpoint(
            DEFAULT_TENANT,
            "device.token_denied",
            &actor,
            "dev_shared",
            "GRDR-AUTH-0001",
        )
        .await
        .expect("org a repeat");

    let (a_count, a_repeat, b_count, b_repeat) = {
        let data = state.inner.read().await;
        let a = state
            .audit_snapshot_for(&data, DEFAULT_TENANT)
            .expect("org a");
        let b = state.audit_snapshot_for(&data, "org_other").expect("org b");
        (
            a.len(),
            a.first().and_then(|e| e.repeat_count),
            b.len(),
            b.first().and_then(|e| e.repeat_count),
        )
    };
    assert_eq!(a_count, 1);
    assert_eq!(a_repeat, Some(2));
    assert_eq!(b_count, 1);
    assert_eq!(b_repeat, None);

    state.inner.write().await.audit.clear();
    state
        .audit_org_endpoint(
            DEFAULT_TENANT,
            "device.token_denied",
            &actor,
            "dev_shared",
            "GRDR-AUTH-0001",
        )
        .await
        .expect("reanchor");
    state
        .audit_org_endpoint(
            DEFAULT_TENANT,
            "device.token_denied",
            &actor,
            "dev_shared",
            "GRDR-AUTH-0001",
        )
        .await
        .expect("repeat after reanchor");
    let after = listed(&state).await;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].repeat_count, Some(2));
}

#[tokio::test]
async fn a_policy_change_outlives_ten_thousand_routine_entries() {
    let state = state();
    let routine_max = state.limits.server.rest.audit_routine_per_org_max;
    state
        .record_audit(alice().entry(
            hours_ago(2),
            "policy.rule.updated",
            "rule-1",
            "Changed a rule",
            Some(DEFAULT_TENANT.to_owned()),
        ))
        .await
        .expect("record");
    let now = Timestamp::now();
    let routine: Vec<AuditEntry> = (0..10_000)
        .map(|i| {
            AuditActor::device(format!("dev_{i}")).entry(
                now,
                "device.token_denied",
                format!("dev_{i}"),
                "GRDR-AUTH-0001",
                Some(DEFAULT_TENANT.to_owned()),
            )
        })
        .collect();
    {
        let mut data = state.inner.write().await;
        state
            .append_endpoint_audit(&mut data, &routine)
            .expect("append");
    }

    let entries = listed(&state).await;
    assert_eq!(entries.len(), routine_max + 1);
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == "policy.rule.updated")
    );
    let exported = exported_entries(&state, window(1_000)).await;
    assert!(
        exported
            .iter()
            .any(|line| line["entry"]["kind"] == "policy.rule.updated")
    );
}

#[tokio::test]
async fn one_organisations_routine_traffic_cannot_grow_the_history_other_organisations_write_into()
{
    let state = state();
    let routine_max = state.limits.server.rest.audit_routine_per_org_max;
    let noisy: Vec<AuditEntry> = (0..routine_max * 3)
        .map(|i| {
            AuditActor::person(format!("acc_{i}")).entry(
                Timestamp::now(),
                "audit.access",
                "ListEvents",
                "Read Activity",
                Some("org_noisy".to_owned()),
            )
        })
        .collect();
    {
        let mut data = state.inner.write().await;
        state
            .append_endpoint_audit(&mut data, &noisy)
            .expect("append");
    }
    state
        .audit_org_endpoint(
            "org_quiet",
            "policy.rule.updated",
            &alice(),
            "rule-1",
            "Changed a rule",
        )
        .await
        .expect("record");

    let data = state.inner.read().await;
    let noisy_kept = state.audit_snapshot_for(&data, "org_noisy").expect("noisy");
    let quiet_kept = state.audit_snapshot_for(&data, "org_quiet").expect("quiet");
    assert_eq!(noisy_kept.len(), routine_max);
    assert_eq!(quiet_kept.len(), 1);
    assert_eq!(
        state.audit_snapshot(&data).expect("all").len(),
        routine_max + 1,
        "a write rewrites a log bounded by routine_max per organisation plus security entries"
    );
}

#[tokio::test]
async fn repeats_from_one_source_are_counted_on_one_entry_and_displace_nothing() {
    let state = state();
    state
        .record_audit(alice().entry(
            hours_ago(2),
            "policy.rule.updated",
            "rule-1",
            "Changed a rule",
            Some(DEFAULT_TENANT.to_owned()),
        ))
        .await
        .expect("record");
    for _ in 0..1_000 {
        state
            .audit_org_endpoint(
                DEFAULT_TENANT,
                "device.token_denied",
                &AuditActor::device("dev_noisy"),
                "dev_noisy",
                "GRDR-AUTH-0001",
            )
            .await
            .expect("record");
    }

    let entries = listed(&state).await;
    let denials: Vec<&AuditEntry> = entries
        .iter()
        .filter(|entry| entry.kind == "device.token_denied")
        .collect();
    assert_eq!(denials.len(), 1);
    assert_eq!(denials.first().and_then(|e| e.repeat_count), Some(1_000));
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == "policy.rule.updated")
    );
}

fn finding() -> Finding {
    Finding {
        id: "fnd_1".into(),
        session_id: "sess_1".into(),
        device_id: "dev_1".into(),
        device_name: "laptop".into(),
        agent_name: "claude-code".into(),
        class: FindingClass::Threat,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title: "Credential read".into(),
        summary: "Read a credential file".into(),
        target: "~/.ssh/id_rsa".into(),
        detected_at: Timestamp::now(),
    }
}

#[tokio::test]
async fn each_change_to_a_finding_names_the_principal_who_made_it() {
    let state = state();
    state.inner.write().await.findings.push(finding());

    for (principal, lifecycle) in [
        ("acc_alice", FindingLifecycle::Acknowledged),
        ("acc_bob", FindingLifecycle::Resolved),
    ] {
        state
            .update_finding(
                "fnd_1",
                UpdateFindingInput {
                    lifecycle,
                    note: None,
                },
                &AuthContext::test_console(DEFAULT_TENANT, principal),
            )
            .await
            .expect("update");
    }

    let changes: Vec<(String, AuditActorKind)> = listed(&state)
        .await
        .into_iter()
        .filter(|entry| entry.kind == "finding.lifecycle_updated")
        .map(|entry| (entry.actor, entry.actor_kind))
        .collect();
    assert_eq!(
        changes,
        [
            ("acc_bob".to_owned(), AuditActorKind::Person),
            ("acc_alice".to_owned(), AuditActorKind::Person),
        ]
    );
}

#[tokio::test]
async fn a_change_with_no_signed_in_principal_is_refused_and_not_recorded() {
    let state = state();
    state.inner.write().await.findings.push(finding());

    let refused = state
        .update_finding(
            "fnd_1",
            UpdateFindingInput {
                lifecycle: FindingLifecycle::Resolved,
                note: None,
            },
            &AuthContext::test_console(DEFAULT_TENANT, " "),
        )
        .await
        .expect_err("a nameless change is refused");

    assert_eq!(refused.code, CODE_UNAUTHORIZED);
    assert!(listed(&state).await.is_empty());
    let findings = state.inner.read().await.findings.clone();
    assert_eq!(
        findings.first().map(|f| f.lifecycle),
        Some(FindingLifecycle::Open)
    );
}

#[tokio::test]
async fn an_operator_backup_drill_is_recorded_in_the_operator_history_only() {
    let state = state();
    let operator = AuthContext {
        principal_id: "opr_ada".into(),
        tenant_id: crate::bff::OPERATOR_TENANT.into(),
        plane: crate::auth::AuthPlane::Operator,
        kind: crate::auth::PrincipalKind::Person,
        roles: Vec::new(),
        token_scopes: None,
        sponsor: None,
        confirmation: crate::auth::ConfirmAssertion::None,
    };

    state
        .run_backup_drill("backup", None, &operator, None)
        .await
        .expect("drill");

    let history = state
        .operator_audit_history()
        .await
        .expect("operator history");
    assert!(
        history
            .iter()
            .any(|record| record.kind == "operator.drill.backup")
    );
    assert!(
        listed(&state)
            .await
            .iter()
            .all(|entry| !entry.kind.starts_with("operator.")),
        "an organisation never lists an operator action"
    );
}
