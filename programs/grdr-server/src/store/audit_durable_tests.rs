// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The durable audit log keeps what every writer added, whichever writer persists next
//! (issue 542).

use std::path::PathBuf;

use grdr_model::{ActionClass, AuditEntry, CreateRuleInput, Mode, RuleMatch};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::auth::DEFAULT_TENANT;

use super::policy_ops::PolicyWriter;
use super::{AppState, AuditActor, StorageBackend};

const KEPT_ENTRIES: usize = 600;

struct StateDir(PathBuf);

impl StateDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("grdr-audit-{}", Uuid::now_v7())))
    }

    fn open(&self) -> AppState {
        crate::fleet_key::ensure_online_keys(&self.0);
        AppState::init(StorageBackend::Disk(self.0.clone()), false).expect("state")
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn alice() -> AuditActor {
    AuditActor::person("acc_alice")
}

fn rule_input() -> CreateRuleInput {
    CreateRuleInput {
        pack_id: None,
        title: "Observe Git".into(),
        description: "Observe Git commands".into(),
        mode: Mode::Watch,
        min_grade: None,
        matcher: RuleMatch {
            action_classes: vec![ActionClass::Exec],
            target_prefixes: vec!["git".into()],
            target_contains: Vec::new(),
            agents: Vec::new(),
        },
        reason_template: "Git command observed".into(),
        cedar: None,
    }
}

fn recorded(count: usize) -> Vec<AuditEntry> {
    let now = Timestamp::now();
    (0..count)
        .map(|i| {
            alice().entry(
                now.checked_sub(SignedDuration::from_secs(1))
                    .expect("past instant"),
                "policy.rule.updated",
                format!("rule-{i}"),
                "Changed a rule",
                Some(DEFAULT_TENANT.to_owned()),
            )
        })
        .collect()
}

async fn durable_audit(state: &AppState) -> Vec<AuditEntry> {
    let data = state.inner.read().await;
    state.audit_snapshot(&data).expect("durable audit")
}

#[tokio::test]
async fn six_hundred_entries_survive_an_org_intel_change_then_a_rule_edit() {
    let dir = StateDir::new();
    let state = dir.open();
    {
        let mut data = state.inner.write().await;
        state
            .append_endpoint_audit(&mut data, &recorded(KEPT_ENTRIES))
            .expect("append");
    }
    let sample =
        include_str!("../../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json");
    state
        .upsert_org_intel_pack(
            DEFAULT_TENANT,
            &alice(),
            super::org_intel_ops::UpsertOrgIntelPackInput::Draft {
                id: "org.audit.test".into(),
                version: 1,
                expires_at: Timestamp::now()
                    .checked_add(SignedDuration::from_secs(3_600))
                    .expect("expiry"),
                mode: Mode::Ask,
                pack: sample.to_owned(),
            },
            Timestamp::now(),
        )
        .await
        .expect("org intel change");
    state
        .create_rule(PolicyWriter::for_test("acc_alice"), rule_input())
        .await
        .expect("rule edit");

    let audit = durable_audit(&state).await;
    let count = |kind: &str| audit.iter().filter(|e| e.kind == kind).count();
    assert_eq!(count("policy.rule.updated"), KEPT_ENTRIES);
    assert_eq!(count("org_intel.pack_upserted"), 1);
    assert_eq!(count("policy.rule.created"), 1);
    assert!(
        audit
            .iter()
            .filter(|e| e.kind == "org_intel.pack_upserted")
            .all(|e| e.actor == "acc_alice" && e.actor_kind == grdr_model::AuditActorKind::Person)
    );
}

#[tokio::test]
async fn a_rule_edit_keeps_entries_another_writer_added_to_the_durable_log() {
    let dir = StateDir::new();
    let state = dir.open();
    let other_replica = AuditActor::device("dev_other").entry(
        Timestamp::now(),
        "device.revoked",
        "dev_other",
        "Credential revoked",
        Some(DEFAULT_TENANT.to_owned()),
    );
    state
        .storage
        .as_ref()
        .expect("durable store")
        .merge_audit(std::slice::from_ref(&other_replica))
        .expect("other writer");
    state
        .create_rule(PolicyWriter::for_test("acc_alice"), rule_input())
        .await
        .expect("rule edit");

    let audit = durable_audit(&state).await;
    assert!(audit.iter().any(|e| e.id == other_replica.id));
    assert!(audit.iter().any(|e| e.kind == "policy.rule.created"));
}

#[tokio::test]
async fn a_policy_change_a_standby_refuses_leaves_no_audit_entry() {
    let dir = StateDir::new();
    let state = dir.open();
    state
        .storage
        .as_ref()
        .expect("durable store")
        .force_standby_for_test();
    let refused = state
        .create_rule(PolicyWriter::for_test("acc_alice"), rule_input())
        .await;

    assert!(refused.is_err());
    assert!(
        durable_audit(&state)
            .await
            .iter()
            .all(|e| e.kind != "policy.rule.created")
    );
}
