// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use grdr_core::detect::tunables::TunableValue;
use grdr_core::session::tunables::mass_change_limits_from_ruleset;
use grdr_model::{
    ActionClass, ControlPoint, DecisionReceipt, LayerKind, ProtoTimestamp, SuppressionScope,
    Verdict,
};

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::store::decision_state::record_receipt_side_effects;
use crate::store::rule_tunables::{SetRuleTunableInput, tuned_session_rules};
use crate::store::surfaces_suppressions::{CreateSuppressionInput, RenewSuppressionInput};
use crate::store::{AppState, StorageBackend};

const ORG: &str = "org-acme";
const RULE: &str = "grdr.det.core.r04.credential-read";
const CREDENTIALS: &str = "/home/alice/.aws/credentials";
const MASS_CHANGE: &str = "grdr.destructive.mass-change";
const DAY_SECS: i64 = 86_400;

fn author() -> AuthContext {
    AuthContext {
        principal_id: "author@acme.example".to_owned(),
        tenant_id: ORG.to_owned(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["policy-author".to_owned()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    }
}

fn responder() -> AuthContext {
    AuthContext {
        principal_id: "responder@acme.example".to_owned(),
        tenant_id: ORG.to_owned(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["responder".to_owned()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    }
}

fn store() -> (AppState, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("grdr-suppress-{}", uuid::Uuid::now_v7()));
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("init store");
    (state, dir)
}

fn in_days(days: i64) -> Option<ProtoTimestamp> {
    Some(ProtoTimestamp {
        seconds: Timestamp::now().as_second() + days * DAY_SECS,
        nanos: 0,
    })
}

fn credential_scope(device: &str) -> SuppressionScope {
    SuppressionScope {
        observable: Some("~/.aws/credentials".into()),
        device_id: Some(device.into()),
        ..SuppressionScope::default()
    }
}

fn suppression_input(
    scope: SuppressionScope,
    expires_at: Option<ProtoTimestamp>,
) -> CreateSuppressionInput {
    CreateSuppressionInput {
        rule_id: RULE.into(),
        scope,
        justification: "expected local profile read".into(),
        expires_at,
        owner: None,
        approver_id: None,
    }
}

fn denied_read(device: &str, n: u32) -> DecisionReceipt {
    DecisionReceipt {
        receipt_id: format!("rcpt-{device}-{n}"),
        attempt_id: format!("att-{device}-{n}"),
        session_id: format!("sess-{device}"),
        device_id: device.into(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::FileRead,
        control_point: ControlPoint::Hook,
        target: CREDENTIALS.into(),
        verdict: Verdict::Deny,
        would_be: None,
        rule_id: Some(RULE.into()),
        pack_id: None,
        mode_applied: None,
        grant_id: None,
        reason: "credential read".into(),
        next_step: String::new(),
        receipt_digest: "digest".into(),
        decided_at: Timestamp::now(),
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    }
}

#[tokio::test]
async fn suppressed_match_is_counted_on_one_device_and_still_raises_on_another() {
    let (state, dir) = store();
    let auth = responder();
    state
        .create_suppression(
            &auth,
            suppression_input(credential_scope("dev-a"), in_days(14)),
        )
        .await
        .expect("create suppression");

    {
        let mut guard = state.inner.write().await;
        let before = guard.findings.len();
        for n in 0..2 {
            record_receipt_side_effects(
                &mut guard,
                ORG,
                "host-a",
                &denied_read("dev-a", n),
                Timestamp::now(),
            );
        }
        assert_eq!(
            guard.findings.len(),
            before,
            "suppressed device raises no Finding"
        );
        record_receipt_side_effects(
            &mut guard,
            ORG,
            "host-b",
            &denied_read("dev-b", 0),
            Timestamp::now(),
        );
        assert_eq!(
            guard.findings.len(),
            before + 1,
            "another device still raises a Finding"
        );
    }
    let listed = state.list_suppressions(ORG, Some(RULE), false).await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].suppressed_count, 2);
    assert!(listed[0].last_matched_at.is_some());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn refuses_missing_expiry_whole_rule_scope_and_over_long_expiry() {
    let (state, dir) = store();
    let auth = responder();
    for (scope, expiry) in [
        (credential_scope("dev-a"), None),
        (SuppressionScope::default(), in_days(14)),
        (credential_scope("dev-a"), in_days(91)),
    ] {
        let err = state
            .create_suppression(&auth, suppression_input(scope, expiry))
            .await
            .expect_err("must be refused");
        assert_eq!(err.code, "GRDR-DETECT-0008", "{}", err.message);
    }
    assert!(state.list_suppressions(ORG, None, true).await.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn renewal_is_audited_and_removal_raises_findings_again() {
    let (state, dir) = store();
    let auth = responder();
    let created = state
        .create_suppression(
            &auth,
            suppression_input(credential_scope("dev-a"), in_days(7)),
        )
        .await
        .expect("create");
    let renewed = state
        .renew_suppression(
            &auth,
            RenewSuppressionInput {
                suppression_id: created.suppression_id.clone(),
                expires_at: in_days(60),
                justification: "still a build host".into(),
                approver_id: None,
            },
        )
        .await
        .expect("renew");
    assert_eq!(renewed.renewal_count, 1);
    state
        .delete_suppression(&auth, &created.suppression_id, Some("host retired"))
        .await
        .expect("remove");
    let missing = state
        .delete_suppression(&auth, &created.suppression_id, None)
        .await
        .expect_err("already removed");
    assert_eq!(missing.code, "GRDR-DETECT-0011");
    {
        let mut guard = state.inner.write().await;
        let before = guard.findings.len();
        record_receipt_side_effects(
            &mut guard,
            ORG,
            "host-a",
            &denied_read("dev-a", 9),
            Timestamp::now(),
        );
        assert_eq!(guard.findings.len(), before + 1);
        let kinds: Vec<&str> = guard.audit.iter().map(|a| a.kind.as_str()).collect();
        for kind in [
            "suppression.created",
            "suppression.renewed",
            "suppression.removed",
        ] {
            assert!(kinds.contains(&kind), "audit lacks {kind}");
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn count_threshold_for_one_group_changes_only_that_group() {
    let (state, dir) = store();
    let auth = author();
    state
        .set_rule_tunable(
            &auth,
            SetRuleTunableInput {
                rule_id: MASS_CHANGE.into(),
                name: "count_threshold".into(),
                layer: LayerKind::Group,
                scope_id: Some("group-codegen".into()),
                value: Some(TunableValue::Integer(400)),
                locked: false,
                reason: Some("code generation touches many files".into()),
            },
        )
        .await
        .expect("set tunable");

    let view = |group: &'static str| {
        let state = state.clone();
        async move {
            state
                .list_rule_tunables(ORG, Some(MASS_CHANGE), Some(group), None)
                .await
                .into_iter()
                .find(|t| t.name == "count_threshold")
                .expect("declared tunable")
        }
    };
    let codegen = view("group-codegen").await;
    assert_eq!(codegen.effective_value, TunableValue::Integer(400));
    assert!(codegen.overridden);
    let other = view("group-other").await;
    assert_eq!(other.effective_value, TunableValue::Integer(200));
    assert!(!other.overridden);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn device_tunable_reaches_the_session_rules_the_server_evaluates() {
    let (state, dir) = store();
    let auth = author();
    state
        .set_rule_tunable(
            &auth,
            SetRuleTunableInput {
                rule_id: MASS_CHANGE.into(),
                name: "count_threshold".into(),
                layer: LayerKind::Device,
                scope_id: Some("dev-a".into()),
                value: Some(TunableValue::Integer(400)),
                locked: false,
                reason: None,
            },
        )
        .await
        .expect("set tunable");
    let guard = state.inner.read().await;
    let tuned = |device: &str| {
        tuned_session_rules(&guard, ORG, device)
            .map(|rules| mass_change_limits_from_ruleset(&rules).threshold)
    };
    assert_eq!(tuned("dev-a"), Some(400));
    assert_eq!(tuned("dev-b"), Some(200));
    assert_eq!(
        tuned_session_rules(&guard, "org-other", "dev-a").map(|_| ()),
        None
    );
    drop(guard);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn locked_upper_layer_value_cannot_be_loosened_lower_down() {
    let (state, dir) = store();
    let auth = author();
    let set = |layer, scope: Option<&str>, value, locked| SetRuleTunableInput {
        rule_id: MASS_CHANGE.into(),
        name: "count_threshold".into(),
        layer,
        scope_id: scope.map(str::to_owned),
        value: Some(TunableValue::Integer(value)),
        locked,
        reason: None,
    };
    state
        .set_rule_tunable(&auth, set(LayerKind::Org, None, 150, true))
        .await
        .expect("org locks a tighter threshold");
    let err = state
        .set_rule_tunable(
            &auth,
            set(LayerKind::Group, Some("group-codegen"), 400, false),
        )
        .await
        .expect_err("looser than the locked org value");
    assert_eq!(err.code, "GRDR-DETECT-0010", "{}", err.message);
    state
        .set_rule_tunable(
            &auth,
            set(LayerKind::Group, Some("group-codegen"), 100, false),
        )
        .await
        .expect("tightening below a lock is allowed");
    let _ = std::fs::remove_dir_all(dir);
}
