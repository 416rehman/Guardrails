// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use grdr_core::detect::tunables::TunableValue;
use grdr_core::session::tunables::mass_change_limits_from_ruleset;
use grdr_model::error::CODE_UNAUTHORIZED;
use grdr_model::{
    ActionClass, ControlPoint, DecisionReceipt, LayerKind, ProtoTimestamp, SuppressionScope,
    Verdict,
};

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::store::decision_state::record_receipt_side_effects;
use crate::store::rule_tunables::{SetRuleTunableInput, tuned_session_rules};
use crate::store::surfaces_suppressions::{CreateSuppressionInput, RenewSuppressionInput};
use crate::store::{AppState, StorageBackend};

const ORG: &str = crate::store::organisation_tests::FIXTURE_ID;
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
        receipt_ref: None,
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
                "acc_responder",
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
            "acc_responder",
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
            "acc_responder",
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

fn provider_author() -> AuthContext {
    AuthContext {
        principal_id: "provider@msp.example".to_owned(),
        tenant_id: ORG.to_owned(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["provider-policy-technician".to_owned()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    }
}

#[tokio::test]
async fn round2_enforces_owner_approver_baseline_duplicate_pruning_and_p8_audit() {
    let (state, dir) = store();
    let resp = responder();

    let mut spoof_owner = suppression_input(credential_scope("dev-a"), in_days(14));
    spoof_owner.owner = Some("someone-else@acme.example".into());
    let err = state
        .create_suppression(&resp, spoof_owner)
        .await
        .expect_err("owner mismatch refused");
    assert_eq!(err.code, CODE_UNAUTHORIZED);

    let mut self_approve = suppression_input(credential_scope("dev-a"), in_days(14));
    self_approve.approver_id = Some(resp.principal_id.clone());
    let err = state
        .create_suppression(&resp, self_approve)
        .await
        .expect_err("self-approval refused");
    assert_eq!(err.code, "GRDR-DETECT-0008");

    let baseline_err = state
        .create_suppression(
            &resp,
            CreateSuppressionInput {
                rule_id: "essentials.control-files.write".into(),
                scope: credential_scope("dev-a"),
                justification: "must refuse baseline".into(),
                expires_at: in_days(14),
                owner: None,
                approver_id: None,
                receipt_ref: None,
            },
        )
        .await
        .expect_err("baseline rule cannot be suppressed");
    assert_eq!(baseline_err.code, "GRDR-DETECT-0008");

    let mut with_approver = suppression_input(credential_scope("dev-a"), in_days(14));
    with_approver.approver_id = Some("lead@acme.example".into());
    with_approver.justification = "secret-marker-justification".into();
    let created = state
        .create_suppression(&resp, with_approver)
        .await
        .expect("create");
    let dup_err = state
        .create_suppression(
            &resp,
            suppression_input(credential_scope("dev-a"), in_days(20)),
        )
        .await
        .expect_err("duplicate active scope refused");
    assert_eq!(dup_err.code, "GRDR-DETECT-0008");

    let renewed = state
        .renew_suppression(
            &resp,
            RenewSuppressionInput {
                suppression_id: created.suppression_id.clone(),
                expires_at: in_days(21),
                justification: "renew-marker-text".into(),
                approver_id: None,
            },
        )
        .await
        .expect("renew");
    assert!(
        renewed.approver_id.is_none(),
        "prior approver must not silently carry forward on renewal"
    );

    let mut standalone = state.inner.read().await.clone();
    {
        let mut guard = state.inner.write().await;
        let expired_other = grdr_model::Suppression {
            suppression_id: "sup_other_expired".into(),
            org_id: "org-other".into(),
            rule_id: RULE.into(),
            scope_digest: "deadbeef".into(),
            owner: "other@example".into(),
            justification: "old".into(),
            expires_at: Some(ProtoTimestamp {
                seconds: Timestamp::now().as_second() - 3600,
                nanos: 0,
            }),
            scope: Some(credential_scope("dev-x")),
            created_at: None,
            renewed_at: None,
            renewal_count: 0,
            suppressed_count: 0,
            last_matched_at: None,
            approver_id: None,
        };
        standalone.respond.suppressions.push(expired_other.clone());
        guard.respond.suppressions.push(expired_other);
        let audit_text: String = guard
            .audit
            .iter()
            .map(|a| a.summary.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!audit_text.contains(".aws/credentials"));
        assert!(!audit_text.contains("secret-marker-justification"));
        assert!(!audit_text.contains("renew-marker-text"));
    }
    let refused = state
        .create_suppression(
            &resp,
            suppression_input(credential_scope("dev-z"), in_days(14)),
        )
        .await
        .expect_err("foreign org suppression must fail closed on Disk persistence");
    assert_eq!(refused.code, grdr_ports::CODE_TENANT_SCOPE_MISMATCH);
    super::surfaces_suppressions::prune_expired(&mut standalone, ORG, Timestamp::now());
    assert!(
        standalone
            .respond
            .suppressions
            .iter()
            .any(|s| s.suppression_id == "sup_other_expired"),
        "ORG pruning must never delete another tenant's records"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn round2_provider_auth_user_refusal_device_groups_and_disk_reload() {
    let (state, dir) = store();
    let tenant_author = author();
    let provider = provider_author();
    let err = state
        .set_rule_tunable(
            &tenant_author,
            SetRuleTunableInput {
                rule_id: MASS_CHANGE.into(),
                name: "count_threshold".into(),
                layer: LayerKind::Provider,
                scope_id: None,
                value: Some(TunableValue::Integer(150)),
                locked: true,
                reason: None,
            },
        )
        .await
        .expect_err("tenant author cannot write provider layer");
    assert_eq!(err.code, CODE_UNAUTHORIZED);

    state
        .set_rule_tunable(
            &provider,
            SetRuleTunableInput {
                rule_id: MASS_CHANGE.into(),
                name: "count_threshold".into(),
                layer: LayerKind::Provider,
                scope_id: None,
                value: Some(TunableValue::Integer(150)),
                locked: true,
                reason: Some("secret-tunable-note".into()),
            },
        )
        .await
        .expect("provider technician may write provider layer");

    let user_err = state
        .set_rule_tunable(
            &tenant_author,
            SetRuleTunableInput {
                rule_id: MASS_CHANGE.into(),
                name: "count_threshold".into(),
                layer: LayerKind::User,
                scope_id: Some("u-1".into()),
                value: Some(TunableValue::Integer(100)),
                locked: false,
                reason: None,
            },
        )
        .await
        .expect_err("user layer refused");
    assert_eq!(user_err.code, "GRDR-DETECT-0009");

    {
        let mut guard = state.inner.write().await;
        guard
            .respond
            .device_groups
            .insert(format!("{ORG}::dev-g"), vec!["group-ml".into()]);
        assert!(!guard.audit[0].summary.contains("secret-tunable-note"));
    }
    state
        .set_rule_tunable(
            &tenant_author,
            SetRuleTunableInput {
                rule_id: MASS_CHANGE.into(),
                name: "count_threshold".into(),
                layer: LayerKind::Group,
                scope_id: Some("group-ml".into()),
                value: Some(TunableValue::Integer(120)),
                locked: true,
                reason: None,
            },
        )
        .await
        .expect("tighter group lock");
    let dev_err = state
        .set_rule_tunable(
            &tenant_author,
            SetRuleTunableInput {
                rule_id: MASS_CHANGE.into(),
                name: "count_threshold".into(),
                layer: LayerKind::Device,
                scope_id: Some("dev-g".into()),
                value: Some(TunableValue::Integer(140)),
                locked: false,
                reason: None,
            },
        )
        .await
        .expect_err("device cannot loosen locked member group");
    assert_eq!(dev_err.code, "GRDR-DETECT-0010");

    state
        .create_suppression(
            &responder(),
            suppression_input(credential_scope("dev-g"), in_days(14)),
        )
        .await
        .expect("persisted suppression");
    drop(state);

    let reloaded = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("reload");
    assert_eq!(
        reloaded
            .list_suppressions(ORG, Some(RULE), false)
            .await
            .len(),
        1
    );
    let tunables = reloaded
        .list_rule_tunables(ORG, Some(MASS_CHANGE), None, Some("dev-g"))
        .await;
    let count = tunables
        .iter()
        .find(|t| t.name == "count_threshold")
        .expect("reloaded tunable");
    assert_eq!(count.effective_value, TunableValue::Integer(120));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn round3_rollback_review_receipt_ref_dup_renew_and_custom_provider_refusal() {
    use std::sync::atomic::Ordering;

    let (state, dir) = store();
    let resp = responder();
    let mut initial = suppression_input(credential_scope("dev-r3"), in_days(14));
    initial.approver_id = Some("lead@acme.example".into());
    let created = state
        .create_suppression(&resp, initial)
        .await
        .expect("create");

    // B4-res1: persist failure leaves live state (including approver_id) and audit intact.
    state.fail_persist.store(true, Ordering::SeqCst);
    let audit_len = state.inner.read().await.audit.len();
    assert!(
        state
            .create_suppression(
                &resp,
                suppression_input(credential_scope("dev-fail"), in_days(14))
            )
            .await
            .is_err()
    );
    assert!(
        state
            .renew_suppression(
                &resp,
                RenewSuppressionInput {
                    suppression_id: created.suppression_id.clone(),
                    expires_at: in_days(30),
                    justification: "must roll back".into(),
                    approver_id: None,
                },
            )
            .await
            .is_err()
    );
    assert!(
        state
            .delete_suppression(&resp, &created.suppression_id, Some("must roll back"))
            .await
            .is_err()
    );
    state.fail_persist.store(false, Ordering::SeqCst);
    {
        let guard = state.inner.read().await;
        assert_eq!(guard.audit.len(), audit_len);
        let kept = guard
            .respond
            .suppressions
            .iter()
            .find(|s| s.suppression_id == created.suppression_id)
            .expect("suppression must survive failed delete");
        assert_eq!(kept.approver_id.as_deref(), Some("lead@acme.example"));
    }

    // H-2: renew refuses duplicate active scope_digest held by another suppression.
    {
        let mut dup = created.clone();
        dup.suppression_id = "sup_dup_sibling".into();
        state.inner.write().await.respond.suppressions.push(dup);
    }
    let dup_renew = state
        .renew_suppression(
            &resp,
            RenewSuppressionInput {
                suppression_id: created.suppression_id.clone(),
                expires_at: in_days(30),
                justification: "duplicate sibling active".into(),
                approver_id: None,
            },
        )
        .await
        .expect_err("duplicate active scope_digest refused on renew");
    assert_eq!(dup_renew.code, "GRDR-DETECT-0008");

    // B2-res1: DecideReviewCluster refuses "suppress"; CreateSuppression resolves raw target from receipt_ref
    // and ListReviewQueue derives Suppressed status without a review_overrides row.
    {
        let mut guard = state.inner.write().await;
        let rcpt = denied_read("dev-q", 1);
        guard.attempts.push(grdr_model::ActionAttempt {
            id: rcpt.attempt_id.clone(),
            session_id: rcpt.session_id.clone(),
            device_id: rcpt.device_id.clone(),
            device_name: "host-q".into(),
            agent_name: rcpt.agent_name.clone(),
            action_class: rcpt.action_class,
            control_point: rcpt.control_point,
            target: CREDENTIALS.into(),
            summary: "cred".into(),
            timestamp: rcpt.decided_at,
            ..Default::default()
        });
        guard.respond.device_orgs.insert("dev-q".into(), ORG.into());
        guard.receipts.push(rcpt);
    }
    let queue_before = state.list_review_queue(ORG, "all", "").await;
    let cluster = queue_before
        .clusters
        .iter()
        .find(|c| c.device_id == "dev-q")
        .expect("seeded review cluster");
    let refuse_suppress = state
        .decide_review_cluster(
            grdr_proto::api::surfaces::DecideReviewClusterRequest {
                id: cluster.id.clone(),
                decision: "suppress".into(),
                target_mode: None,
                note: Some("try legacy path".into()),
                actor: None,
            },
            &resp,
        )
        .await
        .expect_err("legacy suppress decision refused");
    assert_eq!(refuse_suppress.code, grdr_model::error::CODE_INVALID_INPUT);

    let via_ref = state
        .create_suppression(
            &resp,
            CreateSuppressionInput {
                rule_id: cluster.rule_id.clone(),
                scope: SuppressionScope {
                    observable: None,
                    agent_type: Some(cluster.agent_name.clone()),
                    device_id: Some(cluster.device_id.clone()),
                    group_id: None,
                },
                justification: "suppressed by receipt ref".into(),
                expires_at: in_days(14),
                owner: None,
                approver_id: None,
                receipt_ref: Some(cluster.receipt_ref.clone()),
            },
        )
        .await
        .expect("create via receipt_ref");
    assert_eq!(
        via_ref.scope.as_ref().and_then(|s| s.observable.as_deref()),
        Some(CREDENTIALS)
    );
    let queue_after = state.list_review_queue(ORG, "all", "").await;
    let cluster_after = queue_after
        .clusters
        .iter()
        .find(|c| c.id == cluster.id)
        .expect("cluster after suppression");
    assert_eq!(
        cluster_after.status,
        grdr_proto::common::ReviewClusterStatus::Suppressed as i32
    );

    // Cross-tenant attempt_id collision must not leak another organisation's attempt target.
    let colliding_id = "att-shared-collision";
    let victim_secret = "/home/victim/.ssh/private-org-b-key";
    {
        let mut guard = state.inner.write().await;
        let victim_attempt = grdr_model::ActionAttempt {
            id: colliding_id.into(),
            session_id: "sess-org-b".into(),
            device_id: "dev-org-b".into(),
            device_name: "host-b".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: victim_secret.into(),
            summary: "victim secret".into(),
            timestamp: Timestamp::now(),
            ..Default::default()
        };
        guard
            .respond
            .device_orgs
            .insert("dev-org-b".into(), "org-other".into());
        guard.attempts.push(victim_attempt);
        let mut attacker_rcpt = denied_read("dev-org-a-collide", 2);
        attacker_rcpt.receipt_id = "rcpt-org-a-collide".into();
        attacker_rcpt.attempt_id = colliding_id.into();
        attacker_rcpt.session_id = "sess-org-a".into();
        guard
            .respond
            .device_orgs
            .insert("dev-org-a-collide".into(), ORG.into());
        guard.receipts.push(attacker_rcpt);
    }
    let collide_err = state
        .create_suppression(
            &resp,
            CreateSuppressionInput {
                rule_id: cluster.rule_id.clone(),
                scope: SuppressionScope {
                    observable: None,
                    agent_type: Some("claude-code".into()),
                    device_id: Some("dev-org-a-collide".into()),
                    group_id: None,
                },
                justification: "attempt collision probe".into(),
                expires_at: in_days(7),
                owner: None,
                approver_id: None,
                receipt_ref: Some("rcpt-org-a-collide".into()),
            },
        )
        .await
        .expect_err("colliding foreign attempt_id must fail closed");
    assert_eq!(collide_err.code, grdr_model::error::CODE_NOT_FOUND);
    let org_a_queue = state.list_review_queue(ORG, "all", "").await;
    assert!(
        !org_a_queue
            .clusters
            .iter()
            .any(|c| c.target_preview.contains("private-org-b-key")
                || c.receipt_ref == "rcpt-org-a-collide"),
        "review queue leaked or matched foreign colliding attempt"
    );

    use crate::confirm::ConfirmRequestTarget as _;
    let desc = grdr_proto::common::find_method(
        "/grdr.api.response.v1alpha1.ResponseService/CreateSuppression",
    )
    .expect("CreateSuppression descriptor");
    let preview = grdr_proto::api::response::CreateSuppressionRequest {
        rule_id: "essentials.credential-stores".into(),
        scope: Some(grdr_proto::canonical::finding::SuppressionScope {
            observable: None,
            agent_type: Some("claude-code".into()),
            device_id: Some("dev-q".into()),
            group_id: None,
        }),
        justification: "reviewed safe".into(),
        expires_at: None,
        owner: None,
        approver_id: None,
        receipt_ref: Some("rcpt-preview-1".into()),
    }
    .preview_summary(desc);
    assert!(
        preview.contains("observable(from receipt_ref)"),
        "preview omitted receipt_ref observable: {preview}"
    );

    // H-3: separate tenant roles holding draft.write + change.approve cannot write LayerKind::Provider.
    let custom_auth = AuthContext {
        principal_id: "custom@acme.example".into(),
        tenant_id: ORG.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["policy-author".into(), "policy-approver".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    };
    let custom_err = state
        .set_rule_tunable(
            &custom_auth,
            SetRuleTunableInput {
                rule_id: MASS_CHANGE.into(),
                name: "count_threshold".into(),
                layer: LayerKind::Provider,
                scope_id: None,
                value: Some(TunableValue::Integer(150)),
                locked: true,
                reason: None,
            },
        )
        .await
        .expect_err("non-provider roles refused on provider layer");
    assert_eq!(custom_err.code, CODE_UNAUTHORIZED);
    assert!(custom_err.message.contains("built-in provider policy role"));

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn tuning_and_ingest_refuse_foreign_org_and_defer_confirm_audit_mark() {
    use std::collections::BTreeSet;
    let (state, dir) = store();
    let storage = state.storage.as_ref().expect("disk storage");

    let foreign_set = BTreeSet::from(["org-other".to_owned()]);
    assert_eq!(
        storage
            .load_org_suppressions(&foreign_set)
            .expect_err("foreign suppressions read")
            .code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );
    assert_eq!(
        storage
            .load_org_tunables(&foreign_set)
            .expect_err("foreign tunables read")
            .code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );
    let invalid_set = BTreeSet::from(["bad/org".to_owned()]);
    assert!(storage.load_org_suppressions(&invalid_set).is_err());
    let padded_set = BTreeSet::from([format!(" {ORG} ")]);
    assert_eq!(
        storage
            .load_org_suppressions(&padded_set)
            .expect_err("padded org id must fail exact match")
            .code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );

    let mut bad_data = state.inner.read().await.clone();
    bad_data.detections.org_tuning_index.insert(ORG.into());
    bad_data.respond.suppressions.push(grdr_model::Suppression {
        suppression_id: "sup-should-not-write".into(),
        org_id: ORG.into(),
        rule_id: RULE.into(),
        scope_digest: "cafebabe".into(),
        owner: "owner@example".into(),
        justification: "must not partially persist".into(),
        expires_at: in_days(7),
        scope: Some(credential_scope("dev-no-write")),
        created_at: None,
        renewed_at: None,
        renewal_count: 0,
        suppressed_count: 0,
        last_matched_at: None,
        approver_id: None,
    });
    bad_data
        .detections
        .org_tuning_index
        .insert("org-zzz".into());
    assert_eq!(
        storage
            .persist_org_tuning(&bad_data)
            .expect_err("foreign tuning index write")
            .code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );
    let own_set = BTreeSet::from([ORG.to_owned()]);
    assert!(
        storage
            .load_org_suppressions(&own_set)
            .expect("load own suppressions")
            .is_empty(),
        "pre-validation must prevent partial writes for self org when a later org fails"
    );

    let foreign_auth = AuthContext {
        principal_id: "other@example".into(),
        tenant_id: "org-other".into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["responder".into(), "policy-author".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    };
    assert_eq!(
        state
            .create_suppression(
                &foreign_auth,
                suppression_input(credential_scope("dev-a"), in_days(7)),
            )
            .await
            .expect_err("foreign create_suppression")
            .code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );
    assert_eq!(
        state
            .renew_suppression(
                &foreign_auth,
                RenewSuppressionInput {
                    suppression_id: "sup-1".into(),
                    expires_at: in_days(14),
                    justification: "nope".into(),
                    approver_id: None,
                },
            )
            .await
            .expect_err("foreign renew_suppression")
            .code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );
    assert_eq!(
        state
            .delete_suppression(&foreign_auth, "sup-1", None)
            .await
            .expect_err("foreign delete_suppression")
            .code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );
    assert_eq!(
        state
            .set_rule_tunable(
                &foreign_auth,
                SetRuleTunableInput {
                    rule_id: MASS_CHANGE.into(),
                    name: "count_threshold".into(),
                    layer: LayerKind::Org,
                    scope_id: None,
                    value: Some(TunableValue::Integer(100)),
                    locked: false,
                    reason: None,
                },
            )
            .await
            .expect_err("foreign set_rule_tunable")
            .code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );
    assert_eq!(
        state
            .decide_review_cluster(
                grdr_proto::api::surfaces::DecideReviewClusterRequest {
                    id: "rev-1".into(),
                    decision: "dismiss".into(),
                    target_mode: None,
                    note: None,
                    actor: None,
                },
                &foreign_auth,
            )
            .await
            .expect_err("foreign decide_review_cluster")
            .code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );
    assert!(
        state
            .list_suppressions("org-other", None, true)
            .await
            .is_empty()
    );
    assert!(
        state
            .list_rule_tunables("org-other", None, None, None)
            .await
            .is_empty()
    );
    assert!(
        state
            .list_review_queue("org-other", "all", "")
            .await
            .clusters
            .is_empty()
    );

    // Foreign device_orgs entry must reject ingest_observed_attempts and roll back prior items.
    {
        let mut guard = state.inner.write().await;
        guard
            .respond
            .device_orgs
            .insert("dev-foreign".into(), "org-other".into());
    }
    let before_attempts = state.inner.read().await.attempts.len();
    let ok_attempt = grdr_model::ActionAttempt {
        id: "att-ok".into(),
        session_id: "ses-ok".into(),
        device_id: "dev-ok".into(),
        device_name: "ok".into(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::FileRead,
        control_point: ControlPoint::Hook,
        target: "/tmp/ok".into(),
        summary: "ok".into(),
        timestamp: Timestamp::now(),
        ..Default::default()
    };
    let foreign_attempt = grdr_model::ActionAttempt {
        id: "att-foreign".into(),
        session_id: "ses-foreign".into(),
        device_id: "dev-foreign".into(),
        device_name: "foreign".into(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::FileRead,
        control_point: ControlPoint::Hook,
        target: "/tmp/foreign".into(),
        summary: "foreign".into(),
        timestamp: Timestamp::now(),
        ..Default::default()
    };
    assert_eq!(
        state
            .ingest_observed_attempts("src-1", vec![ok_attempt, foreign_attempt])
            .await
            .expect_err("foreign device_orgs ingest")
            .code,
        grdr_ports::CODE_TENANT_SCOPE_MISMATCH
    );
    assert_eq!(state.inner.read().await.attempts.len(), before_attempts);

    // Confirm audit flag must stay unset if persist_store fails.
    let audit_flag = crate::auth::ConfirmAuditFlag::default();
    let failing_auth = AuthContext {
        principal_id: "responder@acme.example".into(),
        tenant_id: ORG.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["responder".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ServerConfirmed {
            evidence: crate::auth::VerifiedConfirmEvidence {
                confirm_class: "destructive".into(),
                nonce_id: Some("n-1".into()),
                request_digest: "deadbeef".into(),
                typed_name: None,
                proof_ref: None,
                proof_meta: None,
            },
            approval_key_registered: false,
            audit_recorded: audit_flag.clone(),
        },
    };
    let created = state
        .create_suppression(
            &responder(),
            suppression_input(credential_scope("dev-persist-ok"), in_days(7)),
        )
        .await
        .expect("seed suppression for renew/delete fail_persist checks");
    state
        .fail_persist
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        state
            .create_suppression(
                &failing_auth,
                suppression_input(credential_scope("dev-persist-fail"), in_days(7)),
            )
            .await
            .is_err()
    );
    assert!(
        state
            .renew_suppression(
                &failing_auth,
                RenewSuppressionInput {
                    suppression_id: created.suppression_id.clone(),
                    expires_at: in_days(14),
                    justification: "retry".into(),
                    approver_id: None,
                },
            )
            .await
            .is_err()
    );
    assert!(
        state
            .delete_suppression(&failing_auth, &created.suppression_id, None)
            .await
            .is_err()
    );
    assert!(
        !audit_flag.0.load(std::sync::atomic::Ordering::SeqCst),
        "confirm audit flag must not be marked when persist_store fails"
    );
    state
        .fail_persist
        .store(false, std::sync::atomic::Ordering::SeqCst);

    let _ = std::fs::remove_dir_all(dir);
}
