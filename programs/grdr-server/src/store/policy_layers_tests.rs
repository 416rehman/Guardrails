// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::error::CODE_UNAUTHORIZED;
use grdr_model::{
    ActionClass, CreateRuleInput, LAYER_VIOLATION_KIND, LayerKind, LayerLock, LayerScope, Mode,
    PolicyPack, RuleMatch, SettingSource, UpdateRuleInput, UpdateRuleModeInput,
};

use super::customer_packs::CODE_PACK_READ_ONLY;
use super::policy_layers::{
    CODE_LAYER_SCOPE_UNKNOWN, LayerRuleChange, PolicyView, SetLayerRuleInput,
};
use super::policy_ops::PolicyWriter;
use super::{AppState, StorageBackend};

const ORG: &str = "org-acme";
const ADMIN: &str = "admin@acme.example";

fn store() -> AppState {
    let dir = std::env::temp_dir().join(format!("grdr-layers-{}", uuid::Uuid::now_v7()));
    AppState::init(StorageBackend::Disk(dir), false).expect("init store")
}

fn writer() -> PolicyWriter<'static> {
    PolicyWriter::for_test_org(ORG, ADMIN)
}

fn scope(kind: LayerKind, id: Option<&str>) -> LayerScope {
    LayerScope::new(kind, id).expect("valid scope")
}

fn set(scope: LayerScope, rule_id: &str, mode: Mode, lock: LayerLock) -> SetLayerRuleInput {
    SetLayerRuleInput {
        scope,
        rule_id: rule_id.into(),
        setting: Some((mode, lock)),
    }
}

async fn create_rule(state: &AppState, title: &str, mode: Mode) -> String {
    state
        .create_rule(
            writer(),
            CreateRuleInput {
                pack_id: None,
                title: title.into(),
                description: "A customer rule".into(),
                mode,
                min_grade: None,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::NetRequest],
                    target_prefixes: vec!["http://layers.example/".into()],
                    target_contains: Vec::new(),
                    agents: Vec::new(),
                },
                reason_template: "Layered".into(),
                cedar: None,
            },
        )
        .await
        .expect("create rule")
        .id
}

async fn join_group(state: &AppState, device: &str, group: &str) {
    let mut guard = state.inner.write().await;
    guard
        .respond
        .device_groups
        .insert(format!("{ORG}::{device}"), vec![group.into()]);
}

async fn effective_mode(state: &AppState, view: &PolicyView, rule_id: &str) -> Mode {
    state
        .effective_policy(ORG, view)
        .await
        .expect("effective policy")
        .rules
        .iter()
        .find(|rule| rule.rule_id == rule_id)
        .map(|rule| rule.mode)
        .expect("rule resolved")
}

async fn violation_audits(state: &AppState) -> usize {
    let guard = state.inner.read().await;
    guard
        .audit
        .iter()
        .filter(|entry| entry.kind == LAYER_VIOLATION_KIND)
        .count()
}

#[tokio::test]
async fn group_cannot_weaken_an_org_lock_but_can_tighten_it() {
    let state = store();
    let rule = create_rule(&state, "Layered egress", Mode::Watch).await;
    join_group(&state, "dev-1", "eng").await;
    let org = scope(LayerKind::Org, None);
    let eng = scope(LayerKind::Group, Some("eng"));

    state
        .set_layer_rule(writer(), set(org, &rule, Mode::Ask, LayerLock::Locked))
        .await
        .expect("org lock");

    let weaker = state
        .set_layer_rule(
            writer(),
            set(eng.clone(), &rule, Mode::Watch, LayerLock::Default),
        )
        .await
        .expect("set returns the violation");
    assert!(matches!(
        weaker,
        LayerRuleChange::Dropped(ref v) if v.scope == eng && v.attempted == Mode::Watch
    ));
    assert_eq!(violation_audits(&state).await, 1);
    assert_eq!(
        effective_mode(&state, &PolicyView::group("eng"), &rule).await,
        Mode::Ask
    );

    let stricter = state
        .set_layer_rule(
            writer(),
            set(eng.clone(), &rule, Mode::Block, LayerLock::Default),
        )
        .await
        .expect("stricter setting");
    match stricter {
        LayerRuleChange::Applied(effective) => {
            assert_eq!(effective.mode, Mode::Block);
            assert_eq!(effective.source, SettingSource::Layer(eng));
        }
        LayerRuleChange::Dropped(v) => panic!("tightening was dropped: {v:?}"),
    }
    assert_eq!(
        effective_mode(&state, &PolicyView::organisation(), &rule).await,
        Mode::Ask
    );
}

#[tokio::test]
async fn a_lock_set_after_a_group_setting_drops_it_and_is_reported() {
    let state = store();
    let rule = create_rule(&state, "Late lock", Mode::Watch).await;
    join_group(&state, "dev-1", "eng").await;
    let eng = scope(LayerKind::Group, Some("eng"));

    state
        .set_layer_rule(
            writer(),
            set(eng.clone(), &rule, Mode::Watch, LayerLock::Default),
        )
        .await
        .expect("group setting");
    state
        .set_layer_rule(
            writer(),
            set(
                scope(LayerKind::Org, None),
                &rule,
                Mode::Ask,
                LayerLock::Locked,
            ),
        )
        .await
        .expect("org lock");

    let policy = state
        .effective_policy(ORG, &PolicyView::group("eng"))
        .await
        .expect("group view");
    let resolved = policy
        .rules
        .iter()
        .find(|r| r.rule_id == rule)
        .expect("rule");
    assert_eq!(resolved.mode, Mode::Ask);
    assert_eq!(policy.violations.len(), 1);
    assert_eq!(policy.violations[0].scope, eng);
    assert_eq!(violation_audits(&state).await, 1);
}

#[tokio::test]
async fn groups_with_different_overrides_get_their_own_effective_policy() {
    let state = store();
    let rule = create_rule(&state, "Per group", Mode::Ask).await;
    join_group(&state, "dev-1", "strict").await;
    join_group(&state, "dev-2", "relaxed").await;
    for (group, mode) in [("strict", Mode::Block), ("relaxed", Mode::Watch)] {
        state
            .set_layer_rule(
                writer(),
                set(
                    scope(LayerKind::Group, Some(group)),
                    &rule,
                    mode,
                    LayerLock::Default,
                ),
            )
            .await
            .expect("group setting");
    }

    let strict = state
        .effective_policy(ORG, &PolicyView::group("strict"))
        .await
        .unwrap();
    let relaxed = state
        .effective_policy(ORG, &PolicyView::group("relaxed"))
        .await
        .unwrap();
    assert_ne!(strict.effective_hash, relaxed.effective_hash);

    let guard = state.inner.read().await;
    let mode_for = |device: &str| {
        state
            .device_packs(&guard, ORG, device)
            .expect("device packs")
            .iter()
            .flat_map(|pack| &pack.rules)
            .find(|r| r.id == rule)
            .map(|r| r.mode)
    };
    assert_eq!(mode_for("dev-1"), Some(Mode::Block));
    assert_eq!(mode_for("dev-2"), Some(Mode::Watch));
    assert_eq!(
        mode_for("dev-3"),
        Some(Mode::Ask),
        "a device in no group keeps the pack mode"
    );
}

#[tokio::test]
async fn a_group_pack_reaches_only_the_devices_in_that_group() {
    let state = store();
    join_group(&state, "dev-1", "eng").await;
    let created = state
        .create_rule(
            writer(),
            CreateRuleInput {
                pack_id: Some("customer.group.eng".into()),
                title: "Engineering only".into(),
                description: String::new(),
                mode: Mode::Ask,
                min_grade: None,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::NetRequest],
                    target_prefixes: vec!["http://eng.example/".into()],
                    target_contains: Vec::new(),
                    agents: Vec::new(),
                },
                reason_template: String::new(),
                cedar: None,
            },
        )
        .await
        .expect("group rule");

    let guard = state.inner.read().await;
    let holds_rule = |device: &str| {
        state
            .device_packs(&guard, ORG, device)
            .expect("device packs")
            .iter()
            .any(|pack| pack.rules.iter().any(|r| r.id == created.id))
    };
    assert!(holds_rule("dev-1"));
    assert!(!holds_rule("dev-2"));
}

#[tokio::test]
async fn changed_packs_are_re_signed_and_untouched_packs_keep_their_signature() {
    let state = store();
    let rule = create_rule(&state, "Signed", Mode::Ask).await;
    join_group(&state, "dev-1", "eng").await;
    state
        .set_layer_rule(
            writer(),
            set(
                scope(LayerKind::Group, Some("eng")),
                &rule,
                Mode::Block,
                LayerLock::Default,
            ),
        )
        .await
        .expect("group setting");

    let guard = state.inner.read().await;
    let stored: Vec<PolicyPack> = guard.packs_for(ORG).to_vec();
    let delivered = state
        .device_packs(&guard, ORG, "dev-1")
        .expect("device packs");
    let customer = delivered
        .iter()
        .find(|p| p.rules.iter().any(|r| r.id == rule))
        .expect("customer pack");
    let original = stored
        .iter()
        .find(|p| p.id == customer.id)
        .expect("stored pack");
    assert_ne!(customer.signature, original.signature);
    assert!(customer.signature.is_some());
    for pack in delivered.iter().filter(|p| p.id != customer.id) {
        let before = stored
            .iter()
            .find(|p| p.id == pack.id)
            .expect("stored pack");
        assert_eq!(pack.signature, before.signature);
    }
}

#[tokio::test]
async fn a_vendor_pack_update_keeps_customer_settings_and_rules() {
    let state = store();
    let rule = create_rule(&state, "Survives updates", Mode::Watch).await;
    let managed_rule = {
        let guard = state.inner.read().await;
        guard
            .packs_for(ORG)
            .iter()
            .filter(|p| LayerScope::owning_customer_pack(&p.id).is_none())
            .flat_map(|p| &p.rules)
            .find(|r| !r.locked)
            .map(|r| r.id.clone())
            .expect("an unlocked managed rule")
    };
    state
        .update_rule_mode(
            writer(),
            &managed_rule,
            UpdateRuleModeInput {
                mode: Mode::Block,
                replay_confirmed: None,
            },
        )
        .await
        .expect("managed rule through the org layer");

    {
        let mut guard = state.inner.write().await;
        for pack in guard
            .org_packs_mut(ORG)
            .iter_mut()
            .filter(|p| LayerScope::owning_customer_pack(&p.id).is_none())
        {
            pack.version = "next".into();
            for r in &mut pack.rules {
                r.mode = Mode::Watch;
            }
        }
    }

    assert_eq!(
        effective_mode(&state, &PolicyView::organisation(), &managed_rule).await,
        Mode::Block
    );
    assert_eq!(
        effective_mode(&state, &PolicyView::organisation(), &rule).await,
        Mode::Watch
    );
}

#[tokio::test]
async fn managed_packs_are_read_only_and_customer_rules_default_to_the_org_pack() {
    let state = store();
    let managed = {
        let guard = state.inner.read().await;
        guard
            .packs_for(ORG)
            .iter()
            .find(|p| LayerScope::owning_customer_pack(&p.id).is_none())
            .cloned()
            .expect("a managed pack")
    };
    let managed_rule = managed.rules.first().expect("a rule").id.clone();

    let edit = state
        .update_rule(
            writer(),
            &managed_rule,
            UpdateRuleInput {
                title: Some("renamed".into()),
                description: None,
                mode: None,
                min_grade: None,
                matcher: None,
                reason_template: None,
                cedar: None,
            },
        )
        .await
        .expect_err("managed rule edit refused");
    assert_eq!(edit.code, CODE_PACK_READ_ONLY);

    let into_managed = state
        .create_rule(
            writer(),
            CreateRuleInput {
                pack_id: Some(managed.id.clone()),
                title: "Into a managed pack".into(),
                description: String::new(),
                mode: Mode::Watch,
                min_grade: None,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::NetRequest],
                    target_prefixes: Vec::new(),
                    target_contains: Vec::new(),
                    agents: Vec::new(),
                },
                reason_template: String::new(),
                cedar: None,
            },
        )
        .await
        .expect_err("managed pack refused");
    assert_eq!(into_managed.code, CODE_PACK_READ_ONLY);

    create_rule(&state, "Org rule", Mode::Ask).await;
    let guard = state.inner.read().await;
    assert!(guard.packs_for(ORG).iter().any(|p| p.id == "customer.org"));
    assert!(
        !guard
            .packs_for(ORG)
            .iter()
            .any(|p| p.id == "pack-essentials-slice0"
                && p.rules.iter().any(|r| r.title == "Org rule"))
    );
}

#[tokio::test]
async fn unknown_scopes_and_unproven_provider_writers_are_refused() {
    let state = store();
    let rule = create_rule(&state, "Scoped", Mode::Ask).await;

    let unknown_group = state
        .set_layer_rule(
            writer(),
            set(
                scope(LayerKind::Group, Some("ghosts")),
                &rule,
                Mode::Block,
                LayerLock::Default,
            ),
        )
        .await
        .expect_err("a group with no devices");
    assert_eq!(unknown_group.code, CODE_LAYER_SCOPE_UNKNOWN);

    let provider = state
        .set_layer_rule(
            writer(),
            set(
                scope(LayerKind::Provider, None),
                &rule,
                Mode::Block,
                LayerLock::Locked,
            ),
        )
        .await
        .expect_err("provider layer needs a signed-in provider role");
    assert_eq!(provider.code, CODE_UNAUTHORIZED);

    let missing = state
        .set_layer_rule(
            writer(),
            set(
                scope(LayerKind::Org, None),
                "no.such.rule",
                Mode::Block,
                LayerLock::Default,
            ),
        )
        .await
        .expect_err("unknown rule");
    assert_eq!(missing.code, grdr_model::error::CODE_NOT_FOUND);
}
