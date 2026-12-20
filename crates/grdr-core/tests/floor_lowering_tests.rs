// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The floor tables and the compile-down fragments read the static patterns of the real signed
//! Essentials rules (`packs/essentials/rules/essentials.cedar`), lowered from the pack lists.

use grdr_core::compile::{
    compile_binary_floor_table, compile_floor_table, evaluate_binary_floor, evaluate_compiled_floor,
};
use grdr_core::policy::{
    CompileDownSkipReason, CompileOptions, CompiledRuleMeta, PolicyError,
    canonical_essentials_pack, compile_down_json_settings, compile_down_toml_config,
    compile_packs_with_options, render_json_settings, verify_compile_down_subset,
};
use grdr_model::{
    ActionAttempt, ActionClass, ControlPoint, KillSwitchState, PolicyPack, PolicyRule, Verdict,
};
use jiff::Timestamp;

const WRITE_RULE: &str = "essentials.control-files.write";
const CONFIG_RULE: &str = "essentials.control-files.config-change";
const BYPASS_RULE: &str = "essentials.bypass-flags";

fn now() -> Timestamp {
    Timestamp::from_second(1_700_000_000).unwrap_or(Timestamp::UNIX_EPOCH)
}

fn essentials() -> Result<PolicyPack, PolicyError> {
    canonical_essentials_pack()
}

fn rule<'a>(pack: &'a PolicyPack, id: &str) -> Result<&'a PolicyRule, String> {
    pack.rules
        .iter()
        .find(|rule| rule.id == id)
        .ok_or_else(|| format!("essentials rule {id}"))
}

fn metas(pack: &PolicyPack) -> Result<Vec<CompiledRuleMeta>, PolicyError> {
    Ok(compile_packs_with_options(
        std::slice::from_ref(pack),
        &KillSwitchState::Inactive,
        "sess",
        "device",
        &CompileOptions::default(),
        now(),
    )?
    .active_rules)
}

fn floor_patterns(pack: &PolicyPack, id: &str) -> Result<Vec<String>, String> {
    compile_floor_table(std::slice::from_ref(pack), now())
        .rules
        .into_iter()
        .find(|rule| rule.rule_id == id)
        .map(|rule| rule.target_contains)
        .ok_or_else(|| format!("floor rule {id}"))
}

#[test]
fn final_class_rules_lower_to_the_patterns_of_their_pack_lists() {
    let pack = essentials().expect("canonical essentials pack");
    let write = floor_patterns(&pack, WRITE_RULE).expect("floor rule");
    for needle in [".claude/settings.json", "/etc/grdr/", ".claude/hooks/"] {
        assert!(write.iter().any(|p| p == needle), "{needle} in {write:?}");
    }
    assert!(
        write
            .iter()
            .all(|p| !p.contains('*') && !p.trim().is_empty()),
        "{write:?}"
    );
}

#[test]
fn the_pack_keeps_its_declared_matcher_so_the_daemon_floor_stays_within_its_row_cap() {
    let pack = essentials().expect("canonical essentials pack");
    for id in [WRITE_RULE, CONFIG_RULE, BYPASS_RULE] {
        let matcher = &rule(&pack, id).expect("essentials rule").matcher;
        assert!(
            matcher.target_contains.is_empty() && matcher.target_prefixes.is_empty(),
            "{id}: {matcher:?}"
        );
    }
}

#[test]
fn the_floor_table_denies_control_files_and_omits_rules_without_static_patterns() {
    let pack = essentials().expect("canonical essentials pack");
    let table = compile_floor_table(std::slice::from_ref(&pack), now());
    let ids: Vec<&str> = table.rules.iter().map(|r| r.rule_id.as_str()).collect();
    assert!(
        ids.contains(&WRITE_RULE) && ids.contains(&CONFIG_RULE),
        "{ids:?}"
    );
    assert!(
        !ids.contains(&"essentials.cred-store.read")
            && !ids.contains(&"essentials.honeytoken.file"),
        "{ids:?}"
    );
    assert!(table.rules.iter().all(|r| r.verdict == Verdict::Deny));

    let hit = evaluate_compiled_floor(
        &table,
        ActionClass::FileWrite,
        "claude-code",
        r"C:\work\.claude\settings.json",
    )
    .expect("control file write is denied");
    assert_eq!(
        (hit.rule_id.as_str(), hit.verdict),
        (WRITE_RULE, Verdict::Deny)
    );
    for (class, target) in [
        (ActionClass::FileWrite, "src/main.rs"),
        (ActionClass::FileRead, ".claude/settings.json"),
    ] {
        assert!(evaluate_compiled_floor(&table, class, "claude-code", target).is_none());
    }
}

#[test]
fn the_binary_floor_carries_the_same_rows() {
    let pack = essentials().expect("canonical essentials pack");
    let bytes = compile_binary_floor_table(std::slice::from_ref(&pack)).expect("binary floor");
    let hit = evaluate_binary_floor(
        &bytes,
        ActionClass::FileWrite,
        true,
        &[],
        "claude-code",
        r"C:\work\.claude\settings.json",
    )
    .expect("parse floor")
    .expect("control file write is denied");
    assert_eq!(hit.rule_id, WRITE_RULE);
    let clean = evaluate_binary_floor(
        &bytes,
        ActionClass::FileWrite,
        true,
        &[],
        "claude-code",
        "src/main.rs",
    )
    .expect("parse floor");
    assert!(clean.is_none());
}

#[test]
fn compile_down_emits_native_claude_rules_from_the_real_final_rules() {
    let pack = essentials().expect("canonical essentials pack");
    let settings = compile_down_json_settings(
        std::slice::from_ref(&pack),
        &metas(&pack).expect("compile essentials"),
    )
    .expect("compile-down json");
    assert!(
        settings.compiled_rule_ids.iter().any(|id| id == WRITE_RULE),
        "{:?}",
        settings.skipped
    );
    assert!(
        settings
            .deny_rules
            .iter()
            .any(|r| r == "Edit(*.claude/settings.json*)"),
        "{:?}",
        settings.deny_rules
    );
    assert!(
        render_json_settings(&settings)
            .expect("render json")
            .contains("Edit(*.claude/settings.json*)")
    );
    let probe = ActionAttempt {
        id: "probe-1".into(),
        session_id: "sess".into(),
        device_id: "device".into(),
        agent_name: "claude".into(),
        action_class: ActionClass::FileWrite,
        control_point: ControlPoint::Hook,
        target: ".claude/settings.json".into(),
        timestamp: now(),
        ..Default::default()
    };
    assert!(verify_compile_down_subset(
        std::slice::from_ref(&pack),
        &[probe],
        &settings,
        now()
    ));
}

#[test]
fn compile_down_codex_leaves_rules_with_actions_it_cannot_enforce_to_the_engine() {
    let pack = essentials().expect("canonical essentials pack");
    let requirements = compile_down_toml_config(
        std::slice::from_ref(&pack),
        &metas(&pack).expect("compile essentials"),
    )
    .expect("compile-down toml");
    let bypass = requirements
        .skipped
        .iter()
        .find(|skip| skip.rule_id == BYPASS_RULE)
        .map(|skip| skip.reason.clone());
    assert_eq!(
        bypass,
        Some(CompileDownSkipReason::UnsupportedDynamicPredicate),
        "bypass flags also cover agent spawn and config change, which Codex prefix rules cannot"
    );
    assert!(requirements.prefix_rules.is_empty());
    assert!(requirements.compiled_rule_ids.is_empty());
}

#[test]
fn compile_down_still_skips_the_rules_a_native_agent_cannot_express() {
    let pack = essentials().expect("canonical essentials pack");
    let settings = compile_down_json_settings(
        std::slice::from_ref(&pack),
        &metas(&pack).expect("compile essentials"),
    )
    .expect("compile-down json");
    for id in ["essentials.honeytoken.file", "essentials.cred-store.read"] {
        assert!(
            settings.skipped.iter().any(|skip| skip.rule_id == id),
            "{id} must be skipped: {:?}",
            settings.skipped
        );
    }
    let cred = settings
        .skipped
        .iter()
        .find(|skip| skip.rule_id == "essentials.cred-store.read")
        .map(|skip| skip.reason.clone());
    assert_eq!(cred, Some(CompileDownSkipReason::NotBlockMode));
}
