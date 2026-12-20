// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Sound `D-12` compile-down fragments for an agent's native JSON settings or TOML config.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use cedar_policy::{Effect, PolicySet};
use grdr_model::{ActionClass, Mode, PolicyPack, PolicyRule, RemedyCapability};

use super::compile_down_patterns::json_patterns_for_rule;
use super::compile_down_render::{
    command_and_mcp_patterns_for_rule, validate_static_cedar_clauses,
};
use super::compile_down_targets::{
    CompileTargetProfile, DenyTools, SettingValue, TargetRenderer, TomlLayout, default_target_for,
};
pub use super::compile_down_verify::{
    render_json_settings, render_toml_config, verify_compile_down_subset,
};
use super::compiler::CompiledRuleMeta;
use super::floor_lowering::{patterns_follow_cedar, with_lowered_patterns};
use super::lint::extract_policy_actions;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileDownSkipReason {
    NotBlockMode,
    NotFinal,
    NotLocked,
    HasUnlessClause,
    RequiresSessionState,
    UnsupportedDynamicPredicate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileDownSkip {
    pub rule_id: String,
    pub reason: CompileDownSkipReason,
}

/// A JSON settings file: the target's fixed settings and the tool deny patterns written at its
/// `deny_path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonSettings {
    pub tools: DenyTools,
    pub settings: BTreeMap<String, SettingValue>,
    pub deny_path: Vec<String>,
    pub deny_rules: Vec<String>,
    pub compiled_rule_ids: Vec<String>,
    pub skipped: Vec<CompileDownSkip>,
}

/// A TOML config: the target's fixed settings, forbidden commands and denied MCP servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlConfig {
    pub settings: BTreeMap<String, SettingValue>,
    pub layout: Option<TomlLayout>,
    pub mcp_deny_patterns: Vec<String>,
    pub prefix_rules: Vec<String>,
    pub compiled_rule_ids: Vec<String>,
    pub skipped: Vec<CompileDownSkip>,
}

/// Compiles `packs` for the first built-in target whose renderer is `json-settings`. When no
/// target declares it, nothing compiles down and every enabled rule is reported as skipped.
pub fn compile_down_json_settings(
    packs: &[PolicyPack],
    metas: &[CompiledRuleMeta],
) -> JsonSettings {
    let Some(profile) = default_target_for(TargetRenderer::JsonSettings) else {
        return JsonSettings {
            tools: DenyTools::default(),
            settings: BTreeMap::new(),
            deny_path: Vec::new(),
            deny_rules: Vec::new(),
            compiled_rule_ids: Vec::new(),
            skipped: collect_all_enabled_skips(packs),
        };
    };
    compile_down_json_settings_with_profile(&profile, packs, metas)
}

pub(super) fn compile_down_json_settings_with_profile(
    profile: &CompileTargetProfile,
    packs: &[PolicyPack],
    metas: &[CompiledRuleMeta],
) -> JsonSettings {
    let meta_index = build_meta_map(metas);
    let mut deny_rules = BTreeSet::new();
    let mut compiled_rule_ids = Vec::new();
    let mut skipped = Vec::new();

    for pack in packs {
        for rule in &pack.rules {
            if !rule.enabled || rule.mode == Mode::Off {
                continue;
            }
            let lowered = with_lowered_patterns(rule);
            let rule = &*lowered;
            if let Some(reason) = eligibility_gap_for_target(
                rule,
                &meta_index,
                profile.supports_allow_overrides,
                profile.supports_exec_rules,
            ) {
                skipped.push(CompileDownSkip {
                    rule_id: rule.id.clone(),
                    reason,
                });
                continue;
            }
            let meta_opt = resolve_meta(rule, &meta_index);
            let patterns = json_patterns_for_rule(profile, rule, meta_opt).unwrap_or_default();
            if patterns.is_empty() {
                skipped.push(CompileDownSkip {
                    rule_id: rule.id.clone(),
                    reason: CompileDownSkipReason::UnsupportedDynamicPredicate,
                });
                continue;
            }
            deny_rules.extend(patterns);
            compiled_rule_ids.push(rule.id.clone());
        }
    }

    JsonSettings {
        tools: profile.tools.clone(),
        settings: profile.settings.clone(),
        deny_path: profile.deny_path.clone(),
        deny_rules: deny_rules.into_iter().collect(),
        compiled_rule_ids,
        skipped,
    }
}

/// Compiles `packs` for the first built-in target whose renderer is `toml-config`. When no
/// target declares it, nothing compiles down and every enabled rule is reported as skipped.
pub fn compile_down_toml_config(packs: &[PolicyPack], metas: &[CompiledRuleMeta]) -> TomlConfig {
    let Some(profile) = default_target_for(TargetRenderer::TomlConfig) else {
        return TomlConfig {
            settings: BTreeMap::new(),
            layout: None,
            mcp_deny_patterns: Vec::new(),
            prefix_rules: Vec::new(),
            compiled_rule_ids: Vec::new(),
            skipped: collect_all_enabled_skips(packs),
        };
    };
    compile_down_toml_config_with_profile(&profile, packs, metas)
}

pub(super) fn compile_down_toml_config_with_profile(
    profile: &CompileTargetProfile,
    packs: &[PolicyPack],
    metas: &[CompiledRuleMeta],
) -> TomlConfig {
    let meta_index = build_meta_map(metas);
    let mut prefix_rules = BTreeSet::new();
    let mut mcp_deny_patterns = BTreeSet::new();
    let mut compiled_rule_ids = Vec::new();
    let mut skipped = Vec::new();

    for pack in packs {
        for rule in &pack.rules {
            if !rule.enabled || rule.mode == Mode::Off {
                continue;
            }
            let lowered = with_lowered_patterns(rule);
            let rule = &*lowered;
            if let Some(reason) = eligibility_gap_for_target(
                rule,
                &meta_index,
                profile.supports_allow_overrides,
                profile.supports_exec_rules,
            ) {
                skipped.push(CompileDownSkip {
                    rule_id: rule.id.clone(),
                    reason,
                });
                continue;
            }
            let meta_opt = resolve_meta(rule, &meta_index);
            let Some((cmds, mcps)) = command_and_mcp_patterns_for_rule(profile, rule, meta_opt)
            else {
                skipped.push(CompileDownSkip {
                    rule_id: rule.id.clone(),
                    reason: CompileDownSkipReason::UnsupportedDynamicPredicate,
                });
                continue;
            };
            if cmds.is_empty() && mcps.is_empty() {
                skipped.push(CompileDownSkip {
                    rule_id: rule.id.clone(),
                    reason: CompileDownSkipReason::UnsupportedDynamicPredicate,
                });
                continue;
            }
            for cmd in cmds {
                prefix_rules.insert(cmd);
            }
            for mcp in mcps {
                mcp_deny_patterns.insert(mcp);
            }
            compiled_rule_ids.push(rule.id.clone());
        }
    }

    TomlConfig {
        settings: profile.settings.clone(),
        layout: profile.toml_layout.clone(),
        mcp_deny_patterns: mcp_deny_patterns.into_iter().collect(),
        prefix_rules: prefix_rules.into_iter().collect(),
        compiled_rule_ids,
        skipped,
    }
}

fn collect_all_enabled_skips(packs: &[PolicyPack]) -> Vec<CompileDownSkip> {
    let mut skips = Vec::new();
    for pack in packs {
        for rule in &pack.rules {
            if rule.enabled && rule.mode != Mode::Off {
                skips.push(CompileDownSkip {
                    rule_id: rule.id.clone(),
                    reason: CompileDownSkipReason::UnsupportedDynamicPredicate,
                });
            }
        }
    }
    skips
}

pub(super) fn resolve_meta<'a>(
    rule: &PolicyRule,
    meta_index: &BTreeMap<&str, &'a CompiledRuleMeta>,
) -> Option<&'a CompiledRuleMeta> {
    if let Some(raw_cedar) = rule.cedar.as_deref().filter(|s| !s.trim().is_empty())
        && let Ok(parsed_set) = PolicySet::from_str(raw_cedar)
        && let Some(policy) = parsed_set.policies().next()
        && let Some(id) = policy.annotation("id")
        && let Some(m) = meta_index.get(id).copied()
    {
        return Some(m);
    }
    meta_index.get(rule.id.as_str()).copied()
}

fn meta_eligibility_gap(
    m: &CompiledRuleMeta,
    supports_allow_overrides: bool,
) -> Option<CompileDownSkipReason> {
    if m.mode != Mode::Block {
        return Some(CompileDownSkipReason::NotBlockMode);
    }
    if !m.locked {
        return Some(CompileDownSkipReason::NotLocked);
    }
    if !m.is_final {
        return Some(CompileDownSkipReason::NotFinal);
    }
    if m.has_unless && (!supports_allow_overrides || m.allow_list.is_empty()) {
        return Some(CompileDownSkipReason::HasUnlessClause);
    }
    if !m.stateless {
        return Some(CompileDownSkipReason::RequiresSessionState);
    }
    if m.remedy != RemedyCapability::Plain
        || (!supports_allow_overrides && !m.allow_list.is_empty())
    {
        return Some(CompileDownSkipReason::UnsupportedDynamicPredicate);
    }
    None
}

pub(super) fn eligibility_gap_for_target(
    rule: &PolicyRule,
    meta_index: &BTreeMap<&str, &CompiledRuleMeta>,
    supports_allow_overrides: bool,
    supports_exec_rules: bool,
) -> Option<CompileDownSkipReason> {
    if rule.mode != Mode::Block {
        return Some(CompileDownSkipReason::NotBlockMode);
    }
    if !rule.locked {
        return Some(CompileDownSkipReason::NotLocked);
    }
    if !rule.matcher.agents.is_empty() || rule.matcher.action_classes.is_empty() {
        return Some(CompileDownSkipReason::UnsupportedDynamicPredicate);
    }
    if !supports_exec_rules && rule.matcher.action_classes.contains(&ActionClass::Exec) {
        return Some(CompileDownSkipReason::UnsupportedDynamicPredicate);
    }
    let meta = resolve_meta(rule, meta_index);
    let has_static_patterns = rule
        .matcher
        .target_prefixes
        .iter()
        .chain(&rule.matcher.target_contains)
        .any(|p| !p.trim().is_empty())
        || meta.is_some_and(|m| m.protect_list.iter().any(|p| !p.trim().is_empty()));
    if !has_static_patterns {
        return Some(CompileDownSkipReason::UnsupportedDynamicPredicate);
    }

    if let Some(raw_cedar) = rule.cedar.as_deref().filter(|s| !s.trim().is_empty()) {
        let Ok(parsed_set) = PolicySet::from_str(raw_cedar) else {
            return Some(CompileDownSkipReason::UnsupportedDynamicPredicate);
        };
        let mut policies = parsed_set.policies();
        let (Some(policy), None) = (policies.next(), policies.next()) else {
            return Some(CompileDownSkipReason::UnsupportedDynamicPredicate);
        };
        if policy.effect() != Effect::Forbid || policy.annotation("remedy").is_some() {
            return Some(CompileDownSkipReason::UnsupportedDynamicPredicate);
        }
        if let Some(reason) = meta.and_then(|m| meta_eligibility_gap(m, supports_allow_overrides)) {
            return Some(reason);
        }
        if policy.annotation("final") != Some("true") {
            return Some(CompileDownSkipReason::NotFinal);
        }
        let canonical = policy.to_string();
        let cedar_actions = extract_policy_actions(&canonical);
        if cedar_actions.is_empty()
            || !rule
                .matcher
                .action_classes
                .iter()
                .all(|a| cedar_actions.contains(a))
            || !cedar_actions
                .iter()
                .all(|a| rule.matcher.action_classes.contains(a))
        {
            return Some(CompileDownSkipReason::UnsupportedDynamicPredicate);
        }
        let effective_id = policy.annotation("id").unwrap_or(&rule.id);
        return validate_static_cedar_clauses(
            &canonical,
            effective_id,
            &rule.id,
            supports_allow_overrides,
            meta.is_some_and(|m| !m.allow_list.is_empty()),
            patterns_follow_cedar(raw_cedar, &rule.matcher),
        );
    } else if let Some(reason) =
        meta.and_then(|m| meta_eligibility_gap(m, supports_allow_overrides))
    {
        return Some(reason);
    }
    None
}

fn build_meta_map(metas: &[CompiledRuleMeta]) -> BTreeMap<&str, &CompiledRuleMeta> {
    let mut map = BTreeMap::new();
    for m in metas {
        map.insert(m.rule_id.as_str(), m);
    }
    map
}
