// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The grants and rules the `Status` reply shows, projected from daemon state.

use std::collections::BTreeSet;

use grdr_model::eval::essentials_pack;
use grdr_model::{ActionClass, ApprovalGrade, GrantScope, Mode, PolicyPack, PolicyRule};
use jiff::Timestamp;
use serde::Serialize;

use crate::state::{CallerPrincipal, DaemonData};

#[derive(Debug, Serialize)]
pub(crate) struct StatusGrantEntry {
    pub(crate) grant_id: String,
    pub(crate) rule_id: String,
    pub(crate) session_id: String,
    pub(crate) action_class: ActionClass,
    pub(crate) scope: GrantScope,
    pub(crate) grade: ApprovalGrade,
    pub(crate) target_pattern: String,
    pub(crate) remaining_uses: Option<u32>,
    pub(crate) expires_at_unix_s: Option<i64>,
    pub(crate) granted_at_unix_s: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct StatusRuleEntry {
    pub(crate) id: String,
    pub(crate) pack_id: String,
    pub(crate) title: String,
    pub(crate) description: String,
    pub(crate) target_pattern: String,
    pub(crate) mode: Mode,
    pub(crate) floor_mode: Mode,
    pub(crate) locked: bool,
}

struct RuleInEffect<'a> {
    pack_id: &'a str,
    rule: &'a PolicyRule,
    floor_mode: Mode,
    locked: bool,
    forced: bool,
}

/// What the daemon's rules add up to, as the health summary reports it.
pub(crate) struct AppliedPolicy {
    /// Ids of the packs the daemon applies: Essentials and every delivered pack, each once.
    pub(crate) pack_ids: Vec<String>,
    /// The strictest Mode of any rule in effect; `Off` when every rule is off.
    pub(crate) strictest_mode: Mode,
}

impl RuleInEffect<'_> {
    /// The Mode the daemon enforces for the rule: Block when the floor forces it, Off when the
    /// rule is disabled.
    fn mode(&self) -> Mode {
        if self.forced {
            Mode::Block
        } else if self.rule.enabled {
            self.rule.mode
        } else {
            Mode::Off
        }
    }
}

pub(crate) fn collect_status_grants(
    guard: &DaemonData,
    privileged_caller: bool,
    caller: &CallerPrincipal,
    now: Timestamp,
) -> Vec<StatusGrantEntry> {
    if !privileged_caller {
        return Vec::new();
    }
    guard
        .grants
        .iter()
        .filter(|g| {
            crate::approvals::grant_visible(guard, &g.grant_id, caller)
                && !guard.revoked_grant_ids.iter().any(|r| r == &g.grant_id)
                && g.expires_at.is_none_or(|exp| exp > now)
                && (!matches!(g.scope, GrantScope::Once) || g.remaining_uses.is_some_and(|u| u > 0))
        })
        .map(|g| StatusGrantEntry {
            grant_id: g.grant_id.clone(),
            rule_id: g.rule_id.clone(),
            session_id: g.session_id.clone(),
            action_class: g.action_class,
            scope: g.scope,
            grade: g.grade,
            target_pattern: g.target_pattern.clone(),
            remaining_uses: g.remaining_uses,
            expires_at_unix_s: g.expires_at.map(|ts| ts.as_second()),
            granted_at_unix_s: g.granted_at.as_second(),
        })
        .collect()
}

/// The rules the daemon applies: the built-in Essentials rules, each taken from the delivered
/// Essentials pack when it carries one, then the rules of every other delivered pack. A rule id
/// is listed once.
fn rules_in_effect<'a>(guard: &'a DaemonData, essentials: &'a PolicyPack) -> Vec<RuleInEffect<'a>> {
    let mut seen_ids = BTreeSet::new();
    let mut out = Vec::new();
    let delivered_essentials = guard.packs.iter().find(|p| p.id == essentials.id);

    for base_rule in &essentials.rules {
        if !seen_ids.insert(base_rule.id.as_str()) {
            continue;
        }
        let rule = delivered_essentials
            .and_then(|p| p.rules.iter().find(|r| r.id == base_rule.id))
            .unwrap_or(base_rule);
        let forced = guard.forced_deny_rule_ids.contains(&base_rule.id);
        out.push(RuleInEffect {
            pack_id: &essentials.id,
            rule,
            floor_mode: if forced { Mode::Block } else { base_rule.mode },
            locked: rule.locked || forced,
            forced,
        });
    }

    for pack in guard.packs.iter().filter(|p| p.id != essentials.id) {
        for rule in &pack.rules {
            if !seen_ids.insert(rule.id.as_str()) {
                continue;
            }
            let forced = guard.forced_deny_rule_ids.contains(&rule.id);
            let locked = rule.locked || forced;
            let floor_mode = if forced {
                Mode::Block
            } else if locked {
                rule.mode
            } else {
                Mode::Off
            };
            out.push(RuleInEffect {
                pack_id: &pack.id,
                rule,
                floor_mode,
                locked,
                forced,
            });
        }
    }
    out
}

pub(crate) fn collect_status_rules(guard: &DaemonData) -> Vec<StatusRuleEntry> {
    let essentials = essentials_pack();
    rules_in_effect(guard, &essentials)
        .into_iter()
        .map(|entry| {
            build_status_rule_entry(entry.pack_id, entry.rule, entry.floor_mode, entry.locked)
        })
        .collect()
}

pub(crate) fn applied_policy(guard: &DaemonData) -> AppliedPolicy {
    let essentials = essentials_pack();
    let strictest_mode = rules_in_effect(guard, &essentials)
        .iter()
        .map(RuleInEffect::mode)
        .max()
        .unwrap_or(Mode::Off);
    let pack_ids: BTreeSet<&str> = std::iter::once(essentials.id.as_str())
        .chain(guard.packs.iter().map(|pack| pack.id.as_str()))
        .collect();
    AppliedPolicy {
        pack_ids: pack_ids.into_iter().map(str::to_owned).collect(),
        strictest_mode,
    }
}

fn build_status_rule_entry(
    pack_id: &str,
    rule: &PolicyRule,
    floor_mode: Mode,
    locked: bool,
) -> StatusRuleEntry {
    StatusRuleEntry {
        id: rule.id.clone(),
        pack_id: pack_id.to_owned(),
        title: rule.title.clone(),
        description: rule.description.clone(),
        target_pattern: format_rule_target_pattern(rule),
        mode: rule.mode,
        floor_mode,
        locked,
    }
}

fn format_rule_target_pattern(rule: &PolicyRule) -> String {
    let mut parts: Vec<String> = Vec::new();
    for pfx in &rule.matcher.target_prefixes {
        let trimmed = pfx.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_owned());
        }
    }
    for sub in &rule.matcher.target_contains {
        let trimmed = sub.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_owned());
        }
    }
    if parts.is_empty() {
        for cls in &rule.matcher.action_classes {
            parts.push(cls.as_str().to_owned());
        }
    }
    if parts.is_empty() {
        "*".to_owned()
    } else {
        parts.join(", ")
    }
}

/// Projects `updater_journal_key` and `updater_journal_key_error` for status payloads.
pub(crate) fn project_updater_journal_key(
    guard: &DaemonData,
) -> (Option<serde_json::Value>, Option<&str>) {
    let custody = guard.updater_journal_key_custody.map(|tier| {
        serde_json::json!({
            "custody_tier": tier.as_str(),
            "key_protection": tier.status_protection_label(),
        })
    });
    let err = if custody.is_none() {
        guard.updater_journal_key_error.as_deref()
    } else {
        None
    };
    (custody, err)
}
