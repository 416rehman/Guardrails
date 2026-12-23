// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_core::policy::{CompileOptions, compile_down_json_settings, compile_packs_with_options};
use grdr_model::{ActionClass, Mode, PolicyPack};
use serde::{Deserialize, Serialize};

use crate::saas::sanitize_inert_text;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompileTargetKind {
    OpenShellYaml,
    DefenseClawFragment,
    NumbatRule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileTargetOutput {
    pub target: CompileTargetKind,
    pub compiled_rule_ids: Vec<String>,
    pub skipped_rule_ids: Vec<(String, String)>,
    pub artifact_text: String,
}

pub fn compile_down_to_target(
    packs: &[PolicyPack],
    target: CompileTargetKind,
) -> CompileTargetOutput {
    let mut compiled = Vec::new();
    let mut skipped = Vec::new();
    let mut lines = Vec::new();

    let (d12_eligible, d12_skipped) = match compile_packs_with_options(
        packs,
        &grdr_model::KillSwitchState::Inactive,
        "",
        "",
        &CompileOptions::default(),
        jiff::Timestamp::UNIX_EPOCH,
    ) {
        Ok(bundle) => {
            let metas: Vec<_> = bundle.meta_by_policy_id.values().cloned().collect();
            match compile_down_json_settings(packs, &metas) {
                Ok(cd) => {
                    let ok_set: BTreeSet<String> = cd.compiled_rule_ids.into_iter().collect();
                    let skip_map: BTreeMap<String, String> = cd
                        .skipped
                        .into_iter()
                        .map(|s| (s.rule_id, format!("{:?}", s.reason)))
                        .collect();
                    (ok_set, skip_map)
                }
                Err(_) => (BTreeSet::new(), BTreeMap::new()),
            }
        }
        Err(_) => (BTreeSet::new(), BTreeMap::new()),
    };

    for pack in packs {
        for rule in &pack.rules {
            if !rule.enabled || rule.mode == Mode::Off {
                continue;
            }
            if let Some(reason) = d12_skipped.get(&rule.id) {
                skipped.push((rule.id.clone(), reason.clone()));
                continue;
            }
            if !d12_eligible.contains(&rule.id) {
                skipped.push((rule.id.clone(), "d12_subset_ineligible".to_owned()));
                continue;
            }
            let unsupported_action = rule.matcher.action_classes.iter().any(|ac| {
                !matches!(
                    ac,
                    ActionClass::FileRead
                        | ActionClass::FileWrite
                        | ActionClass::FileDelete
                        | ActionClass::NetConnect
                        | ActionClass::NetRequest
                        | ActionClass::McpConnect
                        | ActionClass::McpCall
                )
            });
            if unsupported_action {
                skipped.push((rule.id.clone(), "unsupported_action_class".to_owned()));
                continue;
            }
            let targets: Vec<&str> = rule
                .matcher
                .target_prefixes
                .iter()
                .chain(rule.matcher.target_contains.iter())
                .map(String::as_str)
                .collect();
            if targets.is_empty() {
                skipped.push((rule.id.clone(), "no_static_path_or_host_match".to_owned()));
                continue;
            }
            compiled.push(rule.id.clone());
            let safe_rule_id = sanitize_inert_text(&rule.id, 64);
            for pat in targets {
                let escaped = escape_compiled_literal(pat);
                match target {
                    CompileTargetKind::OpenShellYaml => lines.push(format!("  - \"{escaped}\"")),
                    CompileTargetKind::DefenseClawFragment => {
                        lines.push(format!("deny_pattern = \"{escaped}\""))
                    }
                    CompileTargetKind::NumbatRule => lines.push(format!(
                        "forbid target matches \"{escaped}\" // {safe_rule_id}"
                    )),
                }
            }
        }
    }

    let header = match target {
        CompileTargetKind::OpenShellYaml => "deny_paths_and_hosts:\n",
        CompileTargetKind::DefenseClawFragment => "# DefenseClaw unconditional fragment\n",
        CompileTargetKind::NumbatRule => "# Numbat unconditional forbid subset\n",
    };
    CompileTargetOutput {
        target,
        compiled_rule_ids: compiled,
        skipped_rule_ids: skipped,
        artifact_text: format!("{header}{}", lines.join("\n")),
    }
}

fn escape_compiled_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            other => out.push(other),
        }
    }
    out
}
