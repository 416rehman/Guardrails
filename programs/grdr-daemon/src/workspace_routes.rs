// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Lightweight `$WORKSPACE/` route extraction for `grdr-daemon` (parser-free, `ARCH-004`).
//! Reuses shared identity, reference, and risk primitives from `grdr-model` and `grdr-ports`.

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::{Sha256Hasher, encode_lower_hex};
use grdr_model::{ArtifactKind, kind_tag};
use grdr_ports::validate_safe_rel_path;

use crate::catalogue_guard::embedded_agent_yamls;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum WsScanMode {
    SkillDirs,
    MarkdownFiles,
    CursorRuleFiles,
    SingleFile,
}

#[derive(Debug, Clone)]
pub(crate) struct WsRoute {
    pub(crate) rel_path: String,
    pub(crate) kind: ArtifactKind,
    pub(crate) mode: WsScanMode,
    pub(crate) source_agents: BTreeSet<String>,
}

pub(crate) struct WorkspaceRouteSet {
    pub(crate) digest_hex: String,
    pub(crate) routes: Vec<WsRoute>,
}

pub(crate) fn load_workspace_route_set() -> WorkspaceRouteSet {
    let mut specs: BTreeMap<(String, u8), WsRoute> = BTreeMap::new();
    for (_, raw) in embedded_agent_yamls() {
        extract_agent_workspace_routes(raw, &mut specs);
    }
    let routes: Vec<WsRoute> = specs.into_values().collect();
    let mut hasher = Sha256Hasher::new();
    for route in &routes {
        hasher.update(kind_tag(route.kind).as_bytes());
        hasher.update(b"\0");
        hasher.update(route.rel_path.as_bytes());
        hasher.update(b"\n");
    }
    WorkspaceRouteSet {
        digest_hex: encode_lower_hex(&hasher.finalize_digest()),
        routes,
    }
}

fn extract_agent_workspace_routes(raw: &str, out: &mut BTreeMap<(String, u8), WsRoute>) {
    let mut agent_name = String::new();
    let mut agent_id = String::new();
    let mut rules_scan_mode: Option<String> = None;
    let mut pending_rules: Vec<String> = Vec::new();
    let mut in_routes = false;
    let mut in_artifacts = false;
    let mut active_kind: Option<(ArtifactKind, WsScanMode)> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len().saturating_sub(line.trim_start().len());
        if indent == 0 {
            in_routes = trimmed == "routes:";
            in_artifacts = false;
            active_kind = None;
            if let Some(val) = trimmed.strip_prefix("name:") {
                agent_name = strip_quotes(val);
            } else if let Some(val) = trimmed.strip_prefix("id:") {
                agent_id = strip_quotes(val);
            }
            continue;
        }
        if !in_routes {
            continue;
        }
        if indent == 2 {
            in_artifacts = trimmed == "artifacts:";
            active_kind = None;
            continue;
        }
        if !in_artifacts {
            continue;
        }
        let label = if agent_name.is_empty() {
            agent_id.as_str()
        } else {
            agent_name.as_str()
        };
        if indent == 4 {
            active_kind = None;
            let Some((lhs, rhs)) = trimmed.split_once(':') else {
                continue;
            };
            let key = lhs.trim();
            let val = rhs.trim();
            if key == "rules_scan_mode" {
                let parsed = strip_quotes(val);
                if matches!(parsed.as_str(), "markdown" | "cursor-mdc") {
                    rules_scan_mode = Some(parsed);
                }
                continue;
            }
            let Some((kind, default_mode)) = artifact_kind_for_key(key) else {
                continue;
            };
            if val.is_empty() {
                active_kind = Some((kind, default_mode));
            } else {
                for item in parse_inline_list(val) {
                    if kind == ArtifactKind::Rule {
                        pending_rules.push(item);
                    } else {
                        push_ws_route(out, &item, kind, default_mode, None, label);
                    }
                }
            }
            continue;
        }
        if indent == 6
            && let Some((kind, default_mode)) = active_kind
            && let Some(item_raw) = trimmed.strip_prefix("- ")
        {
            let item = strip_quotes(item_raw);
            if kind == ArtifactKind::Rule {
                pending_rules.push(item);
            } else {
                push_ws_route(out, &item, kind, default_mode, None, label);
            }
        }
    }
    let label = if agent_name.is_empty() {
        agent_id.as_str()
    } else {
        agent_name.as_str()
    };
    for rule_item in pending_rules {
        push_ws_route(
            out,
            &rule_item,
            ArtifactKind::Rule,
            WsScanMode::MarkdownFiles,
            rules_scan_mode.as_deref(),
            label,
        );
    }
}

fn artifact_kind_for_key(key: &str) -> Option<(ArtifactKind, WsScanMode)> {
    match key {
        "skills" => Some((ArtifactKind::Skill, WsScanMode::SkillDirs)),
        "rules" => Some((ArtifactKind::Rule, WsScanMode::MarkdownFiles)),
        "commands" => Some((ArtifactKind::Command, WsScanMode::MarkdownFiles)),
        "subagents" => Some((ArtifactKind::Subagent, WsScanMode::MarkdownFiles)),
        _ => None,
    }
}

fn push_ws_route(
    out: &mut BTreeMap<(String, u8), WsRoute>,
    template: &str,
    kind: ArtifactKind,
    default_mode: WsScanMode,
    rules_scan_mode: Option<&str>,
    agent_label: &str,
) {
    let Some(rest) = template.strip_prefix("$WORKSPACE/") else {
        return;
    };
    let rel = rest.trim_end_matches('/');
    if rel.is_empty() || validate_safe_rel_path(rel, false, false, false).is_err() {
        return;
    }
    let mode = if kind == ArtifactKind::Rule
        && (rel.ends_with(".md")
            || rel.ends_with(".yml")
            || rel.ends_with(".yaml")
            || rel.contains("rules") && rel.rsplit('/').next().is_some_and(|n| n.starts_with('.')))
    {
        WsScanMode::SingleFile
    } else if kind == ArtifactKind::Rule && rules_scan_mode == Some("cursor-mdc") {
        WsScanMode::CursorRuleFiles
    } else {
        default_mode
    };
    let rank = match kind {
        ArtifactKind::Skill => 0,
        ArtifactKind::Plugin => 1,
        ArtifactKind::Rule => 2,
        ArtifactKind::Command => 3,
        ArtifactKind::Subagent => 4,
        ArtifactKind::Other => 5,
    };
    out.entry((rel.to_owned(), rank))
        .or_insert_with(|| WsRoute {
            rel_path: rel.to_owned(),
            kind,
            mode,
            source_agents: BTreeSet::new(),
        })
        .source_agents
        .insert(agent_label.to_owned());
}

fn strip_quotes(val: &str) -> String {
    let t = val.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        inner.to_owned()
    } else if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        inner.to_owned()
    } else {
        t.to_owned()
    }
}

fn parse_inline_list(val: &str) -> Vec<String> {
    let Some(inner) = val
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    else {
        return Vec::new();
    };
    inner
        .split(',')
        .map(strip_quotes)
        .filter(|s| !s.is_empty())
        .collect()
}
