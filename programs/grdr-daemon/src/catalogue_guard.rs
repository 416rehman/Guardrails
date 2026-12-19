// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! P14 data-driven agent harness catalogue for process matching (`packs/catalogue/agents/*.yaml`).
//! Uses a lightweight field scanner so `grdr-daemon` remains parser-free under `ARCH-004`.

#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::sync::OnceLock;

#[cfg(target_os = "linux")]
use grdr_sensor_linux::catalogue::{HarnessCatalogue, HarnessMatchKind, HarnessMatchRule};

include!(concat!(env!("OUT_DIR"), "/embedded_catalogue.rs"));

const CLI_CONTRACT_JSON: &str =
    include_str!("../../../contracts/interface/generated/cli-contract.json");

static PARSED_CATALOGUE: OnceLock<Vec<CatalogueAgentSpec>> = OnceLock::new();
static SCRIPT_INTERPRETERS: OnceLock<Vec<String>> = OnceLock::new();

#[derive(Debug, serde::Deserialize)]
struct CliInterpreterContract {
    #[serde(default)]
    interpreters: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CatalogueAgentSpec {
    pub(crate) id: String,
    pub(crate) display_name: String,
    pub(crate) binaries: Vec<String>,
    pub(crate) windows_exes: Vec<String>,
    pub(crate) wsl_harnesses: Vec<String>,
    pub(crate) aliases: Vec<String>,
    pub(crate) cmdline_markers: Vec<String>,
    pub(crate) npm: Vec<String>,
    pub(crate) pypi: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum YamlListField {
    Aliases,
    Binaries,
    WindowsExes,
    WslHarnesses,
    CmdlineMarkers,
    Npm,
    Pypi,
}

pub(crate) fn catalogue_specs() -> &'static [CatalogueAgentSpec] {
    PARSED_CATALOGUE.get_or_init(load_embedded_specs)
}

pub(crate) fn is_script_interpreter(stem_lower: &str) -> bool {
    let candidate = stem_lower.trim();
    if candidate.is_empty() {
        return false;
    }
    SCRIPT_INTERPRETERS
        .get_or_init(load_script_interpreters)
        .iter()
        .any(|name| name.eq_ignore_ascii_case(candidate))
}

pub(crate) fn match_agent_spec(
    stem_lower: &str,
    cmdline_lower: Option<&str>,
) -> Option<&'static CatalogueAgentSpec> {
    let candidate = stem_lower.trim().to_ascii_lowercase();
    if !candidate.is_empty() {
        let with_exe = format!("{candidate}.exe");
        if let Some(spec) = catalogue_specs().iter().find(|spec| {
            spec.id.eq_ignore_ascii_case(&candidate)
                || spec
                    .aliases
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(&candidate))
                || spec
                    .binaries
                    .iter()
                    .chain(spec.wsl_harnesses.iter())
                    .any(|b| b.eq_ignore_ascii_case(&candidate))
                || spec.windows_exes.iter().any(|w| {
                    w.eq_ignore_ascii_case(&candidate) || w.eq_ignore_ascii_case(&with_exe)
                })
        }) {
            return Some(spec);
        }
    }
    let cmd = cmdline_lower?.trim();
    if cmd.is_empty() {
        return None;
    }
    catalogue_specs().iter().find(|spec| {
        spec.cmdline_markers
            .iter()
            .chain(spec.npm.iter())
            .chain(spec.pypi.iter())
            .filter(|m| m.trim().len() >= 3)
            .any(|marker| cmd.contains(&marker.trim().to_ascii_lowercase()))
    })
}

pub(crate) fn agent_claim_matches_observed(
    claimed_agent: &str,
    observed: &CatalogueAgentSpec,
) -> bool {
    let norm = claimed_agent
        .trim()
        .to_ascii_lowercase()
        .strip_suffix(".exe")
        .unwrap_or_else(|| claimed_agent.trim())
        .to_ascii_lowercase();
    if norm.is_empty() {
        return true;
    }
    let compact = norm.replace(['-', '_', ' '], "");
    observed.id.eq_ignore_ascii_case(&norm)
        || observed
            .id
            .replace(['-', '_'], "")
            .eq_ignore_ascii_case(&compact)
        || observed.display_name.eq_ignore_ascii_case(&norm)
        || observed
            .display_name
            .replace(['-', '_', ' '], "")
            .eq_ignore_ascii_case(&compact)
        || observed
            .aliases
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&norm))
        || observed
            .binaries
            .iter()
            .any(|b| b.eq_ignore_ascii_case(&norm))
}

pub(crate) fn is_agent_exe_stem(stem_lower: &str) -> bool {
    match_agent_spec(stem_lower, None).is_some()
}

pub(crate) fn matches_agent_cmdline_lower(cmdline_lower: &str) -> bool {
    match_agent_spec("", Some(cmdline_lower)).is_some()
}

#[cfg(target_os = "linux")]
pub(crate) fn build_linux_harness_catalogue() -> HarnessCatalogue {
    let mut rules = Vec::new();
    for spec in catalogue_specs() {
        let mut patterns = BTreeSet::new();
        for item in spec
            .binaries
            .iter()
            .chain(spec.wsl_harnesses.iter())
            .chain(spec.aliases.iter())
        {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                patterns.insert(trimmed.to_owned());
            }
        }
        patterns.insert(spec.id.clone());
        if !patterns.is_empty() {
            rules.push(HarnessMatchRule {
                id: spec.id.clone(),
                display_name: spec.display_name.clone(),
                kind: HarnessMatchKind::CommExact,
                patterns: patterns.into_iter().collect(),
            });
        }
    }
    HarnessCatalogue::from_rules(rules)
}

fn load_embedded_specs() -> Vec<CatalogueAgentSpec> {
    EMBEDDED_AGENT_CATALOGUE_YAMLS
        .iter()
        .filter_map(|(_, body)| parse_agent_yaml(body))
        .collect()
}

fn load_script_interpreters() -> Vec<String> {
    serde_json::from_str::<CliInterpreterContract>(CLI_CONTRACT_JSON)
        .map(|contract| contract.interpreters)
        .unwrap_or_default()
}

impl CatalogueAgentSpec {
    fn list_mut(&mut self, field: YamlListField) -> &mut Vec<String> {
        match field {
            YamlListField::Aliases => &mut self.aliases,
            YamlListField::Binaries => &mut self.binaries,
            YamlListField::WindowsExes => &mut self.windows_exes,
            YamlListField::WslHarnesses => &mut self.wsl_harnesses,
            YamlListField::CmdlineMarkers => &mut self.cmdline_markers,
            YamlListField::Npm => &mut self.npm,
            YamlListField::Pypi => &mut self.pypi,
        }
    }
}

fn yaml_list_field(indent: usize, key: &str) -> Option<YamlListField> {
    match (indent, key) {
        (0, "aliases") => Some(YamlListField::Aliases),
        (2, "binaries") => Some(YamlListField::Binaries),
        (2, "windows_exes") => Some(YamlListField::WindowsExes),
        (2, "wsl_harnesses") => Some(YamlListField::WslHarnesses),
        (2, "cmdline_markers") => Some(YamlListField::CmdlineMarkers),
        (2, "npm") => Some(YamlListField::Npm),
        (2, "pypi") => Some(YamlListField::Pypi),
        _ => None,
    }
}

fn parse_agent_yaml(raw: &str) -> Option<CatalogueAgentSpec> {
    let mut spec = CatalogueAgentSpec::default();
    let mut active_list: Option<(usize, YamlListField)> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len().saturating_sub(line.trim_start().len());
        if let Some(item_raw) = trimmed.strip_prefix("- ")
            && let Some((parent_indent, field)) = active_list
            && indent > parent_indent
        {
            let cleaned = strip_quotes(item_raw);
            if !cleaned.is_empty() {
                spec.list_mut(field).push(cleaned);
            }
            continue;
        }
        active_list = None;
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();
        if let Some(field) = yaml_list_field(indent, key) {
            if val.is_empty() {
                active_list = Some((indent, field));
            } else {
                *spec.list_mut(field) = parse_inline_list(val);
            }
            continue;
        }
        match (indent, key) {
            (0, "id") => spec.id = strip_quotes(val),
            (0, "name") => spec.display_name = strip_quotes(val),
            _ => {}
        }
    }

    if spec.id.is_empty() {
        return None;
    }
    if spec.display_name.is_empty() {
        spec.display_name.clone_from(&spec.id);
    }
    Some(spec)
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
    let trimmed = val.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    inner
        .split(',')
        .map(strip_quotes)
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiline_yaml_and_matches_cmdline() {
        let sample = "\
id: custom-agent
name: Custom Agent
aliases:
  - custom-a
routes:
  binaries:
    - custom-bin
  cmdline_markers:
    - '@acme/custom-agent'
  npm:
    - 'custom-cli'
  pypi: [custom-py]
";
        let spec = parse_agent_yaml(sample).expect("parse multiline yaml");
        assert_eq!(spec.aliases, vec!["custom-a"]);
        assert_eq!(spec.binaries, vec!["custom-bin"]);
        assert_eq!(spec.cmdline_markers, vec!["@acme/custom-agent"]);
        assert_eq!(spec.npm, vec!["custom-cli"]);
        assert_eq!(spec.pypi, vec!["custom-py"]);

        assert!(matches_agent_cmdline_lower(
            "node /tmp/node_modules/@anthropic-ai/claude-code"
        ));
        assert!(!matches_agent_cmdline_lower("/usr/bin/cargo test"));
    }
}
