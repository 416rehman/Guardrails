// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! P14 data-driven agent harness catalogue and live host discovery (`packs/catalogue/agents/*.yaml`).
//! Uses a lightweight field scanner so `grdr-daemon` remains parser-free under `ARCH-004`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use grdr_model::{
    AssuranceLevel, AssuranceRecord, ControlStrength, DiscoveredAgent, DiscoveryReport,
    InstallProfile, OnFailure, TamperGrade, Visibility,
};
use grdr_sensor_linux::catalogue::{HarnessCatalogue, HarnessMatchKind, HarnessMatchRule};
use jiff::Timestamp;

use crate::dir_guard::scrub_p8_text;

include!(concat!(env!("OUT_DIR"), "/embedded_catalogue.rs"));

#[derive(Debug, Clone)]
pub(crate) struct CatalogueAgentSpec {
    pub(crate) id: String,
    pub(crate) display_name: String,
    pub(crate) binaries: Vec<String>,
    pub(crate) windows_exes: Vec<String>,
    pub(crate) wsl_harnesses: Vec<String>,
    pub(crate) aliases: Vec<String>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) cmdline_markers: Vec<String>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) npm: Vec<String>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) pypi: Vec<String>,
    pub(crate) state_dirs: Vec<String>,
    pub(crate) config_paths: Vec<String>,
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
    StateDirs,
    ConfigPaths,
}

static PARSED_CATALOGUE: OnceLock<Vec<CatalogueAgentSpec>> = OnceLock::new();

pub(crate) fn catalogue_specs() -> &'static [CatalogueAgentSpec] {
    PARSED_CATALOGUE.get_or_init(load_embedded_specs)
}

pub(crate) fn is_agent_exe_stem(stem_lower: &str) -> bool {
    let candidate = stem_lower.trim().to_ascii_lowercase();
    if candidate.is_empty() {
        return false;
    }
    let with_exe = format!("{candidate}.exe");
    catalogue_specs().iter().any(|spec| {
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
            || spec
                .windows_exes
                .iter()
                .any(|w| w.eq_ignore_ascii_case(&candidate) || w.eq_ignore_ascii_case(&with_exe))
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn matches_agent_cmdline_lower(cmdline_lower: &str) -> bool {
    if cmdline_lower.trim().is_empty() {
        return false;
    }
    catalogue_specs().iter().any(|spec| {
        spec.cmdline_markers
            .iter()
            .chain(spec.npm.iter())
            .chain(spec.pypi.iter())
            .filter(|m| m.trim().len() >= 3)
            .any(|marker| cmdline_lower.contains(&marker.trim().to_ascii_lowercase()))
    })
}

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

pub(crate) fn discover_installed_agents(
    hostname: &str,
    profile: InstallProfile,
    now: Timestamp,
) -> DiscoveryReport {
    let home = home_dir_opt();
    let appdata = env_path_opt("APPDATA");
    let localappdata = env_path_opt("LOCALAPPDATA");
    let path_dirs = collect_path_dirs();
    let mut scanned_paths = Vec::new();
    let mut agents = Vec::new();

    for spec in catalogue_specs() {
        let mut binary_path = find_matching_binary(spec, &path_dirs);
        let mut config_found: Option<PathBuf> = None;

        if let Some(ref home_dir) = home {
            for rel in spec.state_dirs.iter().chain(spec.config_paths.iter()) {
                let candidate = resolve_rel_home_path(home_dir, rel);
                if scanned_paths.len() < 128 {
                    let s = relativize_discovery_path(
                        &candidate,
                        home.as_deref(),
                        appdata.as_deref(),
                        localappdata.as_deref(),
                    );
                    if !scanned_paths.contains(&s) {
                        scanned_paths.push(s);
                    }
                }
                if candidate.exists() && config_found.is_none() {
                    config_found = Some(candidate);
                }
            }
        }

        if binary_path.is_none() && config_found.is_none() {
            continue;
        }
        let resolved_bin = binary_path
            .take()
            .map(|p| {
                relativize_discovery_path(
                    &p,
                    home.as_deref(),
                    appdata.as_deref(),
                    localappdata.as_deref(),
                )
            })
            .unwrap_or_default();
        let resolved_cfg = config_found
            .map(|p| {
                relativize_discovery_path(
                    &p,
                    home.as_deref(),
                    appdata.as_deref(),
                    localappdata.as_deref(),
                )
            })
            .unwrap_or(resolved_bin);

        agents.push(DiscoveredAgent {
            id: spec.id.clone(),
            name: spec.display_name.clone(),
            kind: "cli-agent".to_owned(),
            config_path: resolved_cfg,
            hook_installed: false,
            mcp_count: 0,
            assurance: AssuranceRecord {
                visibility: Visibility::Observed,
                control: ControlStrength::None,
                on_failure: OnFailure::Open,
                tamper: TamperGrade::User,
            },
            assurance_level: AssuranceLevel::Al1Observed,
            sponsor: None,
            detected_at: now,
        });
    }

    DiscoveryReport {
        device_name: hostname.to_owned(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        install_profile: profile,
        agents,
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        scanned_paths,
        warnings: Vec::new(),
        scanned_at: now,
    }
}

pub(crate) fn relativize_discovery_path(
    path: &Path,
    home: Option<&Path>,
    appdata: Option<&Path>,
    localappdata: Option<&Path>,
) -> String {
    if let Some(base) = localappdata
        && let Ok(rel) = path.strip_prefix(base)
    {
        return scrub_p8_text(&format!("$LOCALAPPDATA/{}", normalize_slash(rel)));
    }
    if let Some(base) = appdata
        && let Ok(rel) = path.strip_prefix(base)
    {
        return scrub_p8_text(&format!("$APPDATA/{}", normalize_slash(rel)));
    }
    if let Some(base) = home
        && let Ok(rel) = path.strip_prefix(base)
    {
        return scrub_p8_text(&format!("~/{}", normalize_slash(rel)));
    }
    scrub_p8_text(&path.display().to_string())
}

fn normalize_slash(rel: &Path) -> String {
    rel.display().to_string().replace('\\', "/")
}

fn load_embedded_specs() -> Vec<CatalogueAgentSpec> {
    EMBEDDED_AGENT_CATALOGUE_YAMLS
        .iter()
        .filter_map(|(_, body)| parse_agent_yaml(body))
        .collect()
}

fn parse_agent_yaml(raw: &str) -> Option<CatalogueAgentSpec> {
    let mut id = String::new();
    let mut display_name = String::new();
    let mut binaries = Vec::new();
    let mut windows_exes = Vec::new();
    let mut wsl_harnesses = Vec::new();
    let mut aliases = Vec::new();
    let mut cmdline_markers = Vec::new();
    let mut npm = Vec::new();
    let mut pypi = Vec::new();
    let mut state_dirs = Vec::new();
    let mut config_paths = Vec::new();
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
                push_yaml_list_item(
                    field,
                    cleaned,
                    &mut aliases,
                    &mut binaries,
                    &mut windows_exes,
                    &mut wsl_harnesses,
                    &mut cmdline_markers,
                    &mut npm,
                    &mut pypi,
                    &mut state_dirs,
                    &mut config_paths,
                );
            }
            continue;
        }
        active_list = None;
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();
        match (indent, key) {
            (0, "id") => id = strip_quotes(val),
            (0, "name") => display_name = strip_quotes(val),
            (0, "aliases") => assign_list(
                val,
                indent,
                YamlListField::Aliases,
                &mut aliases,
                &mut active_list,
            ),
            (2, "binaries") => assign_list(
                val,
                indent,
                YamlListField::Binaries,
                &mut binaries,
                &mut active_list,
            ),
            (2, "windows_exes") => assign_list(
                val,
                indent,
                YamlListField::WindowsExes,
                &mut windows_exes,
                &mut active_list,
            ),
            (2, "wsl_harnesses") => assign_list(
                val,
                indent,
                YamlListField::WslHarnesses,
                &mut wsl_harnesses,
                &mut active_list,
            ),
            (2, "cmdline_markers") => assign_list(
                val,
                indent,
                YamlListField::CmdlineMarkers,
                &mut cmdline_markers,
                &mut active_list,
            ),
            (2, "npm") => assign_list(val, indent, YamlListField::Npm, &mut npm, &mut active_list),
            (2, "pypi") => assign_list(
                val,
                indent,
                YamlListField::Pypi,
                &mut pypi,
                &mut active_list,
            ),
            (2, "state_dirs") => assign_list(
                val,
                indent,
                YamlListField::StateDirs,
                &mut state_dirs,
                &mut active_list,
            ),
            (2, "config_paths") => assign_list(
                val,
                indent,
                YamlListField::ConfigPaths,
                &mut config_paths,
                &mut active_list,
            ),
            _ => {}
        }
    }

    if id.is_empty() {
        return None;
    }
    if display_name.is_empty() {
        display_name = id.clone();
    }
    Some(CatalogueAgentSpec {
        id,
        display_name,
        binaries,
        windows_exes,
        wsl_harnesses,
        aliases,
        cmdline_markers,
        npm,
        pypi,
        state_dirs,
        config_paths,
    })
}

fn assign_list(
    val: &str,
    indent: usize,
    field: YamlListField,
    target: &mut Vec<String>,
    active: &mut Option<(usize, YamlListField)>,
) {
    if val.is_empty() {
        *active = Some((indent, field));
    } else {
        *target = parse_inline_list(val);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_yaml_list_item(
    field: YamlListField,
    item: String,
    aliases: &mut Vec<String>,
    binaries: &mut Vec<String>,
    windows_exes: &mut Vec<String>,
    wsl_harnesses: &mut Vec<String>,
    cmdline_markers: &mut Vec<String>,
    npm: &mut Vec<String>,
    pypi: &mut Vec<String>,
    state_dirs: &mut Vec<String>,
    config_paths: &mut Vec<String>,
) {
    match field {
        YamlListField::Aliases => aliases.push(item),
        YamlListField::Binaries => binaries.push(item),
        YamlListField::WindowsExes => windows_exes.push(item),
        YamlListField::WslHarnesses => wsl_harnesses.push(item),
        YamlListField::CmdlineMarkers => cmdline_markers.push(item),
        YamlListField::Npm => npm.push(item),
        YamlListField::Pypi => pypi.push(item),
        YamlListField::StateDirs => state_dirs.push(item),
        YamlListField::ConfigPaths => config_paths.push(item),
    }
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

fn home_dir_opt() -> Option<PathBuf> {
    env_path_opt("HOME").or_else(|| env_path_opt("USERPROFILE"))
}

fn env_path_opt(key: &str) -> Option<PathBuf> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn resolve_rel_home_path(home: &Path, rel: &str) -> PathBuf {
    let cleaned = rel.trim().trim_start_matches("$WORKSPACE/");
    home.join(cleaned)
}

fn collect_path_dirs() -> Vec<PathBuf> {
    let Some(path_os) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    std::env::split_paths(&path_os)
        .filter(|dir| dir.is_dir())
        .collect()
}

fn find_matching_binary(spec: &CatalogueAgentSpec, path_dirs: &[PathBuf]) -> Option<PathBuf> {
    for candidate in spec.windows_exes.iter().chain(spec.binaries.iter()) {
        let trimmed = candidate.trim();
        if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\\') {
            continue;
        }
        let with_exe = if cfg!(windows) && !trimmed.to_ascii_lowercase().ends_with(".exe") {
            format!("{trimmed}.exe")
        } else {
            trimmed.to_owned()
        };
        for dir in path_dirs {
            let direct = dir.join(trimmed);
            if direct.is_file() {
                return Some(direct);
            }
            if with_exe != trimmed {
                let exe_path = dir.join(&with_exe);
                if exe_path.is_file() {
                    return Some(exe_path);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiline_yaml_and_matches_cmdline_and_relativizes_home_p8() {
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
  state_dirs: [.custom]
  config_paths:
    - .custom/config.json
";
        let spec = parse_agent_yaml(sample).expect("parse multiline yaml");
        assert_eq!(spec.aliases, vec!["custom-a"]);
        assert_eq!(spec.binaries, vec!["custom-bin"]);
        assert_eq!(spec.cmdline_markers, vec!["@acme/custom-agent"]);
        assert_eq!(spec.npm, vec!["custom-cli"]);
        assert_eq!(spec.pypi, vec!["custom-py"]);
        assert_eq!(spec.config_paths, vec![".custom/config.json"]);

        assert!(matches_agent_cmdline_lower(
            "node /tmp/node_modules/@anthropic-ai/claude-code"
        ));
        assert!(!matches_agent_cmdline_lower("/usr/bin/cargo test"));

        let home = Path::new("/home/alice");
        let appdata = Path::new("/home/alice/.config");
        let cfg = Path::new("/home/alice/.claude/settings.json");
        let rel = relativize_discovery_path(cfg, Some(home), Some(appdata), None);
        assert_eq!(rel, "~/.claude/settings.json");
        assert!(!rel.contains("alice"));

        let report =
            discover_installed_agents("workstation-1", InstallProfile::User, Timestamp::UNIX_EPOCH);
        for p in &report.scanned_paths {
            assert!(
                !p.contains("/Users/") && !p.contains("\\Users\\") && !p.contains("/home/"),
                "leaked username path: {p}"
            );
        }
    }
}
