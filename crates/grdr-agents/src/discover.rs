// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Dynamic P14 4-pass agent discovery (`docs/design/05`).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_crypto::random_bytes_16;
use grdr_discover::discover::{
    BehaviorVerdict, BehavioralAssessment, BehavioralObservation, Pass1MatchState, ProgramIdentity,
    classify_agentic_loop, evaluate_pass1_routes,
};
use grdr_model::{
    AssuranceLevel, AssuranceRecord, CodedError, ControlStrength, DiscoveredAgent, DiscoveryReport,
    InstallProfile, LocationRoots, OnFailure, TamperGrade, Visibility, default_inventory_privacy,
};
use grdr_ports::LocalFsPort;

use crate::abom::{
    AgentBom, AgentDeclaration, InventoryDiffRecord, ObservedAgentState, PresenceState,
    build_agent_bom, reconcile_inventory_diff,
};
use crate::artifacts::scan_artifacts_for_roots_with_catalogue;
use crate::blocks_scan::{DetectedBuildingBlock, scan_workspace_building_blocks};
use crate::catalogue::{AgentCatalogue, BuildingBlockCatalogue};
use crate::discover_routes::{
    absorb_mcp_servers, assurance_for_hook, build_program_identity, empty_report,
    find_matching_process, scan_manifest_filesystem_routes,
};
use crate::inspection_pack::InspectionPack;
use crate::parse::{display_path, redact_display_path, redact_executable_path};
use crate::resolved_set::ResolvedSet;
use crate::windows_process_parse::WindowsProcessEntry;

const SHADOW_AGENT_KIND: &str = "shadow-agent";

static EMBEDDED_DISCOVERY_CATALOGUE: OnceLock<Result<AgentCatalogue, CodedError>> = OnceLock::new();
static EMBEDDED_DISCOVERY_BLOCKS: OnceLock<Result<BuildingBlockCatalogue, CodedError>> =
    OnceLock::new();
static LOCAL_WORKSPACE_KEY: OnceLock<Option<[u8; 16]>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pass1CandidateSummary {
    pub agent_id: String,
    pub agent_name: String,
    pub match_state: Pass1MatchState,
    pub matched_routes: Vec<String>,
    pub hook_installed: bool,
    pub program_identity: ProgramIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FourPassDiscoveryReport {
    pub report: DiscoveryReport,
    pub pass1: Vec<Pass1CandidateSummary>,
    pub building_blocks: Vec<DetectedBuildingBlock>,
    pub behavioral: Vec<BehavioralAssessment>,
    pub inventory_diff: Vec<InventoryDiffRecord>,
    pub abom: AgentBom,
}

/// The repository folder a scan covers and the key its location digest is made with.
#[derive(Debug, Clone, Copy)]
pub struct WorkspaceFolder<'a> {
    pub path: &'a Path,
    pub key: &'a [u8],
}

/// What the sensors learned about one running program beyond how it behaved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObservedProcessFacts {
    /// Hosts the process connected to.
    pub hosts: BTreeSet<String>,
    /// Who signed its binary, where the OS can say.
    pub signer: Option<String>,
}

pub struct FourPassDiscoveryInput<'a> {
    pub device_name: &'a str,
    pub home: Option<&'a Path>,
    pub appdata: Option<&'a Path>,
    pub workspace: Option<&'a Path>,
    pub roots: &'a LocationRoots<'a>,
    pub profile: InstallProfile,
    pub hook_command: &'a str,
    pub fs: &'a dyn LocalFsPort,
    pub catalogue: &'a AgentCatalogue,
    pub blocks: &'a BuildingBlockCatalogue,
    pub inspection: &'a InspectionPack,
    pub processes: &'a [WindowsProcessEntry],
    pub observations: &'a [BehavioralObservation],
    pub declarations: &'a [AgentDeclaration],
    /// Facts per running program, keyed by its lower-case image name.
    pub process_facts: &'a BTreeMap<String, ObservedProcessFacts>,
}

#[must_use]
pub fn discover_local_agents(
    profile: InstallProfile,
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> DiscoveryReport {
    let home = detect_home_dir();
    let appdata = env::var_os("APPDATA").map(PathBuf::from);
    let cwd = env::current_dir().ok();
    let hostname = detect_hostname();
    let key = LOCAL_WORKSPACE_KEY.get_or_init(|| random_bytes_16().ok());
    let workspace = cwd
        .as_deref()
        .zip(key.as_ref())
        .map(|(path, key)| WorkspaceFolder {
            path,
            key: key.as_slice(),
        });
    let mut report = discover_from_roots_with_workspace(
        &hostname,
        home.as_deref(),
        appdata.as_deref(),
        workspace,
        profile,
        hook_command,
        fs,
    );
    if cwd.is_some() && key.is_none() {
        report
            .warnings
            .push("Workspace left out: no random key was available for its location.".into());
    }
    report
}

#[must_use]
pub fn detect_hostname() -> String {
    env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "local-workstation".into())
}

#[must_use]
pub fn detect_home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

#[must_use]
pub fn discover_from_roots(
    device_name: &str,
    home: Option<&Path>,
    appdata: Option<&Path>,
    profile: InstallProfile,
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> DiscoveryReport {
    discover_from_roots_with_workspace(device_name, home, appdata, None, profile, hook_command, fs)
}

#[must_use]
pub fn discover_from_roots_with_workspace(
    device_name: &str,
    home: Option<&Path>,
    appdata: Option<&Path>,
    workspace: Option<WorkspaceFolder<'_>>,
    profile: InstallProfile,
    hook_command: &str,
    fs: &dyn LocalFsPort,
) -> DiscoveryReport {
    let privacy = match default_inventory_privacy() {
        Ok(privacy) => privacy,
        Err(err) => {
            return failed_discovery_report(
                device_name,
                profile,
                format!("Inventory privacy list unavailable: {err}"),
            );
        }
    };
    let catalogue = match EMBEDDED_DISCOVERY_CATALOGUE.get_or_init(AgentCatalogue::embedded) {
        Ok(catalogue) => catalogue,
        Err(err) => {
            return failed_discovery_report(
                device_name,
                profile,
                format!("Embedded agent catalogue unavailable: {err}"),
            );
        }
    };
    let blocks = match EMBEDDED_DISCOVERY_BLOCKS.get_or_init(BuildingBlockCatalogue::embedded) {
        Ok(blocks) => blocks,
        Err(err) => {
            return failed_discovery_report(
                device_name,
                profile,
                format!("Embedded building-block catalogue unavailable: {err}"),
            );
        }
    };
    let inspection = match InspectionPack::embedded() {
        Ok(pack) => pack,
        Err(err) => {
            return failed_discovery_report(
                device_name,
                profile,
                format!("Embedded artifact-inspection pack unavailable: {err}"),
            );
        }
    };
    let mut roots = LocationRoots::new(privacy.locations());
    if let Some(home) = home {
        roots = roots.with_home(home);
    }
    if let Some(folder) = workspace {
        roots = roots.with_workspace(folder.path, folder.key);
    }
    discover_four_pass(&FourPassDiscoveryInput {
        device_name,
        home,
        appdata,
        workspace: workspace.map(|folder| folder.path),
        roots: &roots,
        profile,
        hook_command,
        fs,
        catalogue,
        blocks,
        inspection,
        processes: &[],
        observations: &[],
        declarations: &[],
        process_facts: &BTreeMap::new(),
    })
    .report
}

#[must_use]
pub fn discover_four_pass(input: &FourPassDiscoveryInput<'_>) -> FourPassDiscoveryReport {
    let FourPassDiscoveryInput {
        device_name,
        home,
        appdata,
        workspace,
        roots,
        profile,
        hook_command,
        fs,
        catalogue,
        blocks,
        inspection,
        processes,
        observations,
        declarations,
        process_facts,
    } = *input;
    let now = Timestamp::now();
    let mut agents = Vec::new();
    let mut mcp_servers = ResolvedSet::default();
    let mut scanned_paths = Vec::new();
    let mut warnings = Vec::new();
    let mut pass1 = Vec::new();
    let mut observed_states = Vec::new();
    let mut catalogued_processes = BTreeSet::new();
    let max_mcp_field_len = grdr_schema::limits::embedded_limits()
        .map_or(0, |limits| limits.endpoint.discovery.max_rel_path_len);
    let mut dropped_mcp_servers = 0usize;

    if home.is_none() {
        warnings.push("Home directory environment variable was unavailable during scan.".into());
    }

    for manifest in catalogue.agents() {
        let mut matched_routes = Vec::new();
        let mut primary_path: Option<PathBuf> = None;
        let mut hook_installed = false;
        let mut declared_mcp = Vec::new();

        scan_manifest_filesystem_routes(
            manifest,
            home,
            appdata,
            workspace,
            hook_command,
            fs,
            &mut matched_routes,
            &mut primary_path,
            &mut hook_installed,
            &mut declared_mcp,
            &mut scanned_paths,
            &mut warnings,
        );

        let running_proc = find_matching_process(manifest, processes);
        let facts = running_proc
            .and_then(|proc_entry| process_facts.get(&proc_entry.image_name.to_ascii_lowercase()));
        if let Some(proc_entry) = running_proc {
            matched_routes.push("process:running".into());
            catalogued_processes.insert(proc_entry.image_name.to_ascii_lowercase());
        }

        let mcp_count = absorb_mcp_servers(
            fs,
            &mut mcp_servers,
            declared_mcp,
            roots,
            max_mcp_field_len,
            &mut dropped_mcp_servers,
        );
        let match_state = evaluate_pass1_routes(matched_routes.len());
        if matched_routes.is_empty() {
            continue;
        }

        let exe_path = running_proc
            .and_then(|p| p.executable_path.as_deref())
            .map(redact_executable_path)
            .or_else(|| {
                primary_path
                    .as_ref()
                    .map(|p| redact_display_path(&display_path(p)))
            })
            .unwrap_or_default();
        let config_location = running_proc
            .and_then(|p| p.executable_path.as_deref())
            .map(|raw| roots.wire(Path::new(raw)))
            .or_else(|| primary_path.as_deref().map(|p| roots.wire(p)))
            .unwrap_or_default();
        let program_identity = build_program_identity(manifest, &exe_path);

        pass1.push(Pass1CandidateSummary {
            agent_id: manifest.id.clone(),
            agent_name: manifest.name.clone(),
            match_state,
            matched_routes,
            hook_installed,
            program_identity: program_identity.clone(),
        });

        let has_config_or_proc = primary_path
            .as_ref()
            .is_some_and(|p| fs.is_regular_file_nofollow(p))
            || running_proc.is_some();
        if match_state == Pass1MatchState::InstalledMatched || has_config_or_proc {
            let assurance = assurance_for_hook(hook_installed, profile);
            agents.push(DiscoveredAgent {
                id: format!("agent-{}", manifest.id),
                name: manifest.name.clone(),
                kind: manifest.id.clone(),
                config_path: config_location,
                hook_installed,
                mcp_count,
                assurance,
                assurance_level: assurance.level(),
                sponsor: None,
                detected_at: now,
            });
        }

        let presence = if running_proc.is_some() {
            PresenceState::Running
        } else {
            PresenceState::InstalledOnly
        };
        observed_states.push(ObservedAgentState {
            agent_id: manifest.id.clone(),
            program_identity,
            presence,
            observed_signer: facts.and_then(|facts| facts.signer.clone()),
            observed_hosts: facts.map(|facts| facts.hosts.clone()).unwrap_or_default(),
            observed_artifacts: BTreeMap::new(),
        });
    }

    let artifacts = scan_artifacts_for_roots_with_catalogue(
        catalogue,
        inspection,
        device_name,
        home,
        workspace,
        roots,
        now,
        fs,
        &mut scanned_paths,
        &mut warnings,
    );
    for state in &mut observed_states {
        let Some(manifest) = catalogue.agents().iter().find(|m| m.id == state.agent_id) else {
            continue;
        };
        state.observed_artifacts = artifacts
            .iter()
            .filter(|artifact| artifact.source_agents.contains(&manifest.name))
            .map(|artifact| (artifact.id.clone(), artifact.content_digest.clone()))
            .collect();
    }
    let block_scan = scan_workspace_building_blocks(workspace, blocks, fs);
    if let Some(reason) = block_scan.blocked_reason {
        warnings.push(format!("Building-block scan incomplete: {reason:?}"));
    }

    let behavioral: Vec<BehavioralAssessment> = observations
        .iter()
        .map(|obs| classify_agentic_loop(obs, &blocks.classifier))
        .collect();

    agents.extend(shadow_agents(
        &behavioral,
        &catalogued_processes,
        catalogue,
        processes,
        now,
    ));

    let inventory_diff = reconcile_inventory_diff(declarations, &observed_states);
    let abom = build_agent_bom(device_name, &inventory_diff, &observed_states);

    if dropped_mcp_servers > 0 {
        let suffix = if dropped_mcp_servers == 1 { "y" } else { "ies" };
        warnings.push(format!(
            "Skipped {dropped_mcp_servers} invalid MCP server entr{suffix} (empty name, over {max_mcp_field_len} bytes, or control characters)."
        ));
    }
    let mcp_servers = mcp_servers.into_entries();
    for scanned in &mut scanned_paths {
        *scanned = redact_display_path(scanned);
    }
    let report = DiscoveryReport {
        device_name: device_name.into(),
        os: env::consts::OS.into(),
        arch: env::consts::ARCH.into(),
        install_profile: profile,
        agents,
        mcp_servers,
        artifacts,
        scanned_paths,
        warnings,
        scanned_at: now,
    };

    FourPassDiscoveryReport {
        report,
        pass1,
        building_blocks: block_scan.detected,
        behavioral,
        inventory_diff,
        abom,
    }
}

/// Whether the catalogue already names this program, by agent name or by command.
fn catalogue_knows(catalogue: &AgentCatalogue, process_name: &str) -> bool {
    let bare = |name: &str| {
        name.trim()
            .to_ascii_lowercase()
            .trim_end_matches(".exe")
            .to_owned()
    };
    let wanted = bare(process_name);
    catalogue.resolve(&wanted).is_some()
        || catalogue.agents().iter().any(|manifest| {
            manifest
                .routes
                .binaries
                .iter()
                .chain(&manifest.routes.windows_exes)
                .any(|command| bare(command) == wanted)
        })
}

fn shadow_agents(
    assessments: &[BehavioralAssessment],
    catalogued_processes: &BTreeSet<String>,
    catalogue: &AgentCatalogue,
    processes: &[WindowsProcessEntry],
    now: Timestamp,
) -> Vec<DiscoveredAgent> {
    let mut seen = BTreeSet::new();
    assessments
        .iter()
        .filter(|assessment| {
            matches!(
                assessment.verdict,
                BehaviorVerdict::AgentSuspected | BehaviorVerdict::AgentClassified
            )
        })
        .filter_map(|assessment| {
            let key = assessment.process_name.to_ascii_lowercase();
            let known = catalogued_processes.contains(&key) || catalogue_knows(catalogue, &key);
            (!known && seen.insert(key.clone())).then(|| {
                let exe_path = processes
                    .iter()
                    .find(|proc_entry| proc_entry.image_name.eq_ignore_ascii_case(&key))
                    .and_then(|proc_entry| proc_entry.executable_path.as_deref())
                    .map(redact_executable_path)
                    .unwrap_or_default();
                DiscoveredAgent {
                    id: format!("shadow-{}", slug(&key)),
                    name: assessment.process_name.clone(),
                    kind: SHADOW_AGENT_KIND.to_owned(),
                    config_path: exe_path,
                    hook_installed: false,
                    mcp_count: 0,
                    assurance: AssuranceRecord {
                        visibility: Visibility::Observed,
                        control: ControlStrength::None,
                        on_failure: OnFailure::Open,
                        tamper: TamperGrade::User,
                    },
                    assurance_level: AssuranceLevel::Al0Inventoried,
                    sponsor: None,
                    detected_at: now,
                }
            })
        })
        .collect()
}

fn slug(name: &str) -> String {
    name.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

fn failed_discovery_report(
    device_name: &str,
    profile: InstallProfile,
    warning: String,
) -> DiscoveryReport {
    let mut report = empty_report(device_name, profile);
    report.warnings.push(warning);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fs::TestLocalFs;
    use grdr_model::{AssuranceLevel, ControlStrength};
    use std::fs;

    #[test]
    fn discovers_agents_without_leaking_secrets() {
        let root = env::temp_dir().join(format!("grdr-disc-{}", uuid::Uuid::now_v7()));
        let claude_dir = root.join(".claude");
        let cursor_dir = root.join(".cursor");
        let codex_dir = root.join(".codex");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::create_dir_all(&cursor_dir).unwrap();
        fs::create_dir_all(&codex_dir).unwrap();

        fs::write(
            claude_dir.join("settings.json"),
            r#"{
              "hooks": { "PreToolUse": [{ "command": "grdr-hook" }] },
              "mcpServers": {
                "github": {
                  "command": "/usr/local/bin/npx",
                  "env": { "GITHUB_TOKEN": "ghp_super_secret_token_do_not_leak" }
                }
              }
            }"#,
        )
        .unwrap();
        fs::write(
            cursor_dir.join("mcp.json"),
            r#"{"mcpServers":{"postgres":{"command":"uvx"}}}"#,
        )
        .unwrap();
        fs::write(codex_dir.join("config.toml"), "[mcp_servers.docs]\n").unwrap();

        let report = discover_from_roots(
            "test-box",
            Some(&root),
            None,
            InstallProfile::User,
            "grdr-hook",
            &TestLocalFs,
        );
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("ghp_super_secret_token_do_not_leak"));
        assert!(report.agents.iter().any(|a| a.kind == "claude-code"
            && a.hook_installed
            && a.assurance_level == AssuranceLevel::Al1Observed));
        assert!(report.agents.iter().any(|a| a.kind == "cursor"
            && !a.hook_installed
            && a.assurance_level == AssuranceLevel::Al1Observed));
        assert!(report.agents.iter().any(|a| a.kind == "codex"));
        assert!(
            report
                .mcp_servers
                .iter()
                .any(|m| m.name == "github" && m.command == "npx")
        );
        assert!(report.mcp_servers.iter().any(|m| m.name == "postgres"));
        assert!(report.mcp_servers.iter().any(|m| m.name == "docs"));

        let protected = assurance_for_hook(true, InstallProfile::Protected);
        assert_eq!(protected.control, ControlStrength::None);
        assert_eq!(protected.level(), AssuranceLevel::Al1Observed);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_scan_under_a_canary_account_names_it_in_no_reported_field() {
        let root = env::temp_dir().join(format!("grdr-canary-{}", uuid::Uuid::now_v7()));
        let home = root.join("canary-account");
        let skill = home.join(".claude/skills/deploy");
        fs::create_dir_all(&skill).unwrap();
        fs::write(skill.join("SKILL.md"), "---\nname: deploy\n---\nShip it.\n").unwrap();
        fs::write(
            home.join(".claude.json"),
            r#"{"mcpServers":{"github":{"command":"npx"}}}"#,
        )
        .unwrap();

        let report = discover_from_roots(
            "test-box",
            Some(&home),
            None,
            InstallProfile::User,
            "grdr-hook",
            &TestLocalFs,
        );

        let reported =
            serde_json::to_string(&(&report.agents, &report.mcp_servers, &report.artifacts))
                .unwrap();
        assert!(!reported.contains("canary-account"), "{reported}");
        let rules = default_inventory_privacy().unwrap().locations();
        let locations: Vec<&str> = report
            .agents
            .iter()
            .map(|a| a.config_path.as_str())
            .chain(report.mcp_servers.iter().map(|m| m.config_path.as_str()))
            .chain(report.artifacts.iter().map(|a| a.path.as_str()))
            .collect();
        assert!(locations.contains(&"$HOME/.claude/skills/deploy"));
        assert!(locations.contains(&"$HOME/.claude.json"));
        for location in locations {
            assert!(rules.parse(location).is_some(), "{location}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn path_and_url_redaction_strips_home_prefixes_and_path_tokens() {
        assert_eq!(
            crate::parse::redact_display_path("/Users/alice/.claude/settings.json"),
            "~/.claude/settings.json"
        );
        assert_eq!(
            crate::parse::redact_display_path(r"C:\Users\bob\AppData\Local\cursor\mcp.json"),
            "~/AppData/Local/cursor/mcp.json"
        );
        assert_eq!(
            crate::parse::redact_executable_path(r"D:\alice-private\bot.exe"),
            "bot.exe"
        );
        let url = crate::parse::strip_url_query(
            "https://user:pw@hooks.test/sk-proj-AbCdEfGhIjKlMnOpQrSt/mcp?token=abc",
        );
        assert!(!url.contains("pw"));
        assert!(!url.contains("sk-proj-"));
        assert!(!url.contains("token="));
        assert_eq!(url, "https://hooks.test/<redacted>/mcp");
    }

    #[test]
    fn oversized_empty_or_control_char_mcp_entries_are_dropped_with_warning() {
        let max_len = grdr_schema::limits::embedded_limits()
            .expect("embedded limits")
            .endpoint
            .discovery
            .max_rel_path_len;
        let root = env::temp_dir().join(format!("grdr-mcp-bounds-{}", uuid::Uuid::now_v7()));
        let claude_dir = root.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();

        let oversized_name = format!("oversized-{}", "x".repeat(max_len));
        let control_name = "bad\\nsecret_marker";
        let settings = format!(
            r#"{{"mcpServers":{{"valid":{{"command":"npx"}},"{oversized_name}":{{"command":"npx"}},"{control_name}":{{"command":"npx"}},"":{{"command":"npx"}}}}}}"#
        );
        fs::write(claude_dir.join("settings.json"), settings).unwrap();

        let report = discover_from_roots(
            "test-box",
            Some(&root),
            None,
            InstallProfile::User,
            "grdr-hook",
            &TestLocalFs,
        );
        let _ = fs::remove_dir_all(&root);

        assert_eq!(report.mcp_servers.len(), 1);
        assert_eq!(report.mcp_servers[0].name, "valid");
        let claude = report
            .agents
            .iter()
            .find(|a| a.kind == "claude-code")
            .expect("claude-code agent");
        assert_eq!(claude.mcp_count, 1);
        let joined_warnings = report.warnings.join("\n");
        assert!(joined_warnings.contains("Skipped 3 invalid MCP server entries"));
        assert!(!joined_warnings.contains("oversized-"));
        assert!(!joined_warnings.contains("secret_marker"));

        let mut resolved = ResolvedSet::default();
        let mut dropped = 0usize;
        let entry = |name: &str, config_path: &str| grdr_model::McpServerEntry {
            name: name.to_owned(),
            transport: "stdio".to_owned(),
            command: "npx".to_owned(),
            source_agent: "Claude Code".to_owned(),
            source_agents: vec!["Claude Code".to_owned()],
            config_path: config_path.to_owned(),
            pinned: false,
        };
        let oversized_path = format!("/h/.claude/{}.json", "p".repeat(max_len));
        let roots = LocationRoots::new(default_inventory_privacy().unwrap().locations())
            .with_home(Path::new("/h"));
        let kept = absorb_mcp_servers(
            &TestLocalFs,
            &mut resolved,
            vec![
                entry("ok", "/h/.claude/settings.json"),
                entry("bad-path-len", &oversized_path),
                entry("bad-path-ctrl", "/h/.claude/a\nb.json"),
            ],
            &roots,
            max_len,
            &mut dropped,
        );
        assert_eq!(kept, 1);
        assert_eq!(dropped, 2);
        let entries = resolved.into_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "ok");
        assert_eq!(entries[0].config_path, "$HOME/.claude/settings.json");
    }
}
