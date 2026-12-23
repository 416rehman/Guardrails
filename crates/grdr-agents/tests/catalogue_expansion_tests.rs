// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The catalogue covers desktop, browser, runtime and the remaining coding agents, classifies each
//! by the design kind vocabulary and declares its real control points (`docs/design/05` sections 3
//! and 5; #550).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use grdr_agents::derived_lists::agent_control_paths;
use grdr_agents::{
    AgentCatalogue, AgentKind, AgentManifest, EnforcementRoute, FactOrigin, FourPassDiscoveryInput,
    InspectionPack, WindowsProcessEntry, discover_four_pass, discover_from_roots,
};
use grdr_discover::discover::{BehavioralObservation, ExecutionEnvironmentSignal};
use grdr_model::InstallProfile;
use grdr_peer_os::OsLocalFs;

const TIER_A_ADDITIONS: [&str; 7] = [
    "claude-desktop",
    "chatgpt-desktop",
    "ollama",
    "lm-studio",
    "openclaw",
    "goose",
    "devin-local",
];
const NAMED_CODING_AGENTS: [&str; 15] = [
    "amp",
    "auggie",
    "factory-droid",
    "openhands",
    "warp",
    "kilo-code",
    "qwen-code",
    "crush",
    "trae",
    "tabnine",
    "jetbrains-ai-assistant",
    "swe-agent",
    "hermes",
    "vscode-copilot-agent",
    "stagehand",
];
const BROWSER_AGENTS: [&str; 3] = ["claude-in-chrome", "chatgpt-atlas", "comet"];

#[allow(clippy::expect_used, reason = "test fixture helper")]
fn embedded() -> AgentCatalogue {
    AgentCatalogue::embedded().expect("embedded catalogue loads")
}

#[allow(clippy::panic, reason = "test fixture helper")]
fn agent<'a>(catalogue: &'a AgentCatalogue, id: &str) -> &'a AgentManifest {
    catalogue
        .agents()
        .iter()
        .find(|manifest| manifest.id == id)
        .unwrap_or_else(|| panic!("catalogue has no `{id}` entry"))
}

/// The independent ways an entry can be recognised: a running program, an installed package and
/// a file or folder on disk.
fn identification_families(manifest: &AgentManifest) -> usize {
    let routes = &manifest.routes;
    let process = [
        &routes.binaries,
        &routes.windows_exes,
        &routes.cmdline_markers,
    ];
    let package = [
        &routes.npm,
        &routes.pypi,
        &routes.vscode_extensions,
        &routes.jetbrains_plugins,
        &routes.bundle_ids,
        &routes.extension_ids,
        &routes.native_messaging_hosts,
    ];
    let disk = [
        &routes.state_dirs,
        &routes.config_paths,
        &routes.mcp_config_paths,
    ];
    [process.as_slice(), package.as_slice(), disk.as_slice()]
        .into_iter()
        .filter(|family| family.iter().any(|list| !list.is_empty()))
        .count()
}

#[test]
fn every_agent_the_design_names_has_an_entry() {
    let catalogue = embedded();
    for id in TIER_A_ADDITIONS
        .iter()
        .chain(&NAMED_CODING_AGENTS)
        .chain(&BROWSER_AGENTS)
    {
        agent(&catalogue, id);
    }
}

#[test]
fn named_agents_have_two_independent_identification_routes() {
    let catalogue = embedded();
    for id in TIER_A_ADDITIONS
        .iter()
        .chain(&NAMED_CODING_AGENTS)
        .chain(&BROWSER_AGENTS)
    {
        let manifest = agent(&catalogue, id);
        assert!(
            identification_families(manifest) >= 2,
            "`{id}` has fewer than two independent identification routes"
        );
    }
}

#[test]
fn new_entries_stay_at_catalogue_tier_b_until_a_proof_host_exists() {
    let catalogue = embedded();
    for id in TIER_A_ADDITIONS
        .iter()
        .chain(&NAMED_CODING_AGENTS)
        .chain(&BROWSER_AGENTS)
    {
        assert_eq!(agent(&catalogue, id).catalogue_tier, "B", "{id}");
    }
}

#[test]
fn products_use_the_design_kind_vocabulary() {
    let catalogue = embedded();
    for (id, kind) in [
        ("ollama", AgentKind::LocalRuntime),
        ("lm-studio", AgentKind::LocalRuntime),
        ("claude-desktop", AgentKind::Desktop),
        ("chatgpt-desktop", AgentKind::Desktop),
        ("claude-in-chrome", AgentKind::Browser),
        ("chatgpt-atlas", AgentKind::Browser),
        ("comet", AgentKind::Browser),
        ("claude-code", AgentKind::Cli),
        ("cline", AgentKind::IdeExtension),
        ("cursor", AgentKind::Desktop),
    ] {
        assert_eq!(agent(&catalogue, id).kind, kind, "{id}");
    }
}

#[test]
fn browser_agents_declare_extension_ids_and_native_messaging_hosts() {
    let catalogue = embedded();
    let chrome = agent(&catalogue, "claude-in-chrome");
    assert!(!chrome.routes.extension_ids.is_empty());
    assert!(!chrome.routes.native_messaging_hosts.is_empty());
}

#[test]
fn the_retired_coding_agent_kind_is_gone_from_the_catalogue() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packs/catalogue/agents");
    for entry in fs::read_dir(dir).expect("catalogue dir") {
        let path = entry.expect("dir entry").path();
        let text = fs::read_to_string(&path).expect("entry reads");
        assert!(
            !text.lines().any(|line| line.trim() == "kind: coding-agent"),
            "{} still declares kind coding-agent",
            path.display()
        );
    }
}

fn entry_with(kind_line: &str, routes_line: &str, hook_supported: bool) -> String {
    let config_rel = if hook_supported {
        ".probe/hooks.json"
    } else {
        ""
    };
    format!(
        "schema: grdr.catalogue/v1alpha1\nid: probe-agent\nname: Probe Agent\n{kind_line}\n{routes_line}\nroutes:\n  binaries: [probe-agent]\nhook:\n  supported: {hook_supported}\n  config_rel: \"{config_rel}\"\n  config_format: json\n  entry_style: matcher-hooks\n  events: [PreToolUse]\n"
    )
}

/// The entry shape the rejection tests start from must itself load, or they prove nothing.
#[test]
fn the_probe_entry_loads_with_a_valid_kind_and_routes() {
    for (routes_line, hook_supported) in [
        ("enforcement_routes: [sensor]", false),
        ("enforcement_routes: [hook, sensor]", true),
    ] {
        let manifest =
            AgentCatalogue::parse_agent_yaml(&entry_with("kind: cli", routes_line, hook_supported))
                .expect("probe entry loads");
        assert_eq!(manifest.kind, AgentKind::Cli);
    }
}

#[test]
fn the_schema_rejects_an_unknown_kind() {
    for kind in [
        "kind: coding-agent",
        "kind: Cli",
        "kind: robot",
        "kind: \"\"",
    ] {
        let err = AgentCatalogue::parse_agent_yaml(&entry_with(
            kind,
            "enforcement_routes: [sensor]",
            false,
        ))
        .expect_err(kind);
        assert_eq!(err.code, "GRDR-AGENTS-0004", "{kind}");
    }
    let err =
        AgentCatalogue::parse_agent_yaml(&entry_with("", "enforcement_routes: [sensor]", false))
            .expect_err("missing kind");
    assert_eq!(err.code, "GRDR-AGENTS-0004");
}

#[test]
fn every_entry_declares_enforcement_routes_from_the_closed_enum() {
    let catalogue = embedded();
    for manifest in catalogue.agents() {
        assert!(
            !manifest.enforcement_routes.is_empty(),
            "{} has no enforcement routes",
            manifest.id
        );
        assert_eq!(
            manifest
                .enforcement_routes
                .contains(&EnforcementRoute::Hook),
            manifest.hook.supported,
            "{} hook route disagrees with hook.supported",
            manifest.id
        );
    }
    let hookless = [
        EnforcementRoute::McpBroker,
        EnforcementRoute::Proxy,
        EnforcementRoute::SandboxWrap,
        EnforcementRoute::Sensor,
    ];
    for id in ["aider", "continue"] {
        assert_eq!(agent(&catalogue, id).enforcement_routes, hookless, "{id}");
    }
    assert_eq!(
        agent(&catalogue, "zed-ai").enforcement_routes,
        [
            EnforcementRoute::Acp,
            EnforcementRoute::McpBroker,
            EnforcementRoute::Proxy,
            EnforcementRoute::SandboxWrap,
            EnforcementRoute::Sensor,
        ]
    );
}

#[test]
fn the_schema_rejects_bad_enforcement_routes() {
    let cases = [
        (
            "unknown route",
            "enforcement_routes: [sensor, teleport]",
            false,
        ),
        ("empty list", "enforcement_routes: []", false),
        ("missing list", "", false),
        (
            "repeated route",
            "enforcement_routes: [sensor, sensor]",
            false,
        ),
        (
            "hook route without a supported hook",
            "enforcement_routes: [hook, sensor]",
            false,
        ),
        (
            "supported hook without the hook route",
            "enforcement_routes: [sensor]",
            true,
        ),
    ];
    for (label, routes_line, hook_supported) in cases {
        let err =
            AgentCatalogue::parse_agent_yaml(&entry_with("kind: cli", routes_line, hook_supported))
                .expect_err(label);
        assert_eq!(err.code, "GRDR-AGENTS-0004", "{label}");
    }
}

#[test]
fn a_host_with_ollama_and_claude_desktop_reports_both_with_their_kind() {
    let root = std::env::temp_dir().join(format!("grdr-550-scan-{}", uuid::Uuid::now_v7()));
    let ollama = root.join(".ollama");
    let claude = root.join("Library/Application Support/Claude");
    fs::create_dir_all(&ollama).expect("ollama dir");
    fs::create_dir_all(&claude).expect("claude dir");
    fs::write(ollama.join("id_ed25519.pub"), "ssh-ed25519 AAAA").expect("ollama key");
    fs::write(
        claude.join("claude_desktop_config.json"),
        "{\"mcpServers\":{}}",
    )
    .expect("claude config");

    let report = discover_from_roots(
        "fixture-host",
        Some(&root),
        None,
        InstallProfile::User,
        "grdr-hook",
        &OsLocalFs,
    );
    let catalogue = embedded();
    let kind_of = |agent_type: &str| {
        let found = report
            .agents
            .iter()
            .find(|discovered| discovered.kind == agent_type)
            .unwrap_or_else(|| panic!("scan did not report {agent_type}"));
        catalogue.resolve(&found.kind).map(|manifest| manifest.kind)
    };
    assert_eq!(kind_of("ollama"), Some(AgentKind::LocalRuntime));
    assert_eq!(kind_of("claude-desktop"), Some(AgentKind::Desktop));

    let _ = fs::remove_dir_all(&root);
}

fn process(name: &str) -> WindowsProcessEntry {
    WindowsProcessEntry {
        pid: 4_200,
        parent_pid: 1,
        image_name: name.to_owned(),
        executable_path: Some(format!("/opt/acme/{name}")),
        command_line: None,
        session_id: None,
    }
}

#[allow(clippy::expect_used, reason = "test fixture helper")]
fn four_pass_with(
    processes: &[WindowsProcessEntry],
    observations: &[BehavioralObservation],
) -> grdr_agents::FourPassDiscoveryReport {
    let catalogue = embedded();
    let blocks = grdr_agents::BuildingBlockCatalogue::embedded().expect("blocks load");
    let home = std::env::temp_dir().join(format!("grdr-550-home-{}", uuid::Uuid::now_v7()));
    fs::create_dir_all(&home).expect("home");
    let report = discover_four_pass(&FourPassDiscoveryInput {
        device_name: "fixture-host",
        home: Some(&home),
        appdata: None,
        workspace: None,
        profile: InstallProfile::User,
        hook_command: "grdr-hook",
        fs: &OsLocalFs,
        catalogue: &catalogue,
        blocks: &blocks,
        inspection: InspectionPack::embedded().expect("inspection pack"),
        processes,
        observations,
        declarations: &[],
        process_facts: &BTreeMap::new(),
    });
    let _ = fs::remove_dir_all(&home);
    report
}

fn agent_loop(name: &str) -> BehavioralObservation {
    BehavioralObservation {
        process_name: name.to_owned(),
        llm_request_timestamps_ms: vec![1_000, 20_000, 40_000, 55_000],
        child_exec_timestamps_ms: vec![2_000, 21_000, 41_000, 56_000],
        environment_signals: [ExecutionEnvironmentSignal::WorkspaceOrSandbox]
            .into_iter()
            .collect(),
        ..BehavioralObservation::default()
    }
}

#[test]
fn an_uncatalogued_agent_loop_yields_one_advisory_fact_and_one_triage_finding() {
    let report = four_pass_with(&[process("acme-loop")], &[agent_loop("acme-loop")]);

    assert_eq!(report.suspected.len(), 1);
    let program = &report.suspected[0];
    assert_eq!(program.fact.fact_id, "discovery.agent_suspected");
    assert_eq!(program.fact.origin, FactOrigin::Heuristic);
    assert!(!program.fact.policy_readable);
    let finding = program
        .triage_finding("org-1", "device-1")
        .expect("a suspected program raises a triage finding");
    assert_eq!(finding.org_id, "org-1");
    assert!(finding.device_ids.contains("device-1"));
}

#[test]
fn a_bare_provider_sdk_client_yields_no_fact_and_no_finding() {
    let client = BehavioralObservation {
        process_name: "batch-summariser".to_owned(),
        llm_request_timestamps_ms: vec![1_000, 20_000, 40_000, 55_000],
        ..BehavioralObservation::default()
    };
    let report = four_pass_with(&[process("batch-summariser")], &[client]);

    assert!(report.suspected.is_empty());
    assert!(
        report
            .report
            .agents
            .iter()
            .all(|discovered| discovered.kind != "shadow-agent")
    );
}

#[test]
fn a_catalogued_program_is_never_reported_as_suspected() {
    let report = four_pass_with(&[process("ollama")], &[agent_loop("ollama")]);

    assert!(report.suspected.is_empty());
}

#[test]
fn the_control_path_list_keeps_only_outermost_paths_within_the_floor_table_bound() {
    let paths = agent_control_paths(&embedded())
        .expect("control paths derive")
        .paths;

    assert!(paths.len() < usize::from(u8::MAX));
    for path in &paths {
        assert!(
            paths
                .iter()
                .all(|other| other == path || !path.contains(other.as_str())),
            "{path} is already matched by a shorter entry"
        );
    }
}
