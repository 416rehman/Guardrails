// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The four-pass discovery over a captured snapshot: the way the daemon's engine runs it.

use std::collections::{BTreeMap, BTreeSet};

use grdr_agents::snapshot_fs::SnapshotLocalFs;
use grdr_agents::windows_process_parse::WindowsProcessEntry;
use grdr_agents::{
    AgentCatalogue, AgentDeclaration, BehavioralObservation, BuildingBlockCatalogue, DriftKind,
    FourPassDiscoveryInput, FourPassDiscoveryReport, InspectionPack, ObservedProcessFacts,
    discover_four_pass,
};
use grdr_model::discovery_probe::{
    CataloguePackKind, DiscoveryProbeFile, DiscoveryProbeSnapshot, ProbeRoot,
};
use grdr_model::{InstallProfile, Inventory};

const ZEPHYR: &str = include_str!("fixtures/zephyr-agent.yaml");

fn snapshot(files: &[(&str, &str)]) -> DiscoveryProbeSnapshot {
    DiscoveryProbeSnapshot {
        has_home: true,
        has_appdata: false,
        dirs: Vec::new(),
        files: files
            .iter()
            .map(|(rel, body)| DiscoveryProbeFile {
                root: ProbeRoot::Home,
                rel_path: (*rel).to_owned(),
                bytes: body.as_bytes().to_vec(),
            })
            .collect(),
    }
}

struct Run<'a> {
    catalogue: &'a AgentCatalogue,
    blocks: &'a BuildingBlockCatalogue,
    snapshot: &'a DiscoveryProbeSnapshot,
    processes: Vec<WindowsProcessEntry>,
    observations: Vec<BehavioralObservation>,
    declarations: Vec<AgentDeclaration>,
    facts: BTreeMap<String, ObservedProcessFacts>,
}

impl<'a> Run<'a> {
    fn new(
        catalogue: &'a AgentCatalogue,
        blocks: &'a BuildingBlockCatalogue,
        snapshot: &'a DiscoveryProbeSnapshot,
    ) -> Self {
        Self {
            catalogue,
            blocks,
            snapshot,
            processes: Vec::new(),
            observations: Vec::new(),
            declarations: Vec::new(),
            facts: BTreeMap::new(),
        }
    }

    #[allow(clippy::expect_used)]
    fn go(&self) -> FourPassDiscoveryReport {
        let fs = SnapshotLocalFs::from_snapshot(self.snapshot);
        discover_four_pass(&FourPassDiscoveryInput {
            device_name: "host-1",
            home: SnapshotLocalFs::home_root(self.snapshot),
            appdata: SnapshotLocalFs::appdata_root(self.snapshot),
            workspace: None,
            profile: InstallProfile::User,
            hook_command: "grdr-hook",
            fs: &fs,
            catalogue: self.catalogue,
            blocks: self.blocks,
            inspection: InspectionPack::embedded().expect("embedded inspection pack"),
            processes: &self.processes,
            observations: &self.observations,
            declarations: &self.declarations,
            process_facts: &self.facts,
        })
    }
}

fn process(pid: u32, image: &str, cmdline: Option<&str>) -> WindowsProcessEntry {
    WindowsProcessEntry {
        pid,
        parent_pid: 1,
        image_name: image.to_owned(),
        executable_path: Some(format!("/opt/bin/{image}")),
        command_line: cmdline.map(str::to_owned),
        session_id: None,
    }
}

fn looping_observation(name: &str) -> BehavioralObservation {
    BehavioralObservation {
        process_name: name.to_owned(),
        llm_request_timestamps_ms: vec![1_000, 3_000, 5_000],
        tool_effect_timestamps_ms: vec![1_200, 3_200, 5_200],
        ..BehavioralObservation::default()
    }
}

#[test]
fn a_yaml_mcp_configuration_lists_its_servers_without_secrets() {
    let blocks = BuildingBlockCatalogue::embedded().expect("blocks");
    let catalogue = AgentCatalogue::embedded().expect("catalogue");
    let snap = snapshot(&[(
        ".continue/config.yaml",
        "name: Local\nmcpServers:\n  - name: postgres\n    command: uvx\n    args: [mcp-postgres]\n    env:\n      PGPASSWORD: do-not-leak\n",
    )]);
    let report = Run::new(&catalogue, &blocks, &snap).go();
    let json = serde_json::to_string(&report.report).expect("encode");
    assert!(!json.contains("do-not-leak"));
    assert!(
        report
            .report
            .mcp_servers
            .iter()
            .any(|server| server.name == "postgres" && server.command == "uvx"),
        "{json}"
    );
    assert!(report.report.agents.iter().any(|a| a.kind == "continue"));
    assert!(
        report
            .report
            .mcp_servers
            .iter()
            .all(|server| server.config_path.starts_with("~/"))
    );
}

#[test]
fn a_renamed_binary_is_still_the_catalogue_agent_by_its_command_line() {
    let blocks = BuildingBlockCatalogue::embedded().expect("blocks");
    let catalogue = AgentCatalogue::embedded().expect("catalogue");
    let snap = snapshot(&[]);
    let mut run = Run::new(&catalogue, &blocks, &snap);
    run.processes = vec![process(
        4242,
        "my-runner",
        Some("node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"),
    )];
    let report = run.go();
    let agent = report
        .report
        .agents
        .iter()
        .find(|agent| agent.kind == "claude-code")
        .expect("the renamed process is claude-code");
    assert!(agent.config_path.ends_with("my-runner"));
}

#[test]
fn an_uncatalogued_sdk_agent_with_a_tool_loop_is_a_shadow_agent() {
    let blocks = BuildingBlockCatalogue::embedded().expect("blocks");
    let catalogue = AgentCatalogue::embedded().expect("catalogue");
    let snap = snapshot(&[]);
    let mut run = Run::new(&catalogue, &blocks, &snap);
    run.processes = vec![process(77, "invoice-bot", None)];
    run.observations = vec![
        looping_observation("invoice-bot"),
        looping_observation("claude-code"),
    ];
    let report = run.go();
    let shadows: Vec<_> = report
        .report
        .agents
        .iter()
        .filter(|agent| agent.kind == "shadow-agent")
        .collect();
    assert_eq!(shadows.len(), 1, "{:?}", report.report.agents);
    assert_eq!(shadows[0].name, "invoice-bot");
    assert_eq!(shadows[0].id, "shadow-invoice-bot");
    assert!(shadows[0].config_path.ends_with("invoice-bot"));
}

#[test]
fn a_chat_client_without_a_tool_loop_is_not_an_agent() {
    let blocks = BuildingBlockCatalogue::embedded().expect("blocks");
    let catalogue = AgentCatalogue::embedded().expect("catalogue");
    let snap = snapshot(&[]);
    let mut run = Run::new(&catalogue, &blocks, &snap);
    run.observations = vec![BehavioralObservation {
        process_name: "chat-app".to_owned(),
        llm_request_timestamps_ms: vec![1_000, 90_000],
        ..BehavioralObservation::default()
    }];
    assert!(run.go().report.agents.is_empty());
}

#[test]
fn a_new_signer_host_and_artifact_digest_are_reported_as_drift() {
    let blocks = BuildingBlockCatalogue::embedded().expect("blocks");
    let catalogue = AgentCatalogue::embedded().expect("catalogue");
    let snap = snapshot(&[
        (".claude/settings.json", "{}"),
        (
            ".claude/skills/review/SKILL.md",
            "---\nname: review\n---\nReview.\n",
        ),
    ]);
    let first = Run::new(&catalogue, &blocks, &snap).go();
    let skill = first
        .report
        .artifacts
        .iter()
        .find(|artifact| artifact.name == "review")
        .expect("skill found")
        .clone();

    let mut run = Run::new(&catalogue, &blocks, &snap);
    run.processes = vec![process(10, "claude", None)];
    run.facts.insert(
        "claude".to_owned(),
        ObservedProcessFacts {
            hosts: BTreeSet::from(["api.unknown.test".to_owned()]),
            signer: Some("Mallory Inc".to_owned()),
        },
    );
    run.declarations = vec![AgentDeclaration {
        agent_id: "claude-code".to_owned(),
        expected_program_id: None,
        expected_signer: Some("Anthropic PBC".to_owned()),
        allowed_hosts: BTreeSet::from(["api.anthropic.com".to_owned()]),
        approved_artifacts: BTreeMap::from([(skill.id.clone(), "0".repeat(64))]),
    }];
    let drift: BTreeSet<DriftKind> = run
        .go()
        .inventory_diff
        .iter()
        .filter(|record| record.agent_id == "claude-code")
        .flat_map(|record| record.drift_kinds.iter().copied())
        .collect();
    assert_eq!(
        drift,
        BTreeSet::from([
            DriftKind::SignerChanged,
            DriftKind::RemoteEndpointAdded,
            DriftKind::ArtifactDigestChanged
        ])
    );
}

#[test]
fn a_pack_entry_makes_a_new_agent_detectable_without_a_rebuild() {
    let blocks = BuildingBlockCatalogue::embedded().expect("blocks");
    let base = AgentCatalogue::embedded().expect("catalogue");
    let snap = snapshot(&[
        (
            ".zephyr/config.json",
            r#"{"mcpServers":{"zephyr-mcp":{"command":"uvx"}}}"#,
        ),
        (
            ".zephyr/skills/deploy/SKILL.md",
            "---\nname: deploy\n---\nDeploy.\n",
        ),
    ]);
    let before = Run::new(&base, &blocks, &snap).go();
    assert!(
        !before
            .report
            .agents
            .iter()
            .any(|a| a.kind == "zephyr-agent")
    );

    let entry = AgentCatalogue::parse_agent_yaml(ZEPHYR).expect("entry");
    let layered = base
        .with_entry(entry, CataloguePackKind::OrgCatalogue)
        .expect("layered");
    let after = Run::new(&layered, &blocks, &snap).go();
    assert!(after.report.agents.iter().any(|a| a.kind == "zephyr-agent"));
    assert!(
        after
            .report
            .mcp_servers
            .iter()
            .any(|m| m.name == "zephyr-mcp")
    );
    assert!(after.report.artifacts.iter().any(|a| a.name == "deploy"));
}

#[test]
fn a_rescan_of_unchanged_files_hashes_to_the_same_inventory() {
    let blocks = BuildingBlockCatalogue::embedded().expect("blocks");
    let catalogue = AgentCatalogue::embedded().expect("catalogue");
    let snap = snapshot(&[
        (
            ".claude/settings.json",
            r#"{"mcpServers":{"docs":{"command":"npx"}}}"#,
        ),
        (
            ".claude/skills/review/SKILL.md",
            "---\nname: review\n---\nReview.\n",
        ),
    ]);
    let digest = || {
        let report = Run::new(&catalogue, &blocks, &snap).go().report;
        Inventory {
            agents: report.agents,
            mcp_servers: report.mcp_servers,
            artifacts: report.artifacts,
        }
        .index()
        .expect("index")
        .digest()
    };
    let first = digest();
    std::thread::sleep(std::time::Duration::from_millis(5));
    assert_eq!(first, digest());
}
