// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Agent discovery for the daemon: the sandboxed engine parses what the privileged daemon read.
//! The daemon sends verified catalogue entries and a bounded snapshot of files; the engine runs
//! the four passes over that snapshot and answers with the inventory (`docs/design/05`).

use std::collections::BTreeMap;

use grdr_agents::snapshot_fs::SnapshotLocalFs;
use grdr_agents::windows_process_parse::WindowsProcessEntry;
use grdr_agents::{
    AgentCatalogue, AgentDeclaration, BehavioralObservation, BuildingBlockCatalogue, DiffState,
    DriftKind, FourPassDiscoveryInput, InspectionPack, ObservedProcessFacts, discover_four_pass,
    parse_grdr_agent_toml, plan_hook_reconcile,
};
use grdr_model::discovery_probe::{
    AgentDrift, CataloguePackSource, CataloguePacksReport, CataloguePacksSync, DiscoveryRequest,
    DiscoveryResult, ProcessObservation, ProcessRow,
};
use grdr_model::hook_reconcile::HookReconcileRequest;
use grdr_wire::limits::embedded_limits;

use crate::types::EngineError;

const HOOK_COMMAND: &str = "grdr-hook";

pub(crate) struct DiscoveryState {
    base: AgentCatalogue,
    effective: AgentCatalogue,
    blocks: BuildingBlockCatalogue,
    inspection: &'static InspectionPack,
}

impl DiscoveryState {
    pub(crate) fn new() -> Result<Self, EngineError> {
        let base = AgentCatalogue::embedded()
            .map_err(|err| EngineError::InvalidDiscovery(format!("embedded catalogue: {err}")))?;
        let blocks = BuildingBlockCatalogue::embedded()
            .map_err(|err| EngineError::InvalidDiscovery(format!("embedded blocks: {err}")))?;
        let inspection = InspectionPack::embedded()
            .map_err(|err| EngineError::InvalidDiscovery(format!("embedded inspection: {err}")))?;
        Ok(Self {
            effective: base.clone(),
            base,
            blocks,
            inspection,
        })
    }

    /// Rebuilds the effective catalogue from the build's own and the packs sent now. A pack that
    /// does not parse or collides with another entry is refused and the rest still apply.
    pub(crate) fn sync_catalogue_packs(
        &mut self,
        sync: &CataloguePacksSync,
    ) -> CataloguePacksReport {
        let max_bytes = embedded_limits().map_or(0, |limits| limits.catalogue_file_max_bytes);
        let mut next = self.base.clone();
        let mut loaded = 0usize;
        let mut refused = Vec::new();
        for pack in &sync.packs {
            match layer_pack(&next, pack, max_bytes) {
                Ok(layered) => {
                    next = layered;
                    loaded = loaded.saturating_add(1);
                }
                Err(reason) => refused.push(format!("{}: {reason}", pack.name)),
            }
        }
        let mut route_plan = next.route_plan();
        // A managed-settings path is written by the privileged daemon, so only the catalogue the
        // build ships may name one; a pack cannot point the daemon at another file.
        route_plan.managed_hooks = self.base.route_plan().managed_hooks;
        self.effective = next;
        CataloguePacksReport {
            loaded,
            refused,
            route_plan,
        }
    }

    pub(crate) fn discover(&self, request: &DiscoveryRequest) -> DiscoveryResult {
        let fs = SnapshotLocalFs::from_snapshot(&request.snapshot);
        let processes: Vec<WindowsProcessEntry> =
            request.processes.iter().map(process_entry).collect();
        let observations: Vec<BehavioralObservation> =
            request.observations.iter().map(behavioural).collect();
        let process_facts = process_facts(&request.observations);
        let declarations = declarations(&request.declaration_tomls);
        let four_pass = discover_four_pass(&FourPassDiscoveryInput {
            device_name: &request.device_name,
            home: SnapshotLocalFs::home_root(&request.snapshot),
            appdata: SnapshotLocalFs::appdata_root(&request.snapshot),
            workspace: None,
            profile: request.profile,
            hook_command: HOOK_COMMAND,
            fs: &fs,
            catalogue: &self.effective,
            blocks: &self.blocks,
            inspection: self.inspection,
            processes: &processes,
            observations: &observations,
            declarations: &declarations,
            process_facts: &process_facts,
        });
        let mut report = four_pass.report;
        for agent in &mut report.agents {
            agent.config_path = grdr_agents::redact_executable_path(&agent.config_path);
        }
        for path in report
            .mcp_servers
            .iter_mut()
            .map(|mcp| &mut mcp.config_path)
            .chain(
                report
                    .artifacts
                    .iter_mut()
                    .map(|artifact| &mut artifact.path),
            )
            .chain(report.scanned_paths.iter_mut())
        {
            *path = home_display(path);
        }
        DiscoveryResult {
            report,
            drift: four_pass
                .inventory_diff
                .iter()
                .filter(|record| record.diff_state == DiffState::ShadowOrDrift)
                .map(|record| AgentDrift {
                    agent_id: record.agent_id.clone(),
                    diff_state: format!("{:?}", record.diff_state),
                    drift_kinds: record.drift_kinds.iter().map(drift_name).collect(),
                })
                .collect(),
        }
    }
}

/// The `catalogue_packs_sync` control command: the verified entries in, the route plan out.
pub(crate) fn sync_catalogue_packs(
    state: &mut DiscoveryState,
    payload: &[u8],
) -> Result<(String, Vec<u8>), EngineError> {
    let sync: CataloguePacksSync = serde_json::from_slice(payload).map_err(|_| {
        EngineError::InvalidDiscovery("catalogue_packs_sync payload is malformed".to_owned())
    })?;
    let report = state.sync_catalogue_packs(&sync);
    let encoded = serde_json::to_vec(&report).map_err(|_| {
        EngineError::InvalidDiscovery("catalogue_packs_sync report could not be encoded".to_owned())
    })?;
    let message = format!(
        "Loaded {} catalogue pack(s), refused {}.",
        report.loaded,
        report.refused.len()
    );
    Ok((message, encoded))
}

/// The `discover` control command: one snapshot in, one inventory out.
pub(crate) fn discover(
    state: &DiscoveryState,
    payload: &[u8],
) -> Result<(String, Vec<u8>), EngineError> {
    let request: DiscoveryRequest = serde_json::from_slice(payload)
        .map_err(|_| EngineError::InvalidDiscovery("discover payload is malformed".to_owned()))?;
    let result = state.discover(&request);
    let encoded = serde_json::to_vec(&result).map_err(|_| {
        EngineError::InvalidDiscovery("discover result could not be encoded".to_owned())
    })?;
    let message = format!(
        "Discovered {} agent(s), {} MCP server(s), {} artifact(s).",
        result.report.agents.len(),
        result.report.mcp_servers.len(),
        result.report.artifacts.len()
    );
    Ok((message, encoded))
}

/// The `hook_reconcile` control command: the agents to protect and the files the daemon captured
/// in, the hook files to write out. The engine never touches the disk; the daemon applies the plan.
pub(crate) fn hook_reconcile(
    state: &DiscoveryState,
    payload: &[u8],
) -> Result<(String, Vec<u8>), EngineError> {
    let request: HookReconcileRequest = serde_json::from_slice(payload).map_err(|_| {
        EngineError::InvalidDiscovery("hook_reconcile payload is malformed".to_owned())
    })?;
    let result = plan_hook_reconcile(&state.effective, &request, HOOK_COMMAND);
    let encoded = serde_json::to_vec(&result).map_err(|_| {
        EngineError::InvalidDiscovery("hook_reconcile result could not be encoded".to_owned())
    })?;
    let message = format!(
        "Planned {} hook change(s) for {} agent(s).",
        result.ops.len(),
        result.outcomes.len()
    );
    Ok((message, encoded))
}

fn layer_pack(
    catalogue: &AgentCatalogue,
    pack: &CataloguePackSource,
    max_bytes: u64,
) -> Result<AgentCatalogue, String> {
    if u64::try_from(pack.yaml.len()).map_or(true, |len| len > max_bytes) {
        return Err(format!("larger than {max_bytes} bytes"));
    }
    let entry = AgentCatalogue::parse_agent_yaml(&pack.yaml).map_err(|err| err.message)?;
    catalogue
        .with_entry(entry, pack.kind)
        .map_err(|err| err.message)
}

fn process_entry(row: &ProcessRow) -> WindowsProcessEntry {
    WindowsProcessEntry {
        pid: row.pid,
        parent_pid: row.parent_pid,
        image_name: row.image_name.clone(),
        executable_path: row.executable_path.clone(),
        command_line: row.command_line.clone(),
        session_id: None,
    }
}

fn behavioural(observation: &ProcessObservation) -> BehavioralObservation {
    BehavioralObservation {
        process_name: observation.process_name.clone(),
        llm_request_timestamps_ms: observation.llm_request_timestamps_ms.clone(),
        tool_effect_timestamps_ms: observation.tool_effect_timestamps_ms.clone(),
        child_exec_timestamps_ms: observation.child_exec_timestamps_ms.clone(),
        ..BehavioralObservation::default()
    }
}

fn process_facts(observations: &[ProcessObservation]) -> BTreeMap<String, ObservedProcessFacts> {
    let mut facts: BTreeMap<String, ObservedProcessFacts> = BTreeMap::new();
    for observation in observations {
        facts
            .entry(observation.process_name.to_ascii_lowercase())
            .or_default()
            .hosts
            .extend(
                observation
                    .observed_hosts
                    .iter()
                    .map(|host| host.to_ascii_lowercase()),
            );
    }
    facts
}

fn declarations(raw_tomls: &[String]) -> Vec<AgentDeclaration> {
    let by_agent: BTreeMap<String, AgentDeclaration> = raw_tomls
        .iter()
        .filter_map(|raw| parse_grdr_agent_toml(raw).ok())
        .map(|parsed| parsed.to_agent_declaration())
        .map(|decl| (decl.agent_id.clone(), decl))
        .collect();
    by_agent.into_values().collect()
}

fn drift_name(kind: &DriftKind) -> String {
    format!("{kind:?}")
}

fn home_display(path: &str) -> String {
    grdr_agents::redact_display_path(path)
}

#[cfg(test)]
mod tests {
    use grdr_model::InstallProfile;
    use grdr_model::discovery_probe::{
        CataloguePackKind, DiscoveryProbeFile, DiscoveryProbeSnapshot, ProbeRoot,
    };

    use super::*;

    const ZEPHYR: &str =
        include_str!("../../../crates/grdr-agents/tests/fixtures/zephyr-agent.yaml");

    fn pack(name: &str, kind: CataloguePackKind, yaml: &str) -> CataloguePackSource {
        CataloguePackSource {
            name: name.to_owned(),
            kind,
            yaml: yaml.to_owned(),
        }
    }

    fn request(files: &[(&str, &str)], processes: Vec<ProcessRow>) -> DiscoveryRequest {
        DiscoveryRequest {
            device_name: "host-1".to_owned(),
            profile: InstallProfile::User,
            snapshot: DiscoveryProbeSnapshot {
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
            },
            processes,
            observations: Vec::new(),
            declaration_tomls: Vec::new(),
        }
    }

    #[test]
    fn a_synced_pack_adds_an_agent_and_its_routes_with_no_rebuild() {
        let mut state = DiscoveryState::new().expect("state");
        let files = [(
            ".zephyr/config.json",
            r#"{"mcpServers":{"zephyr-mcp":{"command":"uvx"}}}"#,
        )];
        assert!(
            !state
                .discover(&request(&files, Vec::new()))
                .report
                .agents
                .iter()
                .any(|agent| agent.kind == "zephyr-agent")
        );
        let report = state.sync_catalogue_packs(&CataloguePacksSync {
            packs: vec![pack("zephyr.json", CataloguePackKind::OrgCatalogue, ZEPHYR)],
        });
        assert_eq!((report.loaded, report.refused.len()), (1, 0));
        assert!(
            report
                .route_plan
                .llm_hosts
                .iter()
                .any(|h| h == "api.zephyr.test")
        );
        let found = state.discover(&request(&files, Vec::new())).report;
        assert!(
            found
                .agents
                .iter()
                .any(|agent| agent.kind == "zephyr-agent")
        );
        assert!(
            found
                .mcp_servers
                .iter()
                .any(|server| server.name == "zephyr-mcp")
        );
        assert!(
            found
                .mcp_servers
                .iter()
                .all(|server| server.config_path.starts_with("~/")),
            "paths show the home as ~ and never a user name"
        );
        let unsynced = state.sync_catalogue_packs(&CataloguePacksSync::default());
        assert_eq!(unsynced.loaded, 0);
        assert!(
            !unsynced
                .route_plan
                .llm_hosts
                .iter()
                .any(|h| h == "api.zephyr.test")
        );
    }

    #[test]
    fn bad_packs_are_refused_and_good_ones_still_load() {
        let mut state = DiscoveryState::new().expect("state");
        let clash = ZEPHYR.replace("id: zephyr-agent", "id: claude-code");
        let report = state.sync_catalogue_packs(&CataloguePacksSync {
            packs: vec![
                pack(
                    "bad.json",
                    CataloguePackKind::OrgCatalogue,
                    "not: [a catalogue entry",
                ),
                pack("clash.json", CataloguePackKind::OrgCatalogue, &clash),
                pack("good.json", CataloguePackKind::OrgCatalogue, ZEPHYR),
            ],
        });
        assert_eq!(report.loaded, 1);
        let refused: Vec<&str> = report.refused.iter().map(String::as_str).collect();
        assert_eq!(refused.len(), 2);
        assert!(refused[0].starts_with("bad.json"));
        assert!(refused[1].starts_with("clash.json"));
    }

    #[test]
    fn a_running_process_is_matched_and_malformed_payloads_are_refused() {
        let state = DiscoveryState::new().expect("state");
        let rows = vec![ProcessRow {
            pid: 9,
            parent_pid: 1,
            image_name: "claude".to_owned(),
            executable_path: None,
            command_line: None,
        }];
        let payload = serde_json::to_vec(&request(&[], rows)).expect("encode");
        let (message, bytes) = discover(&state, &payload).expect("discover");
        assert!(message.starts_with("Discovered 1 agent(s)"));
        let result: DiscoveryResult = serde_json::from_slice(&bytes).expect("result");
        assert!(
            result
                .report
                .agents
                .iter()
                .any(|agent| agent.kind == "claude-code")
        );

        let refusal = discover(&state, b"{\"snapshot\":").expect_err("garbage is refused");
        assert!(refusal.to_string().starts_with("GRDR-ENGINE-0010"));
    }

    #[test]
    fn hook_reconcile_plans_a_write_only_when_asked_and_refuses_garbage() {
        use grdr_model::hook_reconcile::{
            HookPlanOutcome, HookReconcileResult, HookTarget, PlannedOp,
        };
        let state = DiscoveryState::new().expect("state");
        let discovery = request(&[(".claude/settings.json", "{}")], Vec::new());
        let plan = |apply: bool| {
            let payload = serde_json::to_vec(&HookReconcileRequest {
                profile: InstallProfile::User,
                snapshot: discovery.snapshot.clone(),
                targets: vec![HookTarget {
                    agent_id: "claude-code".to_owned(),
                    managed: None,
                }],
                apply,
            })
            .expect("encode");
            let (_, bytes) = hook_reconcile(&state, &payload).expect("plan");
            serde_json::from_slice::<HookReconcileResult>(&bytes).expect("result")
        };

        let dry = plan(false);
        assert!(dry.ops.is_empty());
        assert!(matches!(
            dry.outcomes[0].outcome,
            HookPlanOutcome::WouldApply
        ));

        let applied = plan(true);
        assert!(matches!(applied.outcomes[0].outcome, HookPlanOutcome::Applied));
        assert!(
            applied
                .ops
                .iter()
                .any(|op| matches!(op, PlannedOp::Write { .. }))
        );

        let refusal = hook_reconcile(&state, b"{\"targets\":").expect_err("garbage is refused");
        assert!(refusal.to_string().starts_with("GRDR-ENGINE-0010"));
    }

    /// Design 05 DI-31: what leaves the device holds no credential value and no file content.
    #[test]
    fn canary_values_in_configuration_and_skills_never_reach_the_inventory() {
        let state = DiscoveryState::new().expect("state");
        let files = [
            (
                ".claude/settings.json",
                r#"{"mcpServers":{"github":{"command":"npx","args":["--token","CANARY_ARGUMENT"],"env":{"GITHUB_TOKEN":"CANARY_SECRET_VALUE"}}}}"#,
            ),
            (
                ".continue/config.yaml",
                "mcpServers:\n  - name: db\n    command: uvx\n    env:\n      PGPASSWORD: CANARY_YAML_SECRET\n",
            ),
            (
                ".claude/skills/review/SKILL.md",
                "---\nname: review\n---\nCANARY_FILE_CONTENT and api_key=CANARY_EMBEDDED_KEY\n",
            ),
            (
                ".claude/skills/review/run.sh",
                "export TOKEN=CANARY_SCRIPT_SECRET\n",
            ),
        ];
        let payload = serde_json::to_vec(&request(&files, Vec::new())).expect("encode");
        let (_, bytes) = discover(&state, &payload).expect("discover");
        let text = String::from_utf8(bytes).expect("utf8");
        for canary in [
            "CANARY_ARGUMENT",
            "CANARY_SECRET_VALUE",
            "CANARY_YAML_SECRET",
            "CANARY_FILE_CONTENT",
            "CANARY_EMBEDDED_KEY",
            "CANARY_SCRIPT_SECRET",
        ] {
            assert!(!text.contains(canary), "{canary} leaked into the inventory");
        }
        assert!(
            text.contains("github") && text.contains("review"),
            "the items themselves are listed"
        );
    }
}
