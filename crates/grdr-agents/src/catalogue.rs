// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Dynamic P14 agent catalogue and building-block manifest loader (`docs/design/05`, `docs/design/07`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use grdr_discover::yaml::parse_yaml;
use grdr_model::CodedError;
use grdr_ports::{LocalFsPort, RegularEntryKind};
use grdr_session_join::HostExclusivity;

use crate::hook_dialects::{BlockSignal, HookResponseFormat};

pub use crate::blocks_catalogue::{
    BuildingBlockCatalogue, BuildingBlockManifest, EcosystemPackages,
};
pub use crate::catalogue_attribution::{AgentAttributionSpec, HostPlatform, SharedHostSurfaceSpec};
pub use crate::catalogue_kind::{AgentKind, EnforcementRoute};
pub(crate) use crate::catalogue_parse::{
    cat_err, opt_str, parse_agent_map, read_bounded_regular_yaml, req_str, str_list,
    validate_slug_id,
};

include!(concat!(env!("OUT_DIR"), "/embedded_agent_catalogue.rs"));

/// The one extension of a catalogue entry file; the build script and the generators read the same.
pub const AGENT_ENTRY_EXT: &str = "yaml";

/// The embedded script a catalogue entry names in `hook.script`.
#[must_use]
pub fn embedded_hook_script(name: &str) -> Option<&'static str> {
    EMBEDDED_HOOK_SCRIPTS
        .iter()
        .find(|(script, _)| *script == name)
        .map(|(_, text)| *text)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminConfigPaths {
    pub macos: Option<String>,
    pub linux: Option<String>,
    pub windows: Option<String>,
}

/// How the scanner reads the path of an artifact route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum ArtifactRouteMode {
    /// Each child folder holding a `SKILL.md` is one artifact.
    SkillDirs,
    /// Each child folder is one artifact.
    PluginDirs,
    /// Each child file with this extension is one artifact.
    Files { extension: String },
    /// The path itself is one artifact file.
    File,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRoute {
    pub path: String,
    #[serde(flatten)]
    pub mode: ArtifactRouteMode,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginLayoutSpec {
    pub manifest_file: String,
    pub install_index: Option<String>,
    pub marketplace_dirs: Vec<String>,
    pub marketplace_subdirs: Vec<String>,
    pub container_dirs: Vec<String>,
    pub enabled_settings_path: Option<String>,
    pub enabled_settings_key: Option<String>,
    pub skills_dir: Option<String>,
    pub commands_dir: Option<String>,
    pub agents_dir: Option<String>,
    pub hooks_file: Option<String>,
    pub mcp_config_file: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedArtifactRoutes {
    pub skills: Vec<String>,
    pub plugins: Vec<String>,
    pub rules: Vec<String>,
    pub commands: Vec<String>,
    pub subagents: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentArtifactRoutes {
    pub skills: Vec<ArtifactRoute>,
    pub plugins: Vec<ArtifactRoute>,
    pub rules: Vec<ArtifactRoute>,
    pub commands: Vec<ArtifactRoute>,
    pub subagents: Vec<ArtifactRoute>,
    pub transcripts: Vec<String>,
    #[serde(default)]
    pub plugin_layout: Option<PluginLayoutSpec>,
    #[serde(default)]
    pub managed_artifacts: ManagedArtifactRoutes,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRoutes {
    pub binaries: Vec<String>,
    pub windows_exes: Vec<String>,
    pub wsl_harnesses: Vec<String>,
    pub cmdline_markers: Vec<String>,
    pub npm: Vec<String>,
    pub pypi: Vec<String>,
    pub vscode_extensions: Vec<String>,
    pub jetbrains_plugins: Vec<String>,
    /// macOS bundle identifiers of a desktop app.
    pub bundle_ids: Vec<String>,
    /// Browser extension identifiers.
    pub extension_ids: Vec<String>,
    /// Names of the native messaging hosts an extension registers with the browser.
    pub native_messaging_hosts: Vec<String>,
    pub state_dirs: Vec<String>,
    pub config_paths: Vec<String>,
    pub admin_config_paths: AdminConfigPaths,
    pub mcp_config_paths: Vec<String>,
    pub mcp_config_key: String,
    /// Files that name the model base URL the agent talks to.
    pub model_config_paths: Vec<String>,
    pub env_markers: Vec<String>,
    pub net: Vec<String>,
    pub artifacts: AgentArtifactRoutes,
    pub autonomy_flags: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum HookEntryStyle {
    #[default]
    MatcherHooks,
    CommandItem,
    TomlHook,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TimeoutUnit {
    #[default]
    Milliseconds,
    Seconds,
}

/// Where the agent loads a hook from, and so what the installer writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum HookInstallLayout {
    /// Entries merged into one JSON hooks file at `config_rel`.
    #[default]
    JsonFile,
    /// One executable per event in the directory `config_rel`, named after the event.
    PerEventExecutable,
    /// One script module at `config_rel` that the agent loads as a plugin.
    PluginModule,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdmIds {
    pub plist_domain: Option<String>,
    pub registry_subkey: Option<String>,
}

/// Native "no opinion" answer returned by a capture-only hook (`stdout` + `exit_code`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserveResponse {
    pub stdout: String,
    pub exit_code: i32,
}

/// How the hook shim reads an agent's hook call and answers it. Absent when the agent has a native
/// hook whose format Guardrails does not speak yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookFormat {
    pub response_format: HookResponseFormat,
    pub observe_response: ObserveResponse,
    pub modify_field: String,
    pub default_event: String,
    pub event_hints: Vec<String>,
    pub tool_hints: Vec<String>,
    pub block_signal: BlockSignal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookSpec {
    pub supported: bool,
    pub format: Option<HookFormat>,
    pub config_rel: String,
    pub config_format: String,
    pub root_key: String,
    pub version_field: Option<u32>,
    pub install_layout: HookInstallLayout,
    /// Name of the embedded script in `packs/catalogue/hook-scripts/` that the installer writes
    /// for the `per-event-executable` and `plugin-module` layouts.
    pub script: Option<String>,
    pub entry_style: HookEntryStyle,
    pub matcher: Option<String>,
    pub entry_name: Option<String>,
    pub events: Vec<String>,
    pub all_events: Vec<String>,
    pub payload_session_keys: Vec<String>,
    pub timeout_ms: u32,
    pub timeout_unit: TimeoutUnit,
    pub fail_mode: String,
    pub mdm_ids: MdmIds,
}

/// An agent's release support tier (`D-71`): tier 1 agents are tested on every release and listed
/// as such in the published support matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AgentSupportTier {
    Tier1,
    #[default]
    Tier2,
}

/// How the console and desktop draw the agent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentIcon {
    pub simple_icon: String,
    pub lucide: String,
    pub tone: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum NativeSandbox {
    Seatbelt,
    #[default]
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxDelegation {
    Delegate,
    WrapTools,
    #[default]
    WrapAgent,
}

/// Whether macOS containment delegates to the agent's own sandbox (`docs/design/09`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosSandbox {
    pub native_sandbox: NativeSandbox,
    pub delegation_mode: SandboxDelegation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentManifest {
    pub id: String,
    pub aliases: Vec<String>,
    pub name: String,
    pub vendor: String,
    pub kind: AgentKind,
    pub catalogue_tier: String,
    pub support_tier: AgentSupportTier,
    pub icon: AgentIcon,
    pub macos_sandbox: MacosSandbox,
    pub surfaces: Vec<String>,
    pub declared_action_classes: Vec<String>,
    pub containment_default: String,
    pub adapter: String,
    /// The control points proved for this agent, never a route it only could have.
    pub enforcement_routes: Vec<EnforcementRoute>,
    pub routes: AgentRoutes,
    pub hook: HookSpec,
    pub attribution: AgentAttributionSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCatalogue {
    agents: Vec<AgentManifest>,
}

impl Default for HookSpec {
    fn default() -> Self {
        Self {
            supported: false,
            format: None,
            config_rel: String::new(),
            config_format: String::new(),
            root_key: String::new(),
            version_field: None,
            install_layout: HookInstallLayout::JsonFile,
            script: None,
            entry_style: HookEntryStyle::MatcherHooks,
            matcher: None,
            entry_name: None,
            events: Vec::new(),
            all_events: Vec::new(),
            payload_session_keys: Vec::new(),
            timeout_ms: 250,
            timeout_unit: TimeoutUnit::Milliseconds,
            fail_mode: String::new(),
            mdm_ids: MdmIds::default(),
        }
    }
}

impl AgentCatalogue {
    /// The catalogue built into this binary from `packs/catalogue/agents/*.yaml`.
    pub fn embedded() -> Result<Self, CodedError> {
        Self::from_agent_yamls(EMBEDDED_AGENT_YAMLS.iter().copied())
    }

    /// Builds the catalogue from one YAML document per agent, refusing a repeated id or alias.
    pub fn from_agent_yamls<'a>(
        docs: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, CodedError> {
        let mut agents = Vec::new();
        for raw in docs {
            agents.push(Self::parse_agent_yaml(raw)?);
        }
        Self::from_agents(agents)
    }

    pub(crate) fn from_agents(mut agents: Vec<AgentManifest>) -> Result<Self, CodedError> {
        if agents.is_empty() {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                "no catalogue agent manifests found",
            ));
        }
        agents.sort_by(|a, b| a.id.cmp(&b.id));
        let mut owners: BTreeMap<String, &str> = BTreeMap::new();
        for agent in &agents {
            let mut own_aliases = BTreeSet::new();
            for name in std::iter::once(&agent.id).chain(&agent.aliases) {
                if !own_aliases.insert(name.trim().to_ascii_lowercase()) {
                    return Err(cat_err(
                        "GRDR-AGENTS-0004",
                        format!(
                            "name `{name}` of agent `{}` is repeated in its id or aliases",
                            agent.id
                        ),
                    ));
                }
            }
            for raw_name in std::iter::once(&agent.id)
                .chain(&agent.aliases)
                .chain(std::iter::once(&agent.name))
            {
                let key = raw_name.trim().to_ascii_lowercase();
                if key == crate::hook_dialects::AUTO_DETECT_NAME {
                    return Err(cat_err(
                        "GRDR-AGENTS-0004",
                        format!(
                            "agent `{}` uses reserved auto-detection name `{raw_name}`",
                            agent.id
                        ),
                    ));
                }
                if let Some(prev_id) = owners.insert(key, agent.id.as_str())
                    && prev_id != agent.id
                {
                    return Err(cat_err(
                        "GRDR-AGENTS-0004",
                        format!(
                            "name `{raw_name}` of agent `{}` is already used by catalogue agent `{prev_id}`",
                            agent.id
                        ),
                    ));
                }
            }
        }
        Ok(Self { agents })
    }

    /// Parses one agent entry, the content of one `packs/catalogue/agents/<id>.yaml` file.
    pub fn parse_agent_yaml(raw: &str) -> Result<AgentManifest, CodedError> {
        let root = parse_yaml(raw).map_err(|e| cat_err("GRDR-AGENTS-0004", e.to_string()))?;
        let map = root
            .as_map()
            .ok_or_else(|| cat_err("GRDR-AGENTS-0004", "catalogue entry must be a YAML map"))?;
        parse_agent_map(map)
    }

    pub fn load_from_dir(dir: &Path, fs: &dyn LocalFsPort) -> Result<Self, CodedError> {
        if !fs.is_regular_dir_nofollow(dir) {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("unsafe or missing catalogue dir: {}", dir.display()),
            ));
        }
        let agents_dir = dir.join("agents");
        if fs
            .inspect_nofollow(&agents_dir)
            .map_err(|e| cat_err("GRDR-AGENTS-0004", e))?
            != RegularEntryKind::Dir
        {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!(
                    "unsafe or missing agents directory: {}",
                    agents_dir.display()
                ),
            ));
        }
        let mut entries = Vec::new();
        for path in fs
            .read_dir_entries(&agents_dir)
            .map_err(|e| cat_err("GRDR-AGENTS-0004", e))?
        {
            match path.extension().and_then(|s| s.to_str()) {
                Some(AGENT_ENTRY_EXT) => entries.push(path),
                Some(ext)
                    if ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml") =>
                {
                    return Err(cat_err(
                        "GRDR-AGENTS-0004",
                        format!(
                            "catalogue entry {} must use the `.{AGENT_ENTRY_EXT}` extension",
                            path.display()
                        ),
                    ));
                }
                _ => {}
            }
        }
        entries.sort();
        let mut agents = Vec::with_capacity(entries.len());
        for path in entries {
            let stem = path.file_stem().and_then(|s| s.to_str()).ok_or_else(|| {
                cat_err(
                    "GRDR-AGENTS-0004",
                    format!(
                        "catalogue entry {} has an invalid file name",
                        path.display()
                    ),
                )
            })?;
            let raw = read_bounded_regular_yaml(&path, fs)?;
            let manifest = Self::parse_agent_yaml(&raw)?;
            if manifest.id != stem {
                return Err(cat_err(
                    "GRDR-AGENTS-0004",
                    format!(
                        "catalogue entry {} declares id `{}`, expected `{stem}`",
                        path.display(),
                        manifest.id
                    ),
                ));
            }
            agents.push(manifest);
        }
        Self::from_agents(agents)
    }

    #[must_use]
    pub fn agents(&self) -> &[AgentManifest] {
        &self.agents
    }

    #[must_use]
    pub fn resolve(&self, name_or_alias: &str) -> Option<&AgentManifest> {
        let needle = name_or_alias.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return None;
        }
        self.agents.iter().find(|a| {
            a.id.eq_ignore_ascii_case(&needle)
                || a.aliases.iter().any(|al| al.eq_ignore_ascii_case(&needle))
                || a.name.eq_ignore_ascii_case(&needle)
        })
    }

    #[must_use]
    pub fn hook_targets(&self) -> Vec<&AgentManifest> {
        self.agents.iter().filter(|a| a.hook.supported).collect()
    }

    #[must_use]
    pub fn shared_host_entries(&self) -> Vec<(&AgentManifest, &SharedHostSurfaceSpec)> {
        self.agents
            .iter()
            .flat_map(|agent| {
                agent
                    .attribution
                    .hosts
                    .iter()
                    .filter(|host| host.exclusivity == HostExclusivity::SharedHost)
                    .map(move |host| (agent, host))
            })
            .collect()
    }
}
