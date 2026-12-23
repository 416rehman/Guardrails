// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Sans-IO P14 agent catalogue manifest types, parser, and identity projection (`docs/design/05`).

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::CodedError;
use grdr_model::discovery_probe::CataloguePackKind;
use serde::{Deserialize, Serialize};

use crate::attribution::HostExclusivity;
pub use crate::catalogue_attribution::{AgentAttributionSpec, HostPlatform, SharedHostSurfaceSpec};
use crate::catalogue_parse::{cat_err, parse_agent_map};
use crate::discover::{IdentityHints, ProgramIdentity};
use crate::yaml::parse_yaml;

include!(concat!(env!("OUT_DIR"), "/embedded_agent_catalogue.rs"));

/// The one extension of a catalogue entry file; the build script and generators read the same.
pub const AGENT_ENTRY_EXT: &str = "yaml";

/// Reserved agent flag name requesting payload auto-detection.
pub const AUTO_DETECT_NAME: &str = "auto";

/// The embedded script a catalogue entry names in `hook.script`.
#[must_use]
pub fn embedded_hook_script(name: &str) -> Option<&'static str> {
    EMBEDDED_HOOK_SCRIPTS
        .iter()
        .find(|(script, _)| *script == name)
        .map(|(_, text)| *text)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookResponseFormat {
    HookSpecificOutput,
    ContinuePermission,
    DecisionReason,
    PermissionDecision,
    /// `{"cancel": true, "errorMessage": ...}`, the only answer Cline acts on.
    CancelFlag,
}

/// How the agent learns that its action is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlockSignal {
    /// The agent blocks on exit status 2, so the shim ends with it; the reply is advisory.
    #[default]
    ExitCode,
    /// The agent acts on the reply alone and reads a non-zero exit as a failed hook, so a block
    /// ends with status 0 and only a hard shim failure ends with 2.
    Reply,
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
    pub state_dirs: Vec<String>,
    pub config_paths: Vec<String>,
    pub admin_config_paths: AdminConfigPaths,
    pub mcp_config_paths: Vec<String>,
    pub mcp_config_key: String,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentFlagMode {
    #[default]
    Append,
    Omit,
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
    pub agent_flag: AgentFlagMode,
    pub fail_mode: String,
    pub mdm_ids: MdmIds,
}

/// An agent's release support tier (`D-71`).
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
    pub kind: String,
    pub catalogue_tier: String,
    pub support_tier: AgentSupportTier,
    pub icon: AgentIcon,
    pub macos_sandbox: MacosSandbox,
    pub surfaces: Vec<String>,
    pub declared_action_classes: Vec<String>,
    pub containment_default: String,
    pub adapter: String,
    pub routes: AgentRoutes,
    pub hook: HookSpec,
    pub attribution: AgentAttributionSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCatalogue {
    agents: Vec<AgentManifest>,
}

impl HookResponseFormat {
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw {
            "hook-specific-output" => Some(Self::HookSpecificOutput),
            "continue-permission" => Some(Self::ContinuePermission),
            "decision-reason" => Some(Self::DecisionReason),
            "permission-decision" => Some(Self::PermissionDecision),
            "cancel-flag" => Some(Self::CancelFlag),
            _ => None,
        }
    }

    #[must_use]
    pub const fn expects_json_stdout(self) -> bool {
        match self {
            Self::HookSpecificOutput
            | Self::ContinuePermission
            | Self::DecisionReason
            | Self::PermissionDecision
            | Self::CancelFlag => true,
        }
    }
}

impl BlockSignal {
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw {
            "exit-code" => Some(Self::ExitCode),
            "reply" => Some(Self::Reply),
            _ => None,
        }
    }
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
            agent_flag: AgentFlagMode::Append,
            fail_mode: String::new(),
            mdm_ids: MdmIds::default(),
        }
    }
}

impl AgentCatalogue {
    /// The catalogue built into this crate from `packs/catalogue/agents/*.yaml`.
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

    /// Builds the catalogue from `(file_stem, yaml_text)` pairs, checking each declared `id`.
    pub fn from_named_agent_yamls<'a>(
        entries: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, CodedError> {
        let mut agents = Vec::new();
        for (stem, raw) in entries {
            let manifest = Self::parse_agent_yaml(raw)?;
            if manifest.id != stem {
                return Err(cat_err(
                    "GRDR-AGENTS-0004",
                    format!(
                        "catalogue entry declares id `{}`, expected `{stem}`",
                        manifest.id
                    ),
                ));
            }
            agents.push(manifest);
        }
        Self::from_agents(agents)
    }

    /// This catalogue with `entry` added. An entry with an id already present replaces it only
    /// for [`CataloguePackKind::Catalogue`]; an organisation entry that reuses an id is refused.
    pub fn with_entry(
        &self,
        entry: AgentManifest,
        kind: CataloguePackKind,
    ) -> Result<Self, CodedError> {
        let taken = self.agents().iter().any(|agent| agent.id == entry.id);
        if taken && kind == CataloguePackKind::OrgCatalogue {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!(
                    "organisation entry `{}` reuses the id of a catalogue agent",
                    entry.id
                ),
            ));
        }
        let mut agents: Vec<AgentManifest> = self
            .agents()
            .iter()
            .filter(|agent| agent.id != entry.id)
            .cloned()
            .collect();
        agents.push(entry);
        Self::from_agents(agents)
    }

    fn from_agents(mut agents: Vec<AgentManifest>) -> Result<Self, CodedError> {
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
                if key == AUTO_DETECT_NAME {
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

    /// Parses one agent entry (`packs/catalogue/agents/<id>.yaml`).
    pub fn parse_agent_yaml(raw: &str) -> Result<AgentManifest, CodedError> {
        let root = parse_yaml(raw).map_err(|e| cat_err("GRDR-AGENTS-0004", e.to_string()))?;
        let map = root
            .as_map()
            .ok_or_else(|| cat_err("GRDR-AGENTS-0004", "catalogue entry must be a YAML map"))?;
        parse_agent_map(map)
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

/// Projects catalogue package/executable metadata into a canonical [`ProgramIdentity`].
#[must_use]
pub fn build_program_identity(manifest: &AgentManifest, exe_path: &str) -> ProgramIdentity {
    let pkg_name = manifest
        .routes
        .npm
        .first()
        .or_else(|| manifest.routes.pypi.first());
    let ecosystem = if !manifest.routes.npm.is_empty() {
        Some("npm".to_owned())
    } else if !manifest.routes.pypi.is_empty() {
        Some("pypi".to_owned())
    } else {
        None
    };
    ProgramIdentity::from_hints(&IdentityHints {
        ecosystem,
        package_name: pkg_name.cloned(),
        executable_path: exe_path.to_owned(),
        ..IdentityHints::default()
    })
}
