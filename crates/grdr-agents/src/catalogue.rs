// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Dynamic P14 agent catalogue and building-block manifest loader (`docs/design/05`, `docs/design/07`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use grdr_discover::yaml::parse_yaml;
use grdr_model::CodedError;
use grdr_ports::{LocalFsPort, RegularEntryKind};
use grdr_session_join::{
    AttributionScope, EvidenceGrade, HostAttributionPolicy, HostExclusivity, SharedHostBindingMode,
};

use crate::hook_dialects::{BlockSignal, HookResponseFormat};

pub use crate::blocks_catalogue::{
    BuildingBlockCatalogue, BuildingBlockManifest, EcosystemPackages,
};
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentArtifactRoutes {
    pub skills: Vec<String>,
    pub plugins: Vec<String>,
    pub rules: Vec<String>,
    pub commands: Vec<String>,
    pub subagents: Vec<String>,
    pub transcripts: Vec<String>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostPlatform {
    Linux,
    Macos,
    Windows,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedHostSurfaceSpec {
    pub surface: String,
    pub shared_host: String,
    pub exclusivity: HostExclusivity,
    pub min_attribution_grade: EvidenceGrade,
    pub attribution_scope: AttributionScope,
    pub scope_by_os: BTreeMap<HostPlatform, AttributionScope>,
    pub binding_mode: SharedHostBindingMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAttributionSpec {
    pub default_scope: AttributionScope,
    pub min_attribution_grade: EvidenceGrade,
    pub exec_tags: Vec<String>,
    pub hosts: Vec<SharedHostSurfaceSpec>,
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

impl HostPlatform {
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Linux
        }
    }

    #[must_use]
    pub const fn all() -> [Self; 3] {
        [Self::Linux, Self::Macos, Self::Windows]
    }

    #[must_use]
    pub fn parse_yaml_str(raw: &str) -> Option<Self> {
        match raw.trim() {
            "linux" => Some(Self::Linux),
            "macos" => Some(Self::Macos),
            "windows" => Some(Self::Windows),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Windows => "windows",
        }
    }
}

impl Default for AgentAttributionSpec {
    fn default() -> Self {
        Self {
            default_scope: AttributionScope::PerAction,
            min_attribution_grade: EvidenceGrade::Grade1,
            exec_tags: Vec::new(),
            hosts: Vec::new(),
        }
    }
}

impl SharedHostSurfaceSpec {
    #[must_use]
    pub fn scope_for(&self, platform: HostPlatform) -> AttributionScope {
        self.scope_by_os
            .get(&platform)
            .copied()
            .unwrap_or(self.attribution_scope)
    }
}

impl AgentManifest {
    #[must_use]
    pub fn shared_host_surface(&self, surface: &str) -> Option<&SharedHostSurfaceSpec> {
        self.attribution
            .hosts
            .iter()
            .find(|h| h.surface.eq_ignore_ascii_case(surface))
    }

    #[must_use]
    pub fn attribution_policy_for(
        &self,
        surface: &str,
        platform: HostPlatform,
    ) -> HostAttributionPolicy {
        if let Some(spec) = self.shared_host_surface(surface) {
            return HostAttributionPolicy {
                host_exclusivity: spec.exclusivity,
                attribution_scope: spec.scope_for(platform),
                min_attribution_grade: spec.min_attribution_grade,
                binding_mode: spec.binding_mode,
            };
        }
        let lower = surface.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "ide" | "ide-extension" | "desktop" | "multiplexer"
        ) {
            return HostAttributionPolicy::shared_host(
                AttributionScope::InstanceLevel,
                EvidenceGrade::Grade2,
                SharedHostBindingMode::StrictK5AndDirectChild,
            );
        }
        if self
            .surfaces
            .iter()
            .any(|s| s.eq_ignore_ascii_case(surface))
        {
            return HostAttributionPolicy {
                host_exclusivity: HostExclusivity::SessionExclusive,
                attribution_scope: self.attribution.default_scope,
                min_attribution_grade: self.attribution.min_attribution_grade,
                binding_mode: SharedHostBindingMode::StrictK5AndDirectChild,
            };
        }
        HostAttributionPolicy::default()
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
                    .map(move |host| (agent, host))
            })
            .collect()
    }
}
