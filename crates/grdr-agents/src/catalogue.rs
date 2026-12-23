// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Dynamic P14 agent catalogue types re-exported from `grdr-discover` plus `LocalFsPort` directory loader.

use std::path::Path;

use grdr_model::CodedError;
use grdr_ports::{LocalFsPort, RegularEntryKind};

pub use grdr_discover::catalogue::{
    AGENT_ENTRY_EXT, AdminConfigPaths, AgentArtifactRoutes, AgentAttributionSpec, AgentCatalogue,
    AgentFlagMode, AgentIcon, AgentManifest, AgentRoutes, AgentSupportTier, ArtifactRoute,
    ArtifactRouteMode, HookEntryStyle, HookFormat, HookInstallLayout, HookSpec, HostPlatform,
    MacosSandbox, ManagedArtifactRoutes, MdmIds, NativeSandbox, ObserveResponse, PluginLayoutSpec,
    SandboxDelegation, SharedHostSurfaceSpec, TimeoutUnit, embedded_hook_script,
};

pub use crate::blocks_catalogue::{
    BuildingBlockCatalogue, BuildingBlockManifest, EcosystemPackages,
};
pub(crate) use crate::catalogue_parse::{
    cat_err, opt_str, read_bounded_regular_yaml, req_str, str_list, validate_slug_id,
};

/// Loads and validates `dir/agents/*.yaml` through the sandboxed filesystem port.
pub fn load_agent_catalogue_from_dir(
    dir: &Path,
    fs: &dyn LocalFsPort,
) -> Result<AgentCatalogue, CodedError> {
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
            Some(ext) if ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml") => {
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
    let mut named_docs = Vec::with_capacity(entries.len());
    for path in entries {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                cat_err(
                    "GRDR-AGENTS-0004",
                    format!(
                        "catalogue entry {} has an invalid file name",
                        path.display()
                    ),
                )
            })?
            .to_owned();
        let raw = read_bounded_regular_yaml(&path, fs)?;
        named_docs.push((stem, raw));
    }
    AgentCatalogue::from_named_agent_yamls(named_docs.iter().map(|(s, r)| (s.as_str(), r.as_str())))
}
