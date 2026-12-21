// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Lists derived from the catalogue agent entries (`docs/design/05`, `P14`): the agent control
//! paths every Mode protects, the agent images the L0 SIEM exports match and the agent names
//! rules may scope to. `grdr-interface-gen` writes every derived file from these functions and
//! its `--check` mode fails when a checked-in copy differs, so no list is kept by hand.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use grdr_model::CodedError;

use crate::catalogue::{AgentCatalogue, AgentManifest};
use crate::catalogue_parse::cat_err;

/// Repository path of the generated agent control list.
pub const AGENT_CONTROL_LIST_PATH: &str = "packs/agents/lists/agent-control-files.yaml";
/// Repository path of the generated L0 agent image list.
pub const L0_AGENT_IMAGES_PATH: &str = "packs/lists/l0-agent-images.yaml";
/// The command that rewrites every derived file.
pub const REGENERATE_COMMAND: &str = "cargo run -p grdr-interface-gen";

const CODE_UNSAFE_PATH: &str = "GRDR-AGENTS-0009";
const GENERATED_HEADER: &str = "# Generated from packs/catalogue/agents/*.yaml by grdr-interface-gen. Do not edit: change the\n# agent entry and run `cargo run -p grdr-interface-gen`.\n";
/// SIEM exports match the parent image by suffix after a path separator, so a one- or two-letter
/// program name (`q`, `pi`) would still name unrelated programs.
const L0_MIN_IMAGE_LEN: usize = 3;
const PATH_PREFIXES: [&str; 7] = [
    "$WORKSPACE/",
    "$APPDATA/",
    "%ProgramData%/",
    "%ProgramFiles%/",
    "%APPDATA%/",
    "%USERPROFILE%/",
    "~/",
];
/// Folders many programs share. A control path naming only these would protect every file in
/// them, so the derivation refuses it.
const SHARED_FOLDERS: [&str; 14] = [
    ".cache",
    ".config",
    ".github",
    ".local",
    ".vscode",
    "AppData",
    "Application Support",
    "Code",
    "Documents",
    "Library",
    "Local",
    "Roaming",
    "etc",
    "share",
];
/// File names many programs use. A bare control name matches the last path segment anywhere, so
/// one of these would protect unrelated files.
const SHARED_FILE_NAMES: [&str; 8] = [
    "config.json",
    "config.toml",
    "config.yaml",
    "hooks.json",
    "mcp.json",
    "settings.json",
    "settings.local.json",
    "README.md",
];

/// An agent's control paths split by how they match: `paths` hold a `/` and match as a substring
/// of the event path (a folder ends in `/`); `names` are bare file names and match only as the
/// last segment of the event path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentControlPaths {
    pub paths: Vec<String>,
    pub names: Vec<String>,
}

impl AgentControlPaths {
    /// Every entry, paths first.
    pub fn all(&self) -> impl Iterator<Item = &String> {
        self.paths.iter().chain(&self.names)
    }
}

/// Every path an agent reads its instructions, settings, commands, subagents, plugins, MCP servers
/// or hooks from, normalised to the relative form the protected-path matcher compares: home,
/// workspace, `%ProgramData%` and `%ProgramFiles%` prefixes removed, folders ending in `/`.
pub fn agent_control_paths(catalogue: &AgentCatalogue) -> Result<AgentControlPaths, CodedError> {
    let mut paths = BTreeSet::new();
    let mut names = BTreeSet::new();
    for agent in catalogue.agents() {
        let dirs = agent
            .routes
            .state_dirs
            .iter()
            .map(|dir| format!("{}/", normalise(dir).trim_end_matches('/')));
        let admin = &agent.routes.admin_config_paths;
        let admin_siblings = admin
            .macos
            .iter()
            .chain(admin.linux.iter())
            .chain(admin.windows.iter())
            .filter_map(|path| drop_in_sibling(&normalise(path)));
        let files = declared_control_files(agent).map(|path| normalise(path));
        for entry in dirs.chain(files).chain(admin_siblings) {
            check_entry(&agent.id, &entry)?;
            if entry.contains('/') {
                paths.insert(entry);
            } else {
                names.insert(entry);
            }
        }
    }
    Ok(AgentControlPaths {
        paths: paths.into_iter().collect(),
        names: names.into_iter().collect(),
    })
}

/// The values `%grdr_agent_images%` expands to in the L0 SIEM exports: every catalogue program
/// name anchored on a path separator, `/name` for POSIX images and `\name.exe` for Windows, so a
/// suffix match names the program and never a longer name that ends the same way.
#[must_use]
pub fn l0_agent_images(catalogue: &AgentCatalogue) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for agent in catalogue.agents() {
        let posix = agent.routes.binaries.iter().map(|b| (b, '/'));
        let windows = agent.routes.windows_exes.iter().map(|e| (e, '\\'));
        for (name, sep) in posix.chain(windows) {
            let stem = name.strip_suffix(".exe").unwrap_or(name);
            if stem.len() < L0_MIN_IMAGE_LEN {
                continue;
            }
            let value = format!("{sep}{name}");
            if seen.insert(value.to_ascii_lowercase()) {
                out.push(value);
            }
        }
    }
    out.sort_by_key(|v| v.to_ascii_lowercase());
    out
}

/// Every transcript store path declared under `routes.artifacts.transcripts`, normalised
/// so `agent_store_contains` does not duplicate what the catalogue already declares.
pub fn agent_transcript_paths(catalogue: &AgentCatalogue) -> Result<Vec<String>, CodedError> {
    let mut paths = BTreeSet::new();
    for agent in catalogue.agents() {
        for raw in &agent.routes.artifacts.transcripts {
            let entry = normalise(raw);
            check_entry(&agent.id, &entry)?;
            paths.insert(entry);
        }
    }
    Ok(paths.into_iter().collect())
}

/// The content of `packs/agents/lists/agent-control-files.yaml`.
pub fn render_agent_control_list(catalogue: &AgentCatalogue) -> Result<String, CodedError> {
    let control = agent_control_paths(catalogue)?;
    let transcripts = agent_transcript_paths(catalogue)?;
    let mut out =
        format!("{GENERATED_HEADER}format: grdr.policy-lists.v1\npack_id: grdr.agents\nlists:\n");
    push_list(&mut out, "protected_control_paths", &control.paths);
    push_list(&mut out, "protected_control_names", &control.names);
    push_list(&mut out, "protected_transcript_paths", &transcripts);
    Ok(out)
}

/// The content of `packs/lists/l0-agent-images.yaml`.
#[must_use]
pub fn render_l0_agent_images(catalogue: &AgentCatalogue) -> String {
    let mut out =
        format!("{GENERATED_HEADER}format: grdr.l0-vars.v1\npack_id: grdr.lists.l0\nvars:\n");
    push_list(&mut out, "grdr_agent_images", &l0_agent_images(catalogue));
    out
}

fn declared_control_files(agent: &AgentManifest) -> impl Iterator<Item = &String> {
    let routes = &agent.routes;
    let admin = &routes.admin_config_paths;
    let artifacts = &routes.artifacts;
    routes
        .config_paths
        .iter()
        .chain(&routes.mcp_config_paths)
        .chain(
            [
                &artifacts.rules,
                &artifacts.skills,
                &artifacts.commands,
                &artifacts.subagents,
                &artifacts.plugins,
            ]
            .into_iter()
            .flatten()
            .map(|route| &route.path),
        )
        .chain(admin.macos.iter())
        .chain(admin.linux.iter())
        .chain(admin.windows.iter())
        .chain(std::iter::once(&agent.hook.config_rel).filter(|rel| !rel.is_empty()))
}

/// Refuses an entry that would protect far more than the agent's own files: empty or the root,
/// only shared folders, a shared bare file name, or text the list file could not hold verbatim.
fn check_entry(agent_id: &str, entry: &str) -> Result<(), CodedError> {
    let trimmed = entry.trim_end_matches('/');
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    let reason = if segments.is_empty() {
        Some("names the root or nothing")
    } else if segments
        .iter()
        .all(|s| SHARED_FOLDERS.iter().any(|f| f.eq_ignore_ascii_case(s)))
    {
        Some("names only folders other programs share")
    } else if !entry.contains('/')
        && SHARED_FILE_NAMES
            .iter()
            .any(|f| f.eq_ignore_ascii_case(entry))
    {
        Some("is a file name other programs use")
    } else if entry
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\\'))
    {
        Some("holds a quote, backslash or control character")
    } else {
        None
    };
    match reason {
        None => Ok(()),
        Some(why) => Err(cat_err(
            CODE_UNSAFE_PATH,
            format!("agent `{agent_id}` control path `{entry}` {why}"),
        )),
    }
}

fn drop_in_sibling(entry: &str) -> Option<String> {
    let (dir, file) = entry.rsplit_once('/')?;
    let (_, ext) = file.rsplit_once('.')?;
    let stem = dir.strip_suffix(".d")?;
    if stem.is_empty() || ext.is_empty() {
        return None;
    }
    Some(format!("{stem}.{ext}"))
}

fn normalise(raw: &str) -> String {
    let mut path = raw.trim().replace('\\', "/");
    while let Some(rest) = PATH_PREFIXES.iter().find_map(|prefix| {
        path.get(..prefix.len())
            .filter(|head| head.eq_ignore_ascii_case(prefix))
            .and_then(|_| path.get(prefix.len()..))
    }) {
        path = rest.to_owned();
    }
    path
}

/// Writes `items` as a block list of double-quoted scalars. Paths are checked to hold no quote,
/// backslash or control character, and image names hold only a leading `\`, which is escaped.
fn push_list(out: &mut String, name: &str, items: &[String]) {
    let _ = writeln!(out, "  {name}:");
    for item in items {
        let _ = writeln!(out, "    - \"{}\"", item.replace('\\', "\\\\"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_and_separators_are_normalised() {
        assert_eq!(normalise("$WORKSPACE/.mcp.json"), ".mcp.json");
        assert_eq!(
            normalise("$APPDATA/Code/User/mcp.json"),
            "Code/User/mcp.json"
        );
        assert_eq!(
            normalise(r"%ProgramData%\ClaudeCode\managed-settings.json"),
            "ClaudeCode/managed-settings.json"
        );
        assert_eq!(
            normalise("/etc/codex/requirements.toml"),
            "/etc/codex/requirements.toml"
        );
        assert_eq!(normalise("$workspace/AGENTS.md"), "AGENTS.md");
        assert_eq!(
            normalise(r"%programdata%\Acme\managed.json"),
            "Acme/managed.json"
        );
        assert_eq!(normalise("~/.cursor/mcp.json"), ".cursor/mcp.json");
        assert_eq!(
            normalise(r"%ProgramFiles%\ClaudeCode\managed-settings.d\50-grdr.json"),
            "ClaudeCode/managed-settings.d/50-grdr.json"
        );
        assert_eq!(
            drop_in_sibling("/etc/claude-code/managed-settings.d/50-grdr.json").as_deref(),
            Some("/etc/claude-code/managed-settings.json")
        );
        assert_eq!(drop_in_sibling("/etc/codex/requirements.toml"), None);
    }

    #[test]
    fn entries_that_would_protect_unrelated_files_are_refused() {
        for bad in [
            "/",
            "",
            "Code/",
            "code/",
            ".config/",
            "Library/Application Support/",
            "settings.json",
            "SETTINGS.JSON",
            "config.json",
            "CONFIG.JSON",
            "a\"b.json",
        ] {
            let err = check_entry("acme", bad).unwrap_err();
            assert_eq!(err.code, CODE_UNSAFE_PATH, "{bad}");
        }
        for good in [
            ".claude/",
            "Code/User/mcp.json",
            ".config/opencode/",
            "AGENTS.md",
            ".rules",
        ] {
            assert!(check_entry("acme", good).is_ok(), "{good}");
        }
    }
}
