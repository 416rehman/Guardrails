// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The one rule for "is an agent calling me": the parent chain is walked by
//! `grdr_peer_os::lineage`, the embedded catalogue names the agent executables and command-line
//! markers, and an unreadable parent or a chain that stops short of an OS root counts as untrusted.
//! The CLI, the tray and the desktop all ask [`caller_lineage_finding`]; the CLI also hands it the
//! programs that run scripts.

use std::time::Duration;

use grdr_peer_os::lineage::{
    AgentMarkers, CmdlineRead, LineageFinding, chain_indicates_agent_or_untrusted, walk_finding,
};
use grdr_peer_os::lineage_probe::cmdline_reader;
use grdr_peer_os::{MAX_PARENT_CHAIN_DEPTH, OsPeerReader, ParentChain, PeerReader, ProcessKey};

use crate::catalogue::AgentCatalogue;

/// True when `stem_lower` names an agent in the catalogue; true as well when the catalogue cannot
/// be read, so a broken catalogue never lets a caller through.
#[must_use]
pub fn is_agent_exe_stem_from_catalogue(stem_lower: &str) -> bool {
    let candidate = stem_lower.trim().to_ascii_lowercase();
    if candidate.is_empty() {
        return false;
    }
    let with_exe = format!("{candidate}.exe");
    let Ok(catalogue) = AgentCatalogue::embedded() else {
        return true;
    };
    catalogue.agents().iter().any(|agent| {
        agent.id.eq_ignore_ascii_case(&candidate)
            || agent
                .aliases
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&candidate))
            || agent
                .routes
                .binaries
                .iter()
                .chain(agent.routes.wsl_harnesses.iter())
                .any(|b| b.eq_ignore_ascii_case(&candidate))
            || agent
                .routes
                .windows_exes
                .iter()
                .any(|w| w.eq_ignore_ascii_case(&candidate) || w.eq_ignore_ascii_case(&with_exe))
    })
}

/// True when a process command line carries an agent marker of the catalogue.
#[must_use]
pub fn matches_agent_cmdline_from_catalogue(cmdline_lower: &str) -> bool {
    if cmdline_lower.trim().is_empty() {
        return false;
    }
    let Ok(catalogue) = AgentCatalogue::embedded() else {
        return true;
    };
    catalogue.agents().iter().any(|agent| {
        agent
            .routes
            .cmdline_markers
            .iter()
            .chain(agent.routes.npm.iter())
            .chain(agent.routes.pypi.iter())
            .filter(|m| m.trim().len() >= 3)
            .any(|marker| cmdline_lower.contains(&marker.trim().to_ascii_lowercase()))
    })
}

/// The catalogue's markers, for the lineage rule. The caller supplies the list of programs that
/// run a script; a caller with no such list matches executable names and command lines only.
pub struct EmbeddedCatalogueMarkers {
    is_interpreter: fn(&str) -> bool,
}

impl EmbeddedCatalogueMarkers {
    #[must_use]
    pub fn with_interpreters(is_interpreter: fn(&str) -> bool) -> Self {
        Self { is_interpreter }
    }
}

impl Default for EmbeddedCatalogueMarkers {
    fn default() -> Self {
        Self::with_interpreters(|_| false)
    }
}

impl AgentMarkers for EmbeddedCatalogueMarkers {
    fn is_agent_exe_stem(&self, stem_lower: &str) -> bool {
        is_agent_exe_stem_from_catalogue(stem_lower)
    }

    fn matches_agent_cmdline(&self, cmdline_lower: &str) -> bool {
        matches_agent_cmdline_from_catalogue(cmdline_lower)
    }

    fn is_script_interpreter(&self, stem_lower: &str) -> bool {
        (self.is_interpreter)(stem_lower)
    }
}

/// True when the chain is empty, holds an agent, has a parent that cannot be identified, or
/// stops short of an OS root.
#[must_use]
pub fn ancestor_chain_indicates_agent_or_untrusted(chain: &ParentChain) -> bool {
    chain_indicates_agent_or_untrusted(
        chain,
        &EmbeddedCatalogueMarkers::default(),
        grdr_peer_os::lineage::read_proc_cmdline_lower,
    )
}

/// True when an agent environment marker is set, or the parent chain indicates an agent. An
/// unreadable chain counts as an agent.
#[must_use]
pub fn caller_in_agent_lineage() -> bool {
    caller_lineage_finding(|_| false).is_some()
}

/// Why the caller is treated as an agent, or `None` when it is not. `is_interpreter` names the
/// programs that run a script, whose script name is then matched as an agent name too.
#[must_use]
pub fn caller_lineage_finding(is_interpreter: fn(&str) -> bool) -> Option<LineageFinding> {
    if agent_env_marker_set() {
        return Some(LineageFinding::AgentEnvironment);
    }
    let Ok(limits) = grdr_schema::limits::load_embedded_limits() else {
        return Some(LineageFinding::WalkStopped(
            "the embedded limits could not be read".to_owned(),
        ));
    };
    let deadline = Duration::from_millis(limits.cli.lineage_query_timeout_ms);
    let own = std::process::id();
    let walk = OsPeerReader.read_parent_chain(own, MAX_PARENT_CHAIN_DEPTH);
    let nodes: Vec<ProcessKey> = walk
        .as_ref()
        .map(|chain| {
            chain
                .nodes
                .iter()
                .filter(|node| node.pid != own)
                .map(|node| ProcessKey {
                    pid: node.pid,
                    started_at_ticks: node.started_at_ticks,
                })
                .collect()
        })
        .unwrap_or_default();
    walk_finding(
        walk,
        &EmbeddedCatalogueMarkers::with_interpreters(is_interpreter),
        without_own_arguments(own, cmdline_reader(&nodes, deadline)),
    )
}

fn agent_env_marker_set() -> bool {
    let Ok(catalogue) = AgentCatalogue::embedded() else {
        return true;
    };
    catalogue.agents().iter().any(|agent| {
        agent
            .routes
            .env_markers
            .iter()
            .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()))
    })
}

/// The caller's own arguments are what the person typed, so they say nothing about who started it
/// (`grdr install-hook --agent claude-code` names an agent as an argument). Its executable is
/// still checked; every ancestor is matched in full.
fn without_own_arguments(
    own: u32,
    mut inner: impl FnMut(u32) -> CmdlineRead,
) -> impl FnMut(u32) -> CmdlineRead {
    move |pid| {
        if pid == own {
            CmdlineRead::Unsupported
        } else {
            inner(pid)
        }
    }
}

#[cfg(test)]
mod tests {
    use grdr_peer_os::{ChainEnd, ParentChainNode, TrustBasis};

    use super::*;

    fn node(pid: u32, exe: Option<&str>) -> ParentChainNode {
        ParentChainNode {
            pid,
            ppid: 1,
            exe_path: exe.map(str::to_owned),
            started_at_ticks: 100,
            trust_basis: TrustBasis::Readable,
        }
    }

    fn with_basis(pid: u32, exe: Option<&str>, trust_basis: TrustBasis) -> ParentChainNode {
        ParentChainNode {
            trust_basis,
            ..node(pid, exe)
        }
    }

    fn ending(nodes: &[ParentChainNode], end: ChainEnd) -> ParentChain {
        ParentChain {
            nodes: nodes.to_vec(),
            end,
        }
    }

    fn rooted(nodes: &[ParentChainNode]) -> ParentChain {
        ending(nodes, ChainEnd::Root)
    }

    fn markers() -> EmbeddedCatalogueMarkers {
        EmbeddedCatalogueMarkers::default()
    }

    #[test]
    fn the_catalogue_names_agent_executables() {
        assert!(is_agent_exe_stem_from_catalogue("claude"));
        assert!(is_agent_exe_stem_from_catalogue("antigravity"));
        assert!(!is_agent_exe_stem_from_catalogue("powershell"));
    }

    #[test]
    fn an_empty_chain_or_an_unnamed_parent_is_untrusted() {
        assert!(ancestor_chain_indicates_agent_or_untrusted(&rooted(&[])));
        assert!(ancestor_chain_indicates_agent_or_untrusted(&rooted(&[
            node(9999, None)
        ])));
        assert!(ancestor_chain_indicates_agent_or_untrusted(&rooted(&[
            node(9999, Some("/usr/bin/bash (deleted)"))
        ])));
    }

    #[test]
    fn a_hosted_agent_is_found_by_its_command_line_and_an_unreadable_parent_is_untrusted() {
        let chain = rooted(&[node(4242, Some("/usr/bin/node"))]);
        assert!(chain_indicates_agent_or_untrusted(
            &chain,
            &markers(),
            |_| CmdlineRead::Text(
                "node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js".to_owned()
            )
        ));
        assert!(chain_indicates_agent_or_untrusted(
            &chain,
            &markers(),
            |_| CmdlineRead::Unreadable
        ));
        assert!(!chain_indicates_agent_or_untrusted(
            &rooted(&[node(4243, Some("/usr/bin/bash"))]),
            &markers(),
            |_| CmdlineRead::Text("bash -lc ls".to_owned())
        ));
    }

    #[test]
    fn the_callers_own_arguments_are_not_matched_but_its_ancestors_are() {
        let chain = rooted(&[
            node(10, Some("/usr/bin/grdr")),
            node(11, Some("/usr/bin/bash")),
        ]);
        let typed = |pid: u32| match pid {
            10 => CmdlineRead::Argv(vec![
                "grdr".into(),
                "install-hook".into(),
                "--agent".into(),
                "claude-code".into(),
                "--apply".into(),
            ]),
            _ => CmdlineRead::Argv(vec!["bash".into()]),
        };
        assert!(chain_indicates_agent_or_untrusted(
            &chain,
            &markers(),
            typed
        ));
        assert!(!chain_indicates_agent_or_untrusted(
            &chain,
            &markers(),
            without_own_arguments(10, typed)
        ));
        let hosted = |pid: u32| match pid {
            11 => CmdlineRead::Argv(vec!["node".into(), "claude-code/cli.js".into()]),
            _ => CmdlineRead::Argv(vec!["grdr".into()]),
        };
        assert!(chain_indicates_agent_or_untrusted(
            &chain,
            &markers(),
            without_own_arguments(10, hosted)
        ));
    }

    #[test]
    fn a_system_ancestor_passes_but_an_agent_above_it_does_not() {
        let system = with_basis(900, None, TrustBasis::HiddenByServiceOwner);
        let shell = node(4300, Some("/usr/bin/bash"));
        let shell_line = |_: u32| CmdlineRead::Argv(vec!["bash".into()]);
        assert!(!chain_indicates_agent_or_untrusted(
            &rooted(&[shell.clone(), system.clone()]),
            &markers(),
            shell_line
        ));
        let agent = node(800, Some("/opt/claude/claude"));
        assert!(chain_indicates_agent_or_untrusted(
            &rooted(&[shell.clone(), system, agent]),
            &markers(),
            shell_line
        ));
        let same_user = node(900, None);
        assert!(chain_indicates_agent_or_untrusted(
            &rooted(&[shell, same_user]),
            &markers(),
            shell_line
        ));
    }

    #[test]
    fn the_interpreter_list_the_caller_supplies_is_used() {
        let host = rooted(&[node(4242, Some("/usr/bin/node"))]);
        let script = |_: u32| CmdlineRead::Argv(vec!["node".into(), "/home/dev/bin/aider".into()]);
        assert!(!chain_indicates_agent_or_untrusted(
            &host,
            &markers(),
            script
        ));
        let with_node = EmbeddedCatalogueMarkers::with_interpreters(|stem| stem == "node");
        assert!(chain_indicates_agent_or_untrusted(
            &host, &with_node, script
        ));
    }

    #[test]
    fn a_chain_that_stops_short_of_an_os_root_is_untrusted() {
        let bash = [node(4243, Some("/usr/bin/bash"))];
        for end in [ChainEnd::ParentExited { ppid: 1200 }, ChainEnd::DepthLimit] {
            assert!(chain_indicates_agent_or_untrusted(
                &ending(&bash, end),
                &markers(),
                |_| CmdlineRead::Text("bash -lc ls".to_owned())
            ));
        }
    }
}
