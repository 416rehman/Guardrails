// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The one rule for "is an agent calling me": the parent chain is walked by
//! `grdr_peer_os::lineage::chain_indicates_agent_or_untrusted`, the embedded catalogue names the
//! agent executables and command-line markers, and an unreadable parent or a chain that stops
//! short of an OS root counts as untrusted. The CLI, the tray and the desktop all call
//! [`caller_in_agent_lineage`].

use grdr_peer_os::lineage::{
    AgentMarkers, chain_indicates_agent_or_untrusted, read_proc_cmdline_lower,
};
use grdr_peer_os::{MAX_PARENT_CHAIN_DEPTH, OsPeerReader, ParentChain, PeerReader};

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

/// The catalogue's markers, for `chain_indicates_agent_or_untrusted`.
pub struct EmbeddedCatalogueMarkers;

impl AgentMarkers for EmbeddedCatalogueMarkers {
    fn is_agent_exe_stem(&self, stem_lower: &str) -> bool {
        is_agent_exe_stem_from_catalogue(stem_lower)
    }

    fn matches_agent_cmdline(&self, cmdline_lower: &str) -> bool {
        matches_agent_cmdline_from_catalogue(cmdline_lower)
    }
}

/// True when the chain is empty, holds an agent, has a parent that cannot be identified, or
/// stops short of an OS root.
#[must_use]
pub fn ancestor_chain_indicates_agent_or_untrusted(chain: &ParentChain) -> bool {
    chain_indicates_agent_or_untrusted(chain, &EmbeddedCatalogueMarkers, read_proc_cmdline_lower)
}

/// True when an agent environment marker is set, or the parent chain indicates an agent. An
/// unreadable chain counts as an agent.
#[must_use]
pub fn caller_in_agent_lineage() -> bool {
    if agent_env_marker_set() {
        return true;
    }
    match OsPeerReader.read_parent_chain(std::process::id(), MAX_PARENT_CHAIN_DEPTH) {
        Ok(chain) => ancestor_chain_indicates_agent_or_untrusted(&chain),
        Err(_) => true,
    }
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

#[cfg(test)]
mod tests {
    use grdr_peer_os::lineage::CmdlineRead;
    use grdr_peer_os::{ChainEnd, ParentChainNode};

    use super::*;

    fn node(pid: u32, exe: Option<&str>) -> ParentChainNode {
        ParentChainNode {
            pid,
            ppid: 1,
            exe_path: exe.map(str::to_owned),
            started_at_ticks: 100,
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
            &EmbeddedCatalogueMarkers,
            |_| CmdlineRead::Text(
                "node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js".to_owned()
            )
        ));
        assert!(chain_indicates_agent_or_untrusted(
            &chain,
            &EmbeddedCatalogueMarkers,
            |_| CmdlineRead::Unreadable
        ));
        assert!(!chain_indicates_agent_or_untrusted(
            &rooted(&[node(4243, Some("/usr/bin/bash"))]),
            &EmbeddedCatalogueMarkers,
            |_| CmdlineRead::Text("bash -lc ls".to_owned())
        ));
    }

    #[test]
    fn a_chain_that_stops_short_of_an_os_root_is_untrusted() {
        let bash = [node(4243, Some("/usr/bin/bash"))];
        for end in [ChainEnd::ParentExited { ppid: 1200 }, ChainEnd::DepthLimit] {
            assert!(chain_indicates_agent_or_untrusted(
                &ending(&bash, end),
                &EmbeddedCatalogueMarkers,
                |_| CmdlineRead::Text("bash -lc ls".to_owned())
            ));
        }
    }
}
