// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! D-31 / 23-24 process parent-chain and command-line agent lineage verification (`H-1`).

use std::process::ExitCode;

use grdr_agents::AgentCatalogue;
use grdr_peer_os::lineage::{
    AgentMarkers, chain_indicates_agent_or_untrusted, read_proc_cmdline_lower,
};
use grdr_peer_os::{OsPeerReader, ParentChainNode, PeerReader};

const MAX_PARENT_CHAIN_DEPTH: usize = 256;

pub(crate) fn is_agent_exe_stem_from_catalogue(stem_lower: &str) -> bool {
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

pub(crate) fn matches_agent_cmdline_from_catalogue(cmdline_lower: &str) -> bool {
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

struct EmbeddedCatalogueMarkers;

impl AgentMarkers for EmbeddedCatalogueMarkers {
    fn is_agent_exe_stem(&self, stem_lower: &str) -> bool {
        is_agent_exe_stem_from_catalogue(stem_lower)
    }

    fn matches_agent_cmdline(&self, cmdline_lower: &str) -> bool {
        matches_agent_cmdline_from_catalogue(cmdline_lower)
    }
}

pub(crate) fn ancestor_chain_indicates_agent_or_untrusted(chain: &[ParentChainNode]) -> bool {
    chain_indicates_agent_or_untrusted(chain, &EmbeddedCatalogueMarkers, read_proc_cmdline_lower)
}

pub(crate) fn caller_in_agent_lineage() -> bool {
    let reader = OsPeerReader;
    match reader.read_parent_chain(std::process::id(), MAX_PARENT_CHAIN_DEPTH) {
        Ok(chain) => ancestor_chain_indicates_agent_or_untrusted(&chain),
        Err(_) => true,
    }
}

pub(crate) fn refuse_mutating_command_from_agent(command_label: &str) -> Option<ExitCode> {
    if caller_in_agent_lineage() {
        eprintln!("GRDR-CLI-0006: `{command_label}` refused from agent lineage (D-31 / 23-24).");
        return Some(ExitCode::from(4));
    }
    None
}

#[cfg(test)]
mod tests {
    use grdr_peer_os::lineage::CmdlineRead;

    use super::*;

    #[test]
    fn lineage_detects_exe_stems_and_hosted_agent_cmdlines() {
        assert!(is_agent_exe_stem_from_catalogue("claude"));
        assert!(is_agent_exe_stem_from_catalogue("antigravity"));
        assert!(!is_agent_exe_stem_from_catalogue("powershell"));

        assert!(ancestor_chain_indicates_agent_or_untrusted(&[]));
        assert!(ancestor_chain_indicates_agent_or_untrusted(&[
            ParentChainNode {
                pid: 9999,
                ppid: 1,
                exe_path: None,
                started_at_ticks: 0,
            }
        ]));
        assert!(ancestor_chain_indicates_agent_or_untrusted(&[
            ParentChainNode {
                pid: 9999,
                ppid: 1,
                exe_path: Some("/usr/bin/bash (deleted)".to_owned()),
                started_at_ticks: 0,
            }
        ]));

        let node_chain = vec![ParentChainNode {
            pid: 4242,
            ppid: 1,
            exe_path: Some("/usr/bin/node".to_owned()),
            started_at_ticks: 100,
        }];
        assert!(chain_indicates_agent_or_untrusted(
            &node_chain,
            &EmbeddedCatalogueMarkers,
            |_| {
                CmdlineRead::Text(
                    "node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js".to_owned(),
                )
            }
        ));
        assert!(chain_indicates_agent_or_untrusted(
            &node_chain,
            &EmbeddedCatalogueMarkers,
            |_| CmdlineRead::Unreadable
        ));
        assert!(!chain_indicates_agent_or_untrusted(
            &[ParentChainNode {
                pid: 4243,
                ppid: 1,
                exe_path: Some("/usr/bin/bash".to_owned()),
                started_at_ticks: 100,
            }],
            &EmbeddedCatalogueMarkers,
            |_| CmdlineRead::Text("bash -lc ls".to_owned())
        ));
    }
}
