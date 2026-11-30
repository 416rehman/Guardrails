// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! D-31 / 23-24 process parent-chain and command-line agent lineage verification (`H-1`).

use std::process::ExitCode;

use grdr_agents::AgentCatalogue;
use grdr_peer_os::lineage::{AgentMarkers, CmdlineRead, walk_finding};
use grdr_peer_os::lineage_probe::cmdline_reader;
use grdr_peer_os::{OsPeerReader, PeerReader, ProcessKey};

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

    fn is_script_interpreter(&self, stem_lower: &str) -> bool {
        crate::caller::is_script_interpreter(stem_lower)
    }
}

pub(crate) fn caller_in_agent_lineage() -> bool {
    let Ok(limits) = grdr_schema::limits::load_embedded_limits() else {
        return true;
    };
    let deadline = std::time::Duration::from_millis(limits.cli.lineage_query_timeout_ms);
    let walk = OsPeerReader.read_parent_chain(std::process::id(), MAX_PARENT_CHAIN_DEPTH);
    let own = std::process::id();
    let nodes: Vec<ProcessKey> = walk
        .as_ref()
        .map(|chain| {
            chain
                .iter()
                .filter(|node| node.pid != own)
                .map(|node| ProcessKey {
                    pid: node.pid,
                    started_at_ticks: node.started_at_ticks,
                })
                .collect()
        })
        .unwrap_or_default();
    let finding = walk_finding(
        walk,
        &EmbeddedCatalogueMarkers,
        without_own_arguments(own, cmdline_reader(&nodes, deadline)),
    );
    if let Some(reason) = &finding {
        eprintln!("GRDR-CLI-0006: caller treated as an agent: {reason}.");
    }
    finding.is_some()
}

/// The CLI's own arguments are what the person typed, so they say nothing about who started it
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

pub(crate) fn refuse_mutating_command_from_agent(command_label: &str) -> Option<ExitCode> {
    if caller_in_agent_lineage() {
        eprintln!("GRDR-CLI-0006: `{command_label}` refused from agent lineage (D-31 / 23-24).");
        return Some(
            crate::caller::Contract::load().map_or(ExitCode::FAILURE, |c| c.refused_exit()),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use grdr_peer_os::lineage::{chain_indicates_agent_or_untrusted, read_proc_cmdline_lower};
    use grdr_peer_os::{ParentChainNode, TrustBasis};

    use super::*;

    fn ancestor_chain_indicates_agent_or_untrusted(chain: &[ParentChainNode]) -> bool {
        chain_indicates_agent_or_untrusted(
            chain,
            &EmbeddedCatalogueMarkers,
            read_proc_cmdline_lower,
        )
    }

    #[test]
    fn the_cli_own_arguments_are_not_matched_but_its_ancestors_are() {
        let node = |pid: u32, exe: &str| ParentChainNode {
            pid,
            ppid: 1,
            exe_path: Some(exe.to_owned()),
            started_at_ticks: 100,
            trust_basis: TrustBasis::Readable,
        };
        let chain = [node(10, "/usr/bin/grdr"), node(11, "/usr/bin/bash")];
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
        // Matched in full, the argument names an agent.
        assert!(chain_indicates_agent_or_untrusted(
            &chain,
            &EmbeddedCatalogueMarkers,
            typed
        ));
        // With the CLI's own arguments left out, a person is not refused for typing it.
        assert!(!chain_indicates_agent_or_untrusted(
            &chain,
            &EmbeddedCatalogueMarkers,
            without_own_arguments(10, typed)
        ));
        // An ancestor with the same arguments is still an agent.
        let hosted = |pid: u32| match pid {
            11 => CmdlineRead::Argv(vec!["node".into(), "claude-code/cli.js".into()]),
            _ => CmdlineRead::Argv(vec!["grdr".into()]),
        };
        assert!(chain_indicates_agent_or_untrusted(
            &chain,
            &EmbeddedCatalogueMarkers,
            without_own_arguments(10, hosted)
        ));
    }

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
                trust_basis: TrustBasis::Readable,
            }
        ]));
        assert!(ancestor_chain_indicates_agent_or_untrusted(&[
            ParentChainNode {
                pid: 9999,
                ppid: 1,
                exe_path: Some("/usr/bin/bash (deleted)".to_owned()),
                started_at_ticks: 0,
                trust_basis: TrustBasis::Readable,
            }
        ]));

        let node_chain = vec![ParentChainNode {
            pid: 4242,
            ppid: 1,
            exe_path: Some("/usr/bin/node".to_owned()),
            started_at_ticks: 100,
            trust_basis: TrustBasis::Readable,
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
                trust_basis: TrustBasis::Readable,
            }],
            &EmbeddedCatalogueMarkers,
            |_| CmdlineRead::Text("bash -lc ls".to_owned())
        ));
    }

    #[test]
    fn a_system_started_install_passes_but_an_agent_above_the_system_ancestor_does_not() {
        let node = |pid: u32, exe: Option<&str>, trust_basis: TrustBasis| ParentChainNode {
            pid,
            ppid: 1,
            exe_path: exe.map(str::to_owned),
            started_at_ticks: 100,
            trust_basis,
        };
        let system = node(900, None, TrustBasis::HiddenByServiceOwner);
        let shell = node(4300, Some("/usr/bin/bash"), TrustBasis::Readable);
        let shell_line = |_: u32| CmdlineRead::Argv(vec!["bash".into()]);
        assert!(!chain_indicates_agent_or_untrusted(
            &[shell.clone(), system.clone()],
            &EmbeddedCatalogueMarkers,
            shell_line
        ));
        let agent = node(800, Some("/opt/claude/claude"), TrustBasis::Readable);
        assert!(chain_indicates_agent_or_untrusted(
            &[shell.clone(), system, agent],
            &EmbeddedCatalogueMarkers,
            shell_line
        ));
        let same_user = node(900, None, TrustBasis::Readable);
        assert!(chain_indicates_agent_or_untrusted(
            &[shell, same_user],
            &EmbeddedCatalogueMarkers,
            shell_line
        ));
    }
}
