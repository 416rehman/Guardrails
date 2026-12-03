// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Agent ancestry checks for authenticated local IPC peers.

use std::time::Duration;

use grdr_peer_os::lineage::{AgentMarkers, CmdlineRead, chain_indicates_agent_or_untrusted};
use grdr_peer_os::lineage_probe::cmdline_reader;
use grdr_peer_os::{
    MAX_PARENT_CHAIN_DEPTH, OsPeerReader, ParentChain, PeerError, PeerReader, ProcessKey,
};
use grdr_wire::limits::embedded_limits;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerLineageVerdict {
    Trusted,
    AgentOrUntrusted,
    PeerIdentityChanged,
}

struct CatalogueMarkers;

impl AgentMarkers for CatalogueMarkers {
    fn is_agent_exe_stem(&self, stem_lower: &str) -> bool {
        crate::catalogue_guard::is_agent_exe_stem(stem_lower)
    }

    fn matches_agent_cmdline(&self, cmdline_lower: &str) -> bool {
        crate::catalogue_guard::matches_agent_cmdline_lower(cmdline_lower)
    }

    fn is_script_interpreter(&self, stem_lower: &str) -> bool {
        crate::catalogue_guard::is_script_interpreter(stem_lower)
    }
}

pub(crate) fn caller_has_agent_ancestry(pid: Option<u32>) -> bool {
    let Some(pid) = pid else {
        return true;
    };
    let Some(deadline) = lineage_query_deadline() else {
        return true;
    };
    let walk = OsPeerReader.read_parent_chain(pid, MAX_PARENT_CHAIN_DEPTH);
    let keys = chain_process_keys(&walk);
    chain_read_indicates_agent(&walk, cmdline_reader(&keys, deadline))
}

pub(crate) fn verify_live_peer_lineage(
    pid: Option<u32>,
    expected_started_at_ticks: Option<u64>,
) -> PeerLineageVerdict {
    let Some(pid) = pid else {
        return PeerLineageVerdict::AgentOrUntrusted;
    };
    let Some(expected_start) = expected_started_at_ticks.filter(|&ticks| ticks != 0) else {
        return PeerLineageVerdict::PeerIdentityChanged;
    };
    let Some(deadline) = lineage_query_deadline() else {
        return PeerLineageVerdict::AgentOrUntrusted;
    };
    let walk = OsPeerReader.read_parent_chain(pid, MAX_PARENT_CHAIN_DEPTH);
    let keys = chain_process_keys(&walk);
    verify_peer_lineage_against_chain(pid, expected_start, &walk, cmdline_reader(&keys, deadline))
}

fn verify_peer_lineage_against_chain<F>(
    expected_pid: u32,
    expected_started_at_ticks: u64,
    read: &Result<ParentChain, PeerError>,
    read_cmdline: F,
) -> PeerLineageVerdict
where
    F: FnMut(u32) -> CmdlineRead,
{
    let Ok(chain) = read else {
        return PeerLineageVerdict::AgentOrUntrusted;
    };
    let Some(first) = chain.nodes.first() else {
        return PeerLineageVerdict::AgentOrUntrusted;
    };
    if expected_started_at_ticks == 0
        || first.pid != expected_pid
        || first.started_at_ticks != expected_started_at_ticks
    {
        return PeerLineageVerdict::PeerIdentityChanged;
    }
    if chain_indicates_agent_or_untrusted(chain, &CatalogueMarkers, read_cmdline) {
        PeerLineageVerdict::AgentOrUntrusted
    } else {
        PeerLineageVerdict::Trusted
    }
}

fn lineage_query_deadline() -> Option<Duration> {
    let limits = embedded_limits().ok()?;
    let bounded_ms = limits.lineage_query_timeout_ms.min(limits.read_timeout_ms);
    (bounded_ms > 0).then(|| Duration::from_millis(bounded_ms))
}

fn chain_process_keys(walk: &Result<ParentChain, PeerError>) -> Vec<ProcessKey> {
    walk.as_ref()
        .map(|chain| {
            chain
                .nodes
                .iter()
                .map(|node| ProcessKey {
                    pid: node.pid,
                    started_at_ticks: node.started_at_ticks,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn chain_read_indicates_agent<F>(read: &Result<ParentChain, PeerError>, read_cmdline: F) -> bool
where
    F: FnMut(u32) -> CmdlineRead,
{
    match read {
        Ok(chain) => chain_indicates_agent_or_untrusted(chain, &CatalogueMarkers, read_cmdline),
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_has_agent_ancestry_fails_closed_on_missing_or_unverifiable_pid() {
        assert!(caller_has_agent_ancestry(None));
        assert!(caller_has_agent_ancestry(Some(u32::MAX - 1)));
    }

    #[test]
    fn chains_that_stop_short_of_a_root_count_as_agent_ancestry() {
        use grdr_peer_os::{ChainEnd, ParentChainNode, TrustBasis};

        let nodes = vec![ParentChainNode {
            pid: 4242,
            ppid: 0,
            exe_path: Some("/usr/bin/bash".to_owned()),
            started_at_ticks: 100,
            trust_basis: TrustBasis::Readable,
        }];
        let ending = |end| {
            Ok(ParentChain {
                nodes: nodes.clone(),
                end,
            })
        };
        let bash = |_| CmdlineRead::Text("bash".to_owned());
        assert!(!chain_read_indicates_agent(&ending(ChainEnd::Root), bash));
        assert!(chain_read_indicates_agent(
            &ending(ChainEnd::ParentExited { ppid: 1200 }),
            bash
        ));
        assert!(chain_read_indicates_agent(
            &ending(ChainEnd::DepthLimit),
            bash
        ));
        assert!(chain_read_indicates_agent(
            &Err(PeerError::ProcessExited(4242)),
            bash
        ));
    }

    #[test]
    fn verify_peer_lineage_checks_interpreters_incomplete_chains_and_start_time_binding() {
        use grdr_peer_os::{ChainEnd, ParentChainNode, TrustBasis};

        assert!(crate::catalogue_guard::is_script_interpreter("python"));
        assert!(crate::catalogue_guard::is_script_interpreter("node"));
        assert!(!crate::catalogue_guard::is_script_interpreter("sshd"));

        let clean_nodes = vec![
            ParentChainNode {
                pid: 500,
                ppid: 400,
                started_at_ticks: 9_001,
                exe_path: Some("/usr/bin/my-sensor".into()),
                trust_basis: TrustBasis::Readable,
            },
            ParentChainNode {
                pid: 400,
                ppid: 0,
                started_at_ticks: 100,
                exe_path: Some("/usr/bin/python3.12".into()),
                trust_basis: TrustBasis::Readable,
            },
        ];
        let clean_chain = Ok(ParentChain {
            nodes: clean_nodes.clone(),
            end: ChainEnd::Root,
        });

        assert_eq!(
            verify_peer_lineage_against_chain(500, 9_001, &clean_chain, |pid| {
                if pid == 400 {
                    CmdlineRead::Text("python3.12 /opt/sensors/run.py".into())
                } else {
                    CmdlineRead::Text("/usr/bin/my-sensor".into())
                }
            }),
            PeerLineageVerdict::Trusted
        );

        assert_eq!(
            verify_peer_lineage_against_chain(500, 9_001, &clean_chain, |pid| {
                if pid == 400 {
                    CmdlineRead::Text("python3.12 -u /home/dev/.local/bin/aider".into())
                } else {
                    CmdlineRead::Text("/usr/bin/my-sensor".into())
                }
            }),
            PeerLineageVerdict::AgentOrUntrusted
        );

        assert_eq!(
            verify_peer_lineage_against_chain(500, 9_001, &clean_chain, |_| {
                CmdlineRead::Unreadable
            }),
            PeerLineageVerdict::AgentOrUntrusted
        );

        let exited_parent = Ok(ParentChain {
            nodes: clean_nodes.clone(),
            end: ChainEnd::ParentExited { ppid: 400 },
        });
        assert_eq!(
            verify_peer_lineage_against_chain(500, 9_001, &exited_parent, |_| {
                CmdlineRead::Text("/usr/bin/my-sensor".into())
            }),
            PeerLineageVerdict::AgentOrUntrusted
        );

        let depth_limited = Ok(ParentChain {
            nodes: clean_nodes,
            end: ChainEnd::DepthLimit,
        });
        assert_eq!(
            verify_peer_lineage_against_chain(500, 9_001, &depth_limited, |_| {
                CmdlineRead::Text("/usr/bin/my-sensor".into())
            }),
            PeerLineageVerdict::AgentOrUntrusted
        );
        assert_eq!(
            verify_peer_lineage_against_chain(
                500,
                9_001,
                &Err(PeerError::ProcessExited(500)),
                |_| { CmdlineRead::Text("/usr/bin/my-sensor".into()) }
            ),
            PeerLineageVerdict::AgentOrUntrusted
        );

        assert_eq!(
            verify_peer_lineage_against_chain(500, 9_999, &clean_chain, |_| {
                CmdlineRead::Text("/usr/bin/my-sensor".into())
            }),
            PeerLineageVerdict::PeerIdentityChanged
        );
        assert_eq!(
            verify_peer_lineage_against_chain(501, 9_001, &clean_chain, |_| {
                CmdlineRead::Text("/usr/bin/my-sensor".into())
            }),
            PeerLineageVerdict::PeerIdentityChanged
        );
    }
}
