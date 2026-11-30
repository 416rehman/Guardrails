// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Parent-chain walk shared by every `PeerReader`. An exited ancestor ends the walk, and the
//! chain records how it ended so the lineage rule can refuse a chain that never reached an OS
//! root.

use std::collections::BTreeSet;

use crate::{ParentChainNode, PeerError, PeerReader};

pub const MAX_PARENT_CHAIN_DEPTH: usize = 256;

/// How a parent-chain walk ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainEnd {
    /// The last node is an OS root: its parent pid is 0, or it is pid 1 naming itself.
    Root,
    /// The last node's parent has exited; its recorded pid is gone or now names a newer process.
    ParentExited { ppid: u32 },
    /// The walk stopped at `max_depth` before reaching a root.
    DepthLimit,
}

/// Ancestors of a process, the process itself first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentChain {
    pub nodes: Vec<ParentChainNode>,
    pub end: ChainEnd,
}

impl ParentChain {
    /// True when every ancestor up to an OS root was identified. `Root` is the only end the
    /// lineage rule trusts; the exhaustive match makes a new end decide its trust here.
    #[must_use]
    pub fn reaches_root(&self) -> bool {
        match self.end {
            ChainEnd::Root => true,
            ChainEnd::ParentExited { .. } | ChainEnd::DepthLimit => false,
        }
    }
}

pub fn collect_parent_chain(
    reader: &dyn PeerReader,
    pid: u32,
    max_depth: usize,
) -> Result<ParentChain, PeerError> {
    if max_depth == 0 || max_depth > MAX_PARENT_CHAIN_DEPTH {
        return Err(PeerError::Unverifiable(format!(
            "parent chain max_depth {max_depth} must be in 1..={MAX_PARENT_CHAIN_DEPTH}"
        )));
    }
    let mut nodes: Vec<ParentChainNode> = Vec::new();
    let mut seen_pids = BTreeSet::new();
    let mut current = pid;

    let end = 'walk: {
        for _ in 0..max_depth {
            if !seen_pids.insert(current) {
                return Err(PeerError::PidReuse);
            }
            let child_started_at = nodes.last().map(|child| child.started_at_ticks);
            let obs = match reader.read_peer(current) {
                Ok(obs) => obs,
                Err(PeerError::ProcessExited(_)) if child_started_at.is_some() => {
                    break 'walk ChainEnd::ParentExited { ppid: current };
                }
                Err(err) => return Err(err),
            };
            if child_started_at.is_some_and(|child_start| obs.started_at_ticks > child_start) {
                break 'walk ChainEnd::ParentExited { ppid: current };
            }
            let parent_pid = obs.parent_pid;
            nodes.push(ParentChainNode {
                pid: current,
                ppid: parent_pid,
                exe_path: obs.exe.and_then(|e| e.exe_path),
                started_at_ticks: obs.started_at_ticks,
            });
            if parent_pid == 0 || (parent_pid == current && current == 1) {
                break 'walk ChainEnd::Root;
            }
            if parent_pid == current {
                return Err(PeerError::PidReuse);
            }
            current = parent_pid;
        }
        ChainEnd::DepthLimit
    };
    Ok(ParentChain { nodes, end })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::*;
    use crate::{
        ExeIdentity, PathCheckOutcome, PeerCredentials, PeerObservation, ProcessHold, UnixPeerCreds,
    };

    struct MockProcChainReader {
        entries: BTreeMap<u32, PeerObservation>,
    }

    impl PeerReader for MockProcChainReader {
        fn read_peer(&self, pid: u32) -> Result<PeerObservation, PeerError> {
            self.entries
                .get(&pid)
                .cloned()
                .ok_or(PeerError::ProcessExited(pid))
        }

        fn read_exe_identity(&self, _pid: u32) -> Result<ExeIdentity, PeerError> {
            Err(PeerError::Unverifiable("unused".into()))
        }

        fn read_parent_chain(&self, pid: u32, max_depth: usize) -> Result<ParentChain, PeerError> {
            collect_parent_chain(self, pid, max_depth)
        }

        fn check_endpoint_path(
            &self,
            _socket_path: &Path,
            _expected_uid: u32,
            _trusted_groups: &[u32],
        ) -> PathCheckOutcome {
            PathCheckOutcome::NoPath
        }
    }

    fn obs(pid: u32, parent_pid: u32, started_at_ticks: u64) -> PeerObservation {
        PeerObservation {
            credentials: PeerCredentials::Linux(UnixPeerCreds {
                uid: 1000,
                gid: 1000,
                pid,
                pidfd_verified: true,
            }),
            hold: ProcessHold::Unheld,
            parent_pid,
            started_at_ticks,
            exe: None,
        }
    }

    fn reader(entries: &[(u32, u32, u64)]) -> MockProcChainReader {
        let entries = entries
            .iter()
            .map(|&(pid, parent_pid, started)| (pid, obs(pid, parent_pid, started)))
            .collect();
        MockProcChainReader { entries }
    }

    fn pids(chain: &ParentChain) -> Vec<u32> {
        chain.nodes.iter().map(|n| n.pid).collect()
    }

    #[test]
    fn walk_reaches_root_through_live_ancestors() {
        let r = reader(&[(300, 200, 900), (200, 1, 500), (1, 0, 1)]);
        let chain = collect_parent_chain(&r, 300, 8).unwrap();
        assert_eq!(pids(&chain), vec![300, 200, 1]);
        assert_eq!(chain.end, ChainEnd::Root);
        assert!(chain.reaches_root());
    }

    #[test]
    fn exited_ancestor_ends_the_walk_as_parent_exited() {
        let r = reader(&[(300, 200, 900), (200, 150, 500)]);
        let chain = collect_parent_chain(&r, 300, 8).unwrap();
        assert_eq!(pids(&chain), vec![300, 200]);
        assert_eq!(chain.end, ChainEnd::ParentExited { ppid: 150 });
        assert!(!chain.reaches_root());
    }

    #[test]
    fn ancestor_pid_reused_by_newer_process_ends_the_walk() {
        let r = reader(&[(200, 100, 500), (100, 0, 900)]);
        let chain = collect_parent_chain(&r, 200, 8).unwrap();
        assert_eq!(pids(&chain), vec![200]);
        assert_eq!(chain.end, ChainEnd::ParentExited { ppid: 100 });
    }

    #[test]
    fn exited_subject_and_bad_depth_stay_errors() {
        let r = reader(&[(200, 0, 500)]);
        assert_eq!(
            collect_parent_chain(&r, 404, 8),
            Err(PeerError::ProcessExited(404))
        );
        assert!(matches!(
            collect_parent_chain(&r, 200, 0),
            Err(PeerError::Unverifiable(_))
        ));
        assert!(matches!(
            collect_parent_chain(&r, 200, MAX_PARENT_CHAIN_DEPTH.saturating_add(1)),
            Err(PeerError::Unverifiable(_))
        ));
    }

    #[test]
    fn cycles_are_pid_reuse_and_depth_limit_is_recorded() {
        let self_parent = reader(&[(300, 300, 500)]);
        assert_eq!(
            collect_parent_chain(&self_parent, 300, 8),
            Err(PeerError::PidReuse)
        );
        let loop_pair = reader(&[(200, 100, 500), (100, 200, 500)]);
        assert_eq!(
            collect_parent_chain(&loop_pair, 200, 8),
            Err(PeerError::PidReuse)
        );
        let long = reader(&[(300, 200, 900), (200, 1, 500), (1, 0, 1)]);
        let chain = collect_parent_chain(&long, 300, 2).unwrap();
        assert_eq!(pids(&chain), vec![300, 200]);
        assert_eq!(chain.end, ChainEnd::DepthLimit);
    }
}
