// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Parent-chain walk shared by every `PeerReader`. An exited ancestor ends the walk, and the
//! chain records how it ended so the lineage rule can refuse a chain that never reached an OS
//! root.

use std::collections::BTreeSet;

use crate::{
    HiddenProcess, MacOsAuditToken, ParentChainNode, PeerCredentials, PeerError, PeerObservation,
    PeerReader, TrustBasis, UnixPeerCreds,
};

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

/// One step of the parent walk, however the reader came by it.
struct SeenProcess {
    parent_pid: u32,
    started_at_ticks: u64,
    exe_path: Option<String>,
    trust_basis: TrustBasis,
}

impl SeenProcess {
    /// A Windows observation says how it was established. On Unix, a process whose image cannot be
    /// read and whose owner is root is owned by a more privileged account: the caller is not root
    /// (else it could read it). Any other unreadable image stays `Readable` and unidentified, which
    /// the lineage rule distrusts.
    fn from_observation(obs: PeerObservation) -> Self {
        let exe_path = obs.exe.and_then(|e| e.exe_path);
        let trust_basis = match obs.credentials {
            PeerCredentials::Windows(win) => win.trust_basis,
            PeerCredentials::Linux(UnixPeerCreds { uid: 0, .. })
            | PeerCredentials::MacOs(MacOsAuditToken { uid: 0, .. })
                if exe_path.is_none() =>
            {
                TrustBasis::HiddenByServiceOwner
            }
            PeerCredentials::Linux(_) | PeerCredentials::MacOs(_) => TrustBasis::Readable,
        };
        Self {
            parent_pid: obs.parent_pid,
            started_at_ticks: obs.started_at_ticks,
            exe_path,
            trust_basis,
        }
    }

    fn from_hidden(hidden: HiddenProcess) -> Self {
        Self {
            parent_pid: hidden.parent_pid,
            started_at_ticks: hidden.started_at_ticks,
            exe_path: hidden.exe_path,
            trust_basis: TrustBasis::HiddenByServiceOwner,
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
            let seen = match reader.read_peer(current) {
                Ok(obs) => SeenProcess::from_observation(obs),
                Err(PeerError::HiddenByPrivilegedOwner(hidden)) => SeenProcess::from_hidden(hidden),
                Err(PeerError::ProcessExited(_)) if child_started_at.is_some() => {
                    break 'walk ChainEnd::ParentExited { ppid: current };
                }
                Err(err) => return Err(err),
            };
            if child_started_at.is_some_and(|child_start| seen.started_at_ticks > child_start) {
                break 'walk ChainEnd::ParentExited { ppid: current };
            }
            let parent_pid = seen.parent_pid;
            nodes.push(ParentChainNode {
                pid: current,
                ppid: parent_pid,
                exe_path: seen.exe_path,
                started_at_ticks: seen.started_at_ticks,
                trust_basis: seen.trust_basis,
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
    use crate::{ExeIdentity, PathCheckOutcome, ProcessHold, WindowsPipePeer};

    struct MockProcChainReader {
        entries: BTreeMap<u32, PeerObservation>,
        hidden: BTreeMap<u32, HiddenProcess>,
    }

    impl PeerReader for MockProcChainReader {
        fn read_peer(&self, pid: u32) -> Result<PeerObservation, PeerError> {
            if let Some(hidden) = self.hidden.get(&pid) {
                return Err(PeerError::HiddenByPrivilegedOwner(hidden.clone()));
            }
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
        MockProcChainReader {
            entries,
            hidden: BTreeMap::new(),
        }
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

    fn unix_observation(
        pid: u32,
        uid: u32,
        parent_pid: u32,
        started_at_ticks: u64,
        exe: Option<&str>,
    ) -> PeerObservation {
        PeerObservation {
            credentials: PeerCredentials::Linux(UnixPeerCreds {
                uid,
                gid: uid,
                pid,
                pidfd_verified: false,
            }),
            hold: ProcessHold::Unheld,
            parent_pid,
            started_at_ticks,
            exe: Some(ExeIdentity {
                exe_path: exe.map(str::to_owned),
                signer_team_id: None,
                signing_id: None,
            }),
        }
    }

    fn windows_observation(
        pid: u32,
        parent_pid: u32,
        started_at_ticks: u64,
        exe: &str,
        trust_basis: TrustBasis,
    ) -> PeerObservation {
        PeerObservation {
            credentials: PeerCredentials::Windows(WindowsPipePeer {
                client_pid: pid,
                pipe_owner_sid: String::new(),
                expected_service_sid: None,
                pipe_server_pid: None,
                scm_pid_sample_1: None,
                scm_pid_sample_2: None,
                message_identity_sid: None,
                integrity_rid: None,
                open_as_self_verified: false,
                trust_basis,
                process_created_ns: 0,
                connected_at_ns: 0,
            }),
            hold: ProcessHold::Unheld,
            parent_pid,
            started_at_ticks,
            exe: Some(ExeIdentity {
                exe_path: Some(exe.to_owned()),
                signer_team_id: None,
                signing_id: None,
            }),
        }
    }

    fn reader_with(
        entries: Vec<(u32, PeerObservation)>,
        hidden: Vec<(u32, HiddenProcess)>,
    ) -> MockProcChainReader {
        MockProcChainReader {
            entries: entries.into_iter().collect(),
            hidden: hidden.into_iter().collect(),
        }
    }

    fn bases(chain: &ParentChain) -> Vec<TrustBasis> {
        chain.nodes.iter().map(|n| n.trust_basis).collect()
    }

    #[test]
    fn an_unreadable_image_owned_by_root_is_hidden_by_a_service_owner() {
        let r = reader_with(
            vec![
                (
                    30,
                    unix_observation(30, 1000, 20, 300, Some("/usr/bin/bash")),
                ),
                (20, unix_observation(20, 0, 1, 200, None)),
                (1, unix_observation(1, 0, 0, 100, None)),
            ],
            Vec::new(),
        );
        let chain = collect_parent_chain(&r, 30, 8).expect("complete walk");
        assert_eq!(chain.end, ChainEnd::Root);
        assert_eq!(
            bases(&chain),
            vec![
                TrustBasis::Readable,
                TrustBasis::HiddenByServiceOwner,
                TrustBasis::HiddenByServiceOwner
            ]
        );
    }

    #[test]
    fn an_unreadable_image_owned_by_another_user_stays_readable_and_unidentified() {
        let r = reader_with(
            vec![
                (
                    30,
                    unix_observation(30, 1000, 20, 300, Some("/usr/bin/bash")),
                ),
                (20, unix_observation(20, 1001, 1, 200, None)),
                (1, unix_observation(1, 0, 0, 100, None)),
            ],
            Vec::new(),
        );
        let chain = collect_parent_chain(&r, 30, 8).expect("complete walk");
        assert_eq!(chain.nodes[1].trust_basis, TrustBasis::Readable);
        assert_eq!(chain.nodes[1].exe_path, None);
    }

    #[test]
    fn the_walk_goes_on_past_a_hidden_process_and_still_checks_its_start_time() {
        let hidden = |parent_pid, started_at_ticks| HiddenProcess {
            parent_pid,
            started_at_ticks,
            exe_path: None,
        };
        let tree = |hidden_started: u64| {
            reader_with(
                vec![
                    (
                        30,
                        unix_observation(30, 1000, 20, 300, Some("/usr/bin/bash")),
                    ),
                    (10, unix_observation(10, 1000, 0, 100, Some("/usr/bin/zsh"))),
                ],
                vec![(20, hidden(10, hidden_started))],
            )
        };
        let chain = collect_parent_chain(&tree(200), 30, 8).expect("walk past the hidden node");
        assert_eq!(pids(&chain), vec![30, 20, 10]);
        assert_eq!(chain.end, ChainEnd::Root);
        assert_eq!(chain.nodes[1].trust_basis, TrustBasis::HiddenByServiceOwner);
        let reused = collect_parent_chain(&tree(900), 30, 8).expect("walk");
        assert_eq!(reused.end, ChainEnd::ParentExited { ppid: 20 });
    }

    #[test]
    fn a_hidden_process_whose_parent_has_exited_does_not_end_the_walk_at_a_root() {
        let hidden = HiddenProcess {
            parent_pid: 10,
            started_at_ticks: 200,
            exe_path: None,
        };
        let r = reader_with(
            vec![(
                30,
                unix_observation(30, 1000, 20, 300, Some("/usr/bin/bash")),
            )],
            vec![(20, hidden)],
        );
        let chain = collect_parent_chain(&r, 30, 8).expect("walk");
        assert_eq!(chain.end, ChainEnd::ParentExited { ppid: 10 });
        assert!(!chain.reaches_root());
    }

    #[test]
    fn a_windows_observation_carries_how_it_was_established_into_the_walk() {
        let r = reader_with(
            vec![
                (
                    30,
                    windows_observation(30, 20, 300, r"C:\app\tool.exe", TrustBasis::Readable),
                ),
                (
                    20,
                    windows_observation(
                        20,
                        0,
                        200,
                        r"C:\Windows\System32\svchost.exe",
                        TrustBasis::VerifiedSystemProcess,
                    ),
                ),
            ],
            Vec::new(),
        );
        let chain = collect_parent_chain(&r, 30, 8).expect("complete walk");
        assert_eq!(
            bases(&chain),
            vec![TrustBasis::Readable, TrustBasis::VerifiedSystemProcess]
        );
    }

    #[test]
    fn an_ordinary_windows_process_with_an_unreadable_token_is_not_taken_for_a_system_process() {
        let r = reader_with(
            vec![(
                30,
                windows_observation(30, 0, 300, r"C:\app\tool.exe", TrustBasis::Readable),
            )],
            Vec::new(),
        );
        let chain = collect_parent_chain(&r, 30, 8).expect("walk");
        assert_eq!(bases(&chain), vec![TrustBasis::Readable]);
    }
}
