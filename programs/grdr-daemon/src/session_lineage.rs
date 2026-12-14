// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Process-tree session attribution, OS peer lineage checks, and `Decide` control-point scoping.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use grdr_crypto::sha256_hex;
use grdr_model::InstallProfile;
use grdr_model::session_join::{
    CorrelationKeyKind, HostSharingMode, JoinCandidate, JoinConsumptionState, JoinContext,
    JoinResult, K4MatchStrength, ProcessRoleHint, ProvenanceKind, resolve_correlation_join,
};
use grdr_os_clock::{Clock, SystemClock};
use grdr_peer_os::decision::ProcessKey;
use grdr_peer_os::lineage_probe::cmdline_reader;
use grdr_wire::messages::{DecideRequestFrame, WireControlPoint};
use jiff::Timestamp;

use crate::catalogue_guard::{CatalogueAgentSpec, is_script_interpreter, match_agent_spec};
use crate::runtime_loops::discover_trusted_worker_for_dirs;
pub(crate) use crate::session_claims::ProcessSessionTracker;
use crate::session_claims::check_claims_and_record;
use crate::state::{CallerPrincipal, DaemonData};
use crate::types::{Containment, DecisionOrigin};

const MAX_PARENT_CHAIN_DEPTH: usize = 32;

static BOOT_ID_CACHE: OnceLock<String> = OnceLock::new();

#[derive(Debug, Clone)]
pub(crate) struct ResolvedCallerSession {
    pub session_id: String,
    pub root_session_id: String,
    pub parent_session_id: Option<String>,
    pub claimed_session_id: Option<String>,
    pub peer_boot_id: String,
    pub caller_principal: String,
    pub claim_mismatch: bool,
}

#[derive(Debug, Clone)]
struct ObservedAgentAnchor {
    pid: u32,
    started_at_ticks: u64,
    agent_id: String,
    spec: &'static CatalogueAgentSpec,
}

trait CmdlineExt {
    fn to_lowercase_opt(self) -> Option<String>;
}

impl CmdlineExt for grdr_peer_os::lineage::CmdlineRead {
    fn to_lowercase_opt(self) -> Option<String> {
        match self {
            grdr_peer_os::lineage::CmdlineRead::Text(s) => Some(s.to_ascii_lowercase()),
            grdr_peer_os::lineage::CmdlineRead::Argv(args) => {
                Some(args.join(" ").to_ascii_lowercase())
            }
            grdr_peer_os::lineage::CmdlineRead::Unsupported
            | grdr_peer_os::lineage::CmdlineRead::Unreadable => None,
        }
    }
}

/// Returns a deterministic boot identifier that stays stable for this OS boot across daemon restarts.
pub(crate) fn current_boot_id() -> &'static str {
    BOOT_ID_CACHE
        .get_or_init(|| {
            #[cfg(target_os = "linux")]
            if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
                let trimmed = raw.trim();
                if !trimmed.is_empty() && trimmed.len() <= 96 {
                    return trimmed.to_owned();
                }
            }
            let boot_ms = boot_epoch_ms_from_clock(&SystemClock::new());
            boot_id_from_epoch_ms(boot_ms)
        })
        .as_str()
}

fn boot_epoch_ms_from_clock(clock: &SystemClock) -> i128 {
    let now_ms = clock
        .now_wall()
        .ok()
        .and_then(|t| t.as_nanosecond().checked_div(1_000_000))
        .unwrap_or(0);
    let up_ms = clock
        .boot_uptime()
        .ok()
        .and_then(|d| i128::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    now_ms.saturating_sub(up_ms)
}

fn boot_id_from_epoch_ms(boot_ms: i128) -> String {
    // Round (wall - uptime) to a 60s epoch bucket so sub-second timer skew does not flip boot IDs.
    let boot_s = boot_ms
        .saturating_add(30_000)
        .checked_div(60_000)
        .unwrap_or(0)
        .saturating_mul(60);
    format!("boot-{boot_s}")
}

/// Constrains `Decide` callers to `Hook`/`PostHook` unless kernel-verified as the matching Guardrails sibling.
pub(crate) fn validate_decide_control_point(
    guard: &DaemonData,
    req: &DecideRequestFrame,
    caller: &CallerPrincipal,
) -> Result<(), String> {
    let cp = WireControlPoint::from_wire_i32(req.control_point);
    let sibling_candidates: &[&str] = match cp {
        Some(WireControlPoint::Hook | WireControlPoint::PostHook | WireControlPoint::Connector) => {
            return Ok(());
        }
        Some(WireControlPoint::Sensor | WireControlPoint::Unspecified) | None => {
            return Err(
                "GRDR-DAEM-0004: sensor or unspecified decisions require the dedicated sensor path"
                    .into(),
            );
        }
        Some(WireControlPoint::McpBroker) => {
            if !crate::decision_outcome::proxy_payload_is_mediated(DecisionOrigin::Interactive, req)
            {
                return Ok(());
            }
            &["grdr-mcp"]
        }
        Some(WireControlPoint::Gateway) => {
            if !crate::decision_outcome::proxy_payload_is_mediated(DecisionOrigin::Interactive, req)
            {
                return Ok(());
            }
            &["grdr-acp"]
        }
        Some(WireControlPoint::Proxy) => &["grdr-proxy"],
        Some(WireControlPoint::Sandbox) => &["grdr-run"],
        Some(WireControlPoint::Browser) => &["grdr-browser", "grdr"],
    };

    if caller.containment != Containment::Standard {
        return Err(
            "GRDR-DAEM-0004: non-hook control points are restricted to uncontained sibling components"
                .into(),
        );
    }
    let Some(key) = caller
        .peer_hold
        .as_ref()
        .map(|h| h.process_key())
        .or(caller.process_key)
    else {
        return Err(
            "GRDR-DAEM-0004: non-hook control points require verified peer process identity".into(),
        );
    };
    let Ok(identity) = guard.peer_reader.read_exe_identity(key.pid) else {
        return Err(
            "GRDR-DAEM-0004: unable to verify calling executable for requested control point"
                .into(),
        );
    };
    let Some(raw_exe) = identity.exe_path.as_deref() else {
        return Err("GRDR-DAEM-0004: missing executable path for non-hook control point".into());
    };
    let canon_peer =
        std::fs::canonicalize(Path::new(raw_exe)).unwrap_or_else(|_| PathBuf::from(raw_exe));
    let protected = guard.install_profile == InstallProfile::Protected;
    let trusted_match = sibling_candidates.iter().any(|stem| {
        discover_trusted_worker_for_dirs(
            stem,
            protected,
            Some(&guard.data_dir),
            Some(&guard.state_dir),
        )
        .ok()
        .and_then(|sib| std::fs::canonicalize(sib).ok())
        .is_some_and(|canon_sib| canon_sib == canon_peer)
    });
    if !trusted_match {
        return Err(
            "GRDR-DAEM-0004: non-hook control point restricted to verified sibling component"
                .into(),
        );
    }
    Ok(())
}

/// Resolves calling process tree to canonical root/child session IDs using OS peer credentials and `join.rs`.
pub(crate) fn resolve_caller_session(
    guard: &mut DaemonData,
    req: &DecideRequestFrame,
    caller: &CallerPrincipal,
    origin: DecisionOrigin,
    now: Timestamp,
) -> ResolvedCallerSession {
    let raw_claim = req.session_id.trim();
    let caller_principal = caller.scope_key();
    let peer_boot_id = current_boot_id().to_owned();

    if origin != DecisionOrigin::Interactive {
        let claimed = raw_claim
            .split_once(':')
            .and_then(|(_, rest)| rest.split_once(':').map(|(_, c)| c))
            .unwrap_or(raw_claim);
        let claimed_session_id = (!claimed.is_empty()).then(|| claimed.to_owned());
        let session_id = raw_claim.to_owned();
        return ResolvedCallerSession {
            session_id: session_id.clone(),
            root_session_id: session_id,
            parent_session_id: None,
            claimed_session_id,
            peer_boot_id,
            caller_principal,
            claim_mismatch: false,
        };
    }

    let claimed_session_id = (!raw_claim.is_empty()).then(|| raw_claim.to_owned());
    let verified_key = caller
        .peer_hold
        .as_ref()
        .map(|h| h.process_key())
        .or(caller.process_key);
    let (anchor_key, root_anchor, leaf_anchor) = match verified_key {
        Some(key) => inspect_process_tree(guard, key),
        None => {
            let sid = if let Some(ref claimed) = claimed_session_id {
                claimed.clone()
            } else {
                synthetic_obs_id(&peer_boot_id, 0, 0, &caller_principal)
            };
            let root_id = if claimed_session_id.is_some() {
                synthetic_obs_id(&peer_boot_id, 0, 0, &format!("{caller_principal}:{sid}"))
            } else {
                sid.clone()
            };
            return check_claims_and_record(
                guard,
                req,
                caller,
                None,
                sid,
                root_id,
                None,
                claimed_session_id,
                peer_boot_id,
                caller_principal,
                None,
                now,
            );
        }
    };

    let ((derived_root_id, derived_leaf_id, parent_session_id, anchor_lookup_key), observed_spec) =
        match (root_anchor, leaf_anchor) {
            (Some(root_ag), Some(leaf_ag)) => {
                let root_sid = synthetic_obs_id(
                    &peer_boot_id,
                    root_ag.pid,
                    root_ag.started_at_ticks,
                    &root_ag.agent_id,
                );
                let leaf_sid = if root_ag.pid == leaf_ag.pid
                    && root_ag.started_at_ticks == leaf_ag.started_at_ticks
                {
                    root_sid.clone()
                } else {
                    synthetic_obs_id(
                        &peer_boot_id,
                        leaf_ag.pid,
                        leaf_ag.started_at_ticks,
                        &leaf_ag.agent_id,
                    )
                };
                let parent_sid = (leaf_sid != root_sid).then(|| root_sid.clone());
                let spec_ref = leaf_ag.spec;
                (
                    (
                        root_sid,
                        leaf_sid,
                        parent_sid,
                        (leaf_ag.pid, leaf_ag.started_at_ticks, peer_boot_id.clone()),
                    ),
                    Some(spec_ref),
                )
            }
            _ => {
                let sid = synthetic_obs_id(
                    &peer_boot_id,
                    anchor_key.pid,
                    anchor_key.started_at_ticks,
                    &caller_principal,
                );
                (
                    (
                        sid.clone(),
                        sid,
                        None,
                        (
                            anchor_key.pid,
                            anchor_key.started_at_ticks,
                            peer_boot_id.clone(),
                        ),
                    ),
                    None,
                )
            }
        };

    let (resolved_session, resolved_root, resolved_parent) = join_with_correlation(
        &guard.process_sessions,
        &anchor_lookup_key,
        &derived_leaf_id,
        &derived_root_id,
        parent_session_id,
        claimed_session_id.as_deref(),
        &peer_boot_id,
        &caller_principal,
        anchor_key,
    );

    check_claims_and_record(
        guard,
        req,
        caller,
        Some(anchor_lookup_key),
        resolved_session,
        resolved_root,
        resolved_parent,
        claimed_session_id,
        peer_boot_id,
        caller_principal,
        observed_spec.map(|s| (s.id.clone(), s)),
        now,
    )
}

fn inspect_process_tree(
    guard: &DaemonData,
    key: ProcessKey,
) -> (
    ProcessKey,
    Option<ObservedAgentAnchor>,
    Option<ObservedAgentAnchor>,
) {
    let Ok(chain) = guard
        .peer_reader
        .read_parent_chain(key.pid, MAX_PARENT_CHAIN_DEPTH)
    else {
        return (key, None, None);
    };
    if chain.nodes.is_empty() {
        return (key, None, None);
    }

    let limit_keys: Vec<ProcessKey> = chain
        .nodes
        .iter()
        .map(|n| ProcessKey {
            pid: n.pid,
            started_at_ticks: n.started_at_ticks,
        })
        .collect();
    let deadline = grdr_wire::limits::embedded_limits()
        .ok()
        .map(|l| std::time::Duration::from_millis(l.lineage_query_timeout_ms))
        .unwrap_or_else(|| std::time::Duration::from_millis(250));
    let mut read_cmd = cmdline_reader(&limit_keys, deadline);

    let mut agents = Vec::new();
    for node in chain.nodes.iter().rev() {
        let stem = node
            .exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_stem().and_then(|s| s.to_str()))
            .unwrap_or("")
            .to_ascii_lowercase();
        let cmdline = if is_script_interpreter(&stem) || match_agent_spec(&stem, None).is_none() {
            read_cmd(node.pid).to_lowercase_opt()
        } else {
            None
        };
        if let Some(spec) = match_agent_spec(&stem, cmdline.as_deref()) {
            agents.push(ObservedAgentAnchor {
                pid: node.pid,
                started_at_ticks: node.started_at_ticks,
                agent_id: spec.id.clone(),
                spec,
            });
        }
    }

    let caller_stem = chain
        .nodes
        .first()
        .and_then(|n| n.exe_path.as_deref())
        .and_then(|p| Path::new(p).file_stem().and_then(|s| s.to_str()))
        .unwrap_or("")
        .to_ascii_lowercase();
    let fallback_anchor = if caller_stem == "grdr-hook"
        && let Some(parent) = chain.nodes.get(1)
    {
        ProcessKey {
            pid: parent.pid,
            started_at_ticks: parent.started_at_ticks,
        }
    } else if let Some(leaf) = chain.nodes.first() {
        ProcessKey {
            pid: leaf.pid,
            started_at_ticks: leaf.started_at_ticks.max(key.started_at_ticks),
        }
    } else {
        key
    };

    let root = agents.first().cloned();
    let leaf = agents.last().cloned();
    (fallback_anchor, root, leaf)
}

#[allow(clippy::too_many_arguments)]
fn join_with_correlation(
    tracker: &ProcessSessionTracker,
    lookup_key: &(u32, u64, String),
    derived_leaf: &str,
    derived_root: &str,
    derived_parent: Option<String>,
    claimed: Option<&str>,
    boot_id: &str,
    owner_scope: &str,
    anchor_key: ProcessKey,
) -> (String, String, Option<String>) {
    let tracked = tracker.by_process.get(lookup_key);
    let k4_sid = tracked.map_or(derived_leaf, |e| e.session_id.as_str());
    let k4_strength = if anchor_key.started_at_ticks > 0 {
        K4MatchStrength::ExactPidStartTime
    } else {
        K4MatchStrength::PatternOnly
    };
    let mut candidates = vec![JoinCandidate {
        session_id: k4_sid.to_owned(),
        boot_id: boot_id.to_owned(),
        key_kind: CorrelationKeyKind::K4ProcessLineage,
        k4_strength,
        consumption: JoinConsumptionState::Unconsumed,
        start_delta_ms: 0,
        user_id: owner_scope.to_owned(),
    }];
    if let Some(claim) = claimed {
        let consumed = tracker.claimed_to_session.get(claim).is_some_and(|b| {
            b.owner_scope != owner_scope
                || (b.session_id != k4_sid && b.root_session_id != derived_root)
        });
        candidates.push(JoinCandidate {
            session_id: claim.to_owned(),
            boot_id: boot_id.to_owned(),
            key_kind: CorrelationKeyKind::K3HookMetadata,
            k4_strength: K4MatchStrength::PatternOnly,
            consumption: if consumed {
                JoinConsumptionState::ConsumedByOtherRoot
            } else {
                JoinConsumptionState::Unconsumed
            },
            start_delta_ms: 1,
            user_id: owner_scope.to_owned(),
        });
    }
    let ctx = JoinContext {
        process_boot_id: boot_id.to_owned(),
        actor_user_id: owner_scope.to_owned(),
        provenance: ProvenanceKind::ObservedKernel,
        host_sharing: HostSharingMode::IsolatedAgentTree,
        process_role: ProcessRoleHint::AgentOrSubprocess,
    };
    let matched_sid = match resolve_correlation_join(&candidates, &ctx) {
        JoinResult::Matched { session_id, .. } => session_id,
        JoinResult::Ambiguous { .. } | JoinResult::Unmatched { .. } => k4_sid.to_owned(),
    };
    let root_sid = tracked
        .map_or(derived_root, |e| e.root_session_id.as_str())
        .to_owned();
    let parent_sid = tracked
        .and_then(|e| e.parent_session_id.clone())
        .or(derived_parent);
    (matched_sid, root_sid, parent_sid)
}

fn synthetic_obs_id(boot_id: &str, pid: u32, started_at_ticks: u64, qualifier: &str) -> String {
    let raw = format!("{boot_id}:{pid}:{started_at_ticks}:{qualifier}");
    let hex = sha256_hex(raw.as_bytes());
    let prefix: String = hex.chars().take(16).collect();
    format!("obs-{prefix}")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Arc;

    use grdr_model::{
        ActionClass, ApprovalGrade, Grant, GrantScope, InstallProfile, KillScope, KillSwitchState,
    };
    use grdr_peer_os::decision::{
        ExeIdentity, ParentChainNode, PeerObservation, ProcessKey, TrustBasis,
    };
    use grdr_peer_os::peer_hold::PeerProcessHold;
    use grdr_peer_os::{ChainEnd, ParentChain, PathCheckOutcome, PeerError, PeerReader};
    use grdr_wire::messages::{
        DecideRequestFrame, DecideVerdictFrame, LocalCommandKind, LocalRequestFrame,
        WireActionClass, WireControlPoint, WireVerdict,
    };
    use jiff::Timestamp;
    use prost::Message as _;

    use super::*;
    use crate::local_dispatch::dispatch_local_command;
    use crate::session_claims::grant_lineage_allows;
    use crate::state::DaemonState;
    use crate::types::{CallerPrincipal, Containment, DecisionOrigin};

    struct FakeTreeReader {
        chains: BTreeMap<u32, ParentChain>,
        exes: BTreeMap<u32, ExeIdentity>,
    }

    impl PeerReader for FakeTreeReader {
        fn read_peer(&self, _pid: u32) -> Result<PeerObservation, PeerError> {
            Err(PeerError::Unverifiable("unused in fake tree".into()))
        }

        fn read_exe_identity(&self, pid: u32) -> Result<ExeIdentity, PeerError> {
            self.exes
                .get(&pid)
                .cloned()
                .ok_or_else(|| PeerError::Unverifiable("missing exe".into()))
        }

        fn read_parent_chain(&self, pid: u32, _max_depth: usize) -> Result<ParentChain, PeerError> {
            self.chains
                .get(&pid)
                .cloned()
                .ok_or_else(|| PeerError::Unverifiable("missing chain".into()))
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

    fn node(pid: u32, ppid: u32, exe: &str, start: u64) -> ParentChainNode {
        ParentChainNode {
            pid,
            ppid,
            exe_path: Some(exe.to_owned()),
            started_at_ticks: start,
            trust_basis: TrustBasis::Readable,
        }
    }

    #[test]
    fn empty_session_shares_within_agent_tree_and_isolates_between_agents() {
        let base = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-lineage-t1-{}", uuid::Uuid::now_v7().simple()));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .unwrap();
        let mut chains = BTreeMap::new();
        chains.insert(
            201,
            ParentChain {
                nodes: vec![
                    node(201, 200, "/usr/local/bin/grdr-hook", 20),
                    node(200, 100, "/bin/bash", 15),
                    node(100, 1, "/usr/local/bin/claude", 10),
                ],
                end: ChainEnd::Root,
            },
        );
        chains.insert(
            202,
            ParentChain {
                nodes: vec![
                    node(202, 205, "/usr/local/bin/grdr-hook", 30),
                    node(205, 100, "/bin/bash", 25),
                    node(100, 1, "/usr/local/bin/claude", 10),
                ],
                end: ChainEnd::Root,
            },
        );
        chains.insert(
            301,
            ParentChain {
                nodes: vec![
                    node(301, 300, "/usr/local/bin/grdr-hook", 50),
                    node(300, 1, "/usr/local/bin/claude", 40),
                ],
                end: ChainEnd::Root,
            },
        );
        chains.insert(
            401,
            ParentChain {
                nodes: vec![
                    node(401, 400, "/usr/local/bin/codex", 60),
                    node(400, 200, "/bin/bash", 15),
                    node(100, 1, "/usr/local/bin/claude", 10),
                ],
                end: ChainEnd::Root,
            },
        );
        let mut guard = state.inner.lock().unwrap();
        guard.peer_reader = Arc::new(FakeTreeReader {
            chains,
            exes: BTreeMap::new(),
        });

        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let make_caller = |pid, ticks| CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: Containment::Standard,
            process_key: Some(ProcessKey {
                pid,
                started_at_ticks: ticks,
            }),
            logon_session: Some(7),
            peer_hold: None,
        };
        let req_empty = DecideRequestFrame {
            request_id: "r1".into(),
            agent: "claude-code".into(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::Exec as i32,
            session_id: String::new(),
            ..Default::default()
        };

        let s1 = resolve_caller_session(
            &mut guard,
            &req_empty,
            &make_caller(201, 20),
            DecisionOrigin::Interactive,
            now,
        );
        let s2 = resolve_caller_session(
            &mut guard,
            &req_empty,
            &make_caller(202, 30),
            DecisionOrigin::Interactive,
            now,
        );
        assert_eq!(
            s1.session_id, s2.session_id,
            "same agent tree must share state"
        );
        assert_eq!(s1.root_session_id, s2.root_session_id);
        assert!(!s1.claim_mismatch);

        let s3 = resolve_caller_session(
            &mut guard,
            &req_empty,
            &make_caller(301, 50),
            DecisionOrigin::Interactive,
            now,
        );
        assert_ne!(
            s1.session_id, s3.session_id,
            "distinct agent roots must never share state"
        );

        let child_req = DecideRequestFrame {
            agent: "codex".into(),
            session_id: "codex-child-claim".into(),
            ..req_empty.clone()
        };
        let child = resolve_caller_session(
            &mut guard,
            &child_req,
            &make_caller(401, 60),
            DecisionOrigin::Interactive,
            now,
        );
        assert_eq!(child.root_session_id, s1.root_session_id);
        assert_eq!(
            child.parent_session_id.as_deref(),
            Some(s1.session_id.as_str())
        );
        assert_ne!(child.session_id, s1.session_id);

        // Claiming a session id belonging to another agent tree triggers mismatch & refuses grant matching.
        let claimed_req = DecideRequestFrame {
            agent: "claude-code".into(),
            session_id: "sess-a".into(),
            ..req_empty.clone()
        };
        let owner_res = resolve_caller_session(
            &mut guard,
            &claimed_req,
            &make_caller(201, 20),
            DecisionOrigin::Interactive,
            now,
        );
        assert!(!owner_res.claim_mismatch);
        let spoof_res = resolve_caller_session(
            &mut guard,
            &claimed_req,
            &make_caller(301, 50),
            DecisionOrigin::Interactive,
            now,
        );
        assert!(spoof_res.claim_mismatch);

        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn decide_endpoint_rejects_sensor_gateway_sandbox_and_allows_hooks() {
        let base = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-cp-gate-{}", uuid::Uuid::now_v7().simple()));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .unwrap();
        let caller = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: Containment::Standard,
            process_key: Some(ProcessKey {
                pid: 900,
                started_at_ticks: 90,
            }),
            logon_session: None,
            peer_hold: None,
        };
        let mut guard = state.inner.lock().unwrap();
        let mut exes = BTreeMap::new();
        exes.insert(
            900,
            ExeIdentity {
                exe_path: Some("/usr/local/bin/grdr-hook".into()),
                signer_team_id: None,
                signing_id: None,
            },
        );
        guard.peer_reader = Arc::new(FakeTreeReader {
            chains: BTreeMap::new(),
            exes,
        });

        for cp in [
            WireControlPoint::Hook,
            WireControlPoint::PostHook,
            WireControlPoint::Connector,
        ] {
            let req = DecideRequestFrame {
                control_point: cp as i32,
                ..Default::default()
            };
            assert!(validate_decide_control_point(&guard, &req, &caller).is_ok());
        }
        for cp in [
            WireControlPoint::Unspecified,
            WireControlPoint::Sensor,
            WireControlPoint::Sandbox,
            WireControlPoint::Proxy,
            WireControlPoint::Browser,
        ] {
            let req = DecideRequestFrame {
                control_point: cp as i32,
                ..Default::default()
            };
            let err = validate_decide_control_point(&guard, &req, &caller).unwrap_err();
            assert!(err.starts_with("GRDR-DAEM-0004"), "{err}");
        }
        for (wire_cp, model_cp) in [
            (WireControlPoint::Gateway, grdr_model::ControlPoint::Gateway),
            (
                WireControlPoint::McpBroker,
                grdr_model::ControlPoint::McpBroker,
            ),
        ] {
            let mediated_attempt = grdr_model::ActionAttempt {
                session_id: "sess-mediated-spoof".into(),
                control_point: model_cp,
                provenance: grdr_model::ProvenanceSource::Mediated,
                ..Default::default()
            };
            let mediated_req = DecideRequestFrame {
                session_id: "sess-mediated-spoof".into(),
                control_point: wire_cp as i32,
                raw_payload: serde_json::to_vec(&mediated_attempt).unwrap(),
                ..Default::default()
            };
            assert!(validate_decide_control_point(&guard, &mediated_req, &caller).is_ok());
            assert_eq!(
                crate::decision_outcome::effective_control_point(
                    DecisionOrigin::Interactive,
                    &mediated_req,
                ),
                WireControlPoint::Hook
            );
            assert_eq!(
                crate::decision_outcome::verified_provenance_for_request(
                    DecisionOrigin::Interactive,
                    &mediated_req,
                ),
                grdr_model::ProvenanceSource::Unverified
            );

            let unmediated_req = DecideRequestFrame {
                control_point: wire_cp as i32,
                ..Default::default()
            };
            assert!(validate_decide_control_point(&guard, &unmediated_req, &caller).is_ok());
            assert_eq!(
                crate::decision_outcome::effective_control_point(
                    DecisionOrigin::Interactive,
                    &unmediated_req,
                ),
                WireControlPoint::Hook
            );
        }

        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn decide_dispatch_binds_receipts_kill_switch_grants_and_mismatch_findings_to_lineage() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-lineage-e2e-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .unwrap();

        let mut chains = BTreeMap::new();
        chains.insert(
            201,
            ParentChain {
                nodes: vec![
                    node(201, 200, "/usr/local/bin/grdr-hook", 20),
                    node(200, 100, "/bin/bash", 15),
                    node(100, 1, "/usr/local/bin/claude", 10),
                ],
                end: ChainEnd::Root,
            },
        );
        chains.insert(
            401,
            ParentChain {
                nodes: vec![
                    node(401, 200, "/usr/local/bin/codex", 60),
                    node(200, 100, "/bin/bash", 15),
                    node(100, 1, "/usr/local/bin/claude", 10),
                ],
                end: ChainEnd::Root,
            },
        );
        chains.insert(
            301,
            ParentChain {
                nodes: vec![
                    node(301, 300, "/usr/local/bin/grdr-hook", 50),
                    node(300, 1, "/usr/local/bin/claude", 40),
                ],
                end: ChainEnd::Root,
            },
        );
        {
            let mut guard = state.inner.lock().unwrap();
            guard.peer_reader = Arc::new(FakeTreeReader {
                chains,
                exes: BTreeMap::new(),
            });
        }

        let make_held_caller = |pid, ticks| CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: Containment::Standard,
            process_key: None,
            logon_session: Some(7),
            peer_hold: Some(Arc::new(PeerProcessHold::from_key(ProcessKey {
                pid,
                started_at_ticks: ticks,
            }))),
        };

        let eval = |caller: &CallerPrincipal, req: &DecideRequestFrame| {
            dispatch_local_command(
                &LocalRequestFrame {
                    request_id: req.request_id.clone(),
                    kind: LocalCommandKind::Evaluate as i32,
                    argument: String::new(),
                    payload: req.encode_to_vec(),
                    limit: 0,
                },
                &state,
                true,
                caller,
            )
        };

        let parent_caller = make_held_caller(201, 20);
        let parent_req = DecideRequestFrame {
            request_id: "e2e-parent".into(),
            agent: "claude-code".into(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            session_id: "claude-claim-1".into(),
            target: "/work/readme.md".into(),
            ..Default::default()
        };
        let parent_resp = eval(&parent_caller, &parent_req);
        assert!(parent_resp.ok, "{parent_resp:?}");
        let parent_verdict = DecideVerdictFrame::decode(parent_resp.payload.as_slice()).unwrap();
        assert_eq!(
            parent_verdict.claimed_session_id.as_deref(),
            Some("claude-claim-1")
        );
        let root_sid = parent_verdict.root_session_id.clone().unwrap();
        assert!(
            root_sid.starts_with("obs-"),
            "parent verdict root_session_id must carry obs- prefix"
        );

        let child_caller = make_held_caller(401, 60);
        let child_req = DecideRequestFrame {
            request_id: "e2e-child".into(),
            agent: "codex".into(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            session_id: "codex-claim-1".into(),
            target: "/work/readme.md".into(),
            ..Default::default()
        };
        let child_resp = eval(&child_caller, &child_req);
        assert!(child_resp.ok, "{child_resp:?}");
        let child_verdict = DecideVerdictFrame::decode(child_resp.payload.as_slice()).unwrap();
        assert_eq!(
            child_verdict.claimed_session_id.as_deref(),
            Some("codex-claim-1")
        );
        assert_eq!(
            child_verdict.root_session_id.as_deref(),
            Some(root_sid.as_str())
        );

        let now = Timestamp::now();
        {
            let mut guard = state.inner.lock().unwrap();
            assert!(
                guard
                    .recent_receipts
                    .iter()
                    .any(|r| r.claimed_session_id.as_deref() == Some("codex-claim-1")
                        && r.root_session_id.as_deref() == Some(root_sid.as_str())),
                "stored receipt must carry both claimed and root session ids"
            );
            guard.kill_switch = KillSwitchState::Frozen {
                scope: KillScope::Session,
                target_id: root_sid.clone(),
                reason: "parent root frozen".into(),
                issued_at: now,
                expires_at: now
                    .checked_add(jiff::SignedDuration::from_secs(3600))
                    .unwrap(),
            };
        }

        let blocked_resp = eval(&child_caller, &child_req);
        assert!(blocked_resp.ok, "{blocked_resp:?}");
        let blocked_verdict = DecideVerdictFrame::decode(blocked_resp.payload.as_slice()).unwrap();
        assert_eq!(blocked_verdict.verdict, WireVerdict::Block as i32);
        assert!(
            blocked_verdict.reason.contains("parent root frozen"),
            "{}",
            blocked_verdict.reason
        );

        {
            let mut guard = state.inner.lock().unwrap();
            guard.kill_switch = KillSwitchState::Inactive;
        }

        let spoof_caller = make_held_caller(301, 50);
        let spoof_req = DecideRequestFrame {
            request_id: "e2e-spoof".into(),
            agent: "codex".into(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            session_id: "codex-claim-1".into(),
            target: "/work/readme.md".into(),
            ..Default::default()
        };
        let spoof_resp = eval(&spoof_caller, &spoof_req);
        assert!(spoof_resp.ok, "{spoof_resp:?}");

        let findings_path = crate::engine_snapshot::engine_state_dir(&base.join("state"))
            .join("findings-spool.jsonl");
        let findings_raw = std::fs::read_to_string(&findings_path).unwrap();
        assert!(
            findings_raw.contains("attribution.session-claim-mismatch"),
            "{findings_raw}"
        );

        let mut guard = state.inner.lock().unwrap();
        let child_resolved = resolve_caller_session(
            &mut guard,
            &child_req,
            &child_caller,
            DecisionOrigin::Interactive,
            now,
        );
        let spoof_resolved = resolve_caller_session(
            &mut guard,
            &spoof_req,
            &spoof_caller,
            DecisionOrigin::Interactive,
            now,
        );
        assert!(spoof_resolved.claim_mismatch);
        let grant = Grant {
            grant_id: "gr-child-1".into(),
            rule_id: "r1".into(),
            session_id: root_sid.clone(),
            device_id: guard.device_id.clone(),
            action_class: ActionClass::FileRead,
            target_pattern: "/work/readme.md".into(),
            scope: GrantScope::Session,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: None,
            remaining_uses: Some(1),
            note: "child grant".into(),
            key_id: None,
            signature: None,
        };
        assert!(grant_lineage_allows(&grant, Some(&child_resolved)));
        assert!(!grant_lineage_allows(&grant, Some(&spoof_resolved)));
        drop(guard);

        let bad_cp_resp = eval(
            &parent_caller,
            &DecideRequestFrame {
                control_point: WireControlPoint::Sandbox as i32,
                ..parent_req
            },
        );
        assert!(!bad_cp_resp.ok);
        assert!(
            bad_cp_resp.message.contains("GRDR-DAEM-0004"),
            "{bad_cp_resp:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn boot_id_stays_stable_across_subsecond_timer_jitter_and_shifts_on_new_boot() {
        let base_boot_ms: i128 = 1_796_623_339_293;
        let same_boot_early = boot_id_from_epoch_ms(base_boot_ms);
        let same_boot_skewed = boot_id_from_epoch_ms(base_boot_ms.saturating_add(12));
        let later_boot = boot_id_from_epoch_ms(base_boot_ms.saturating_add(120_000));
        assert_eq!(same_boot_early, same_boot_skewed);
        assert_ne!(same_boot_early, later_boot);
    }
}
