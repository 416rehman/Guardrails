// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Process-tree session attribution, OS peer lineage checks, and `Decide` control-point scoping.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use grdr_crypto::sha256_hex;
use grdr_model::InstallProfile;
use grdr_os_clock::{Clock, SystemClock};
use grdr_peer_os::decision::ProcessKey;
use grdr_peer_os::lineage_probe::cmdline_reader;
use grdr_session_join::join::{
    CorrelationKeyKind, HostSharingMode, JoinCandidate, JoinConsumptionState, JoinContext,
    JoinResult, K4MatchStrength, ProcessRoleHint, ProvenanceKind, resolve_correlation_join,
};
use grdr_wire::messages::{DecideRequestFrame, WireControlPoint};
use jiff::Timestamp;

use crate::catalogue_guard::{CatalogueAgentSpec, is_script_interpreter, match_agent_spec};
use crate::runtime_loops::discover_trusted_worker_for_dirs;
pub(crate) use crate::session_claims::ProcessSessionTracker;
use crate::session_claims::check_claims_and_record;
use crate::state::{CallerPrincipal, DaemonData};
use crate::types::{Containment, DecisionOrigin};

/// The executables that may host a browser extension's native messaging session.
pub(crate) const BROWSER_HOST_EXE_STEMS: [&str; 2] = ["grdr-hook", "grdr"];

const MAX_PARENT_CHAIN_DEPTH: usize = 32;

static BOOT_ID_CACHE: OnceLock<String> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifiedCallerKind {
    General,
    McpBroker,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedCallerSession {
    pub session_id: String,
    pub root_session_id: String,
    pub parent_session_id: Option<String>,
    pub ancestor_session_ids: Vec<String>,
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

impl ResolvedCallerSession {
    pub(crate) fn ancestor_lineage_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = Vec::new();
        for candidate in std::iter::once(self.root_session_id.as_str())
            .chain(self.ancestor_session_ids.iter().map(String::as_str))
            .chain(self.parent_session_id.as_deref())
        {
            if !candidate.is_empty() && candidate != self.session_id && !ids.contains(&candidate) {
                ids.push(candidate);
            }
        }
        ids
    }

    pub(crate) fn lineage_session_ids(&self) -> Vec<&str> {
        let mut ids = Vec::with_capacity(self.ancestor_session_ids.len().saturating_add(2));
        ids.push(self.session_id.as_str());
        ids.extend(self.ancestor_lineage_ids());
        ids
    }

    pub(crate) fn contains_lineage_session(&self, session_id: &str) -> bool {
        !session_id.is_empty() && self.lineage_session_ids().contains(&session_id)
    }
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
) -> Result<VerifiedCallerKind, String> {
    let cp = WireControlPoint::from_wire_i32(req.control_point);
    let mut verified_kind = VerifiedCallerKind::General;
    let sibling_candidates: &[&str] = match cp {
        Some(WireControlPoint::Hook | WireControlPoint::PostHook | WireControlPoint::Connector) => {
            return Ok(VerifiedCallerKind::General);
        }
        Some(WireControlPoint::Sensor | WireControlPoint::Unspecified) | None => {
            return Err(
                "GRDR-DAEM-0004: sensor or unspecified decisions require the dedicated sensor path"
                    .into(),
            );
        }
        Some(WireControlPoint::McpBroker) => {
            if !crate::decision_outcome::payload_claims_mediated(req) {
                return Ok(VerifiedCallerKind::General);
            }
            verified_kind = VerifiedCallerKind::McpBroker;
            &["grdr-mcp"]
        }
        Some(WireControlPoint::Gateway) => {
            if !crate::decision_outcome::payload_claims_mediated(req) {
                return Ok(VerifiedCallerKind::General);
            }
            &["grdr-acp"]
        }
        Some(WireControlPoint::Proxy) => &["grdr-proxy"],
        Some(WireControlPoint::Sandbox) => &["grdr-run"],
        Some(WireControlPoint::Browser) => &BROWSER_HOST_EXE_STEMS,
    };
    verify_sibling_caller(guard, caller, sibling_candidates)?;
    Ok(verified_kind)
}

/// Accepts a caller only when the kernel-verified executable behind its peer is one of the
/// Guardrails siblings named by `sibling_candidates`.
pub(crate) fn verify_sibling_caller(
    guard: &DaemonData,
    caller: &CallerPrincipal,
    sibling_candidates: &[&str],
) -> Result<(), String> {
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
            ancestor_session_ids: Vec::new(),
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
    let (anchor_key, agents) = match verified_key {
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
                Vec::new(),
                claimed_session_id,
                peer_boot_id,
                caller_principal,
                None,
                now,
            );
        }
    };

    let (
        (
            derived_root_id,
            derived_leaf_id,
            parent_session_id,
            ancestor_session_ids,
            anchor_lookup_key,
        ),
        observed_spec,
    ) = if let Some(leaf_ag) = agents.last() {
        let hop_sid = |ag: &ObservedAgentAnchor| {
            let lk = (ag.pid, ag.started_at_ticks, peer_boot_id.clone());
            guard
                .process_sessions
                .by_process
                .get(&lk)
                .map(|e| e.session_id.clone())
                .unwrap_or_else(|| {
                    synthetic_obs_id(&peer_boot_id, ag.pid, ag.started_at_ticks, &ag.agent_id)
                })
        };
        let mut ordered_ancestors: Vec<String> = Vec::new();
        for ag in agents.iter().take(agents.len().saturating_sub(1)) {
            let sid = hop_sid(ag);
            if !ordered_ancestors.contains(&sid) {
                ordered_ancestors.push(sid);
            }
        }
        let leaf_sid = hop_sid(leaf_ag);
        ordered_ancestors.retain(|id| id != &leaf_sid);
        let root_sid = ordered_ancestors
            .first()
            .cloned()
            .unwrap_or_else(|| leaf_sid.clone());
        let parent_sid = ordered_ancestors.last().cloned();
        let spec_ref = leaf_ag.spec;
        (
            (
                root_sid,
                leaf_sid,
                parent_sid,
                ordered_ancestors,
                (leaf_ag.pid, leaf_ag.started_at_ticks, peer_boot_id.clone()),
            ),
            Some(spec_ref),
        )
    } else {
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
                Vec::new(),
                (
                    anchor_key.pid,
                    anchor_key.started_at_ticks,
                    peer_boot_id.clone(),
                ),
            ),
            None,
        )
    };

    let (resolved_session, resolved_root, resolved_parent, resolved_ancestors) =
        join_with_correlation(
            &guard.process_sessions,
            &anchor_lookup_key,
            &derived_leaf_id,
            &derived_root_id,
            parent_session_id,
            ancestor_session_ids,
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
        resolved_ancestors,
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
) -> (ProcessKey, Vec<ObservedAgentAnchor>) {
    let Ok(chain) = guard
        .peer_reader
        .read_parent_chain(key.pid, MAX_PARENT_CHAIN_DEPTH)
    else {
        return (key, Vec::new());
    };
    if chain.nodes.is_empty() {
        return (key, Vec::new());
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

    (fallback_anchor, agents)
}

#[allow(clippy::too_many_arguments)]
fn join_with_correlation(
    tracker: &ProcessSessionTracker,
    lookup_key: &(u32, u64, String),
    derived_leaf: &str,
    derived_root: &str,
    derived_parent: Option<String>,
    derived_ancestors: Vec<String>,
    claimed: Option<&str>,
    boot_id: &str,
    owner_scope: &str,
    anchor_key: ProcessKey,
) -> (String, String, Option<String>, Vec<String>) {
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
    let matched_sid = match grdr_model::session_join_limits() {
        Ok(limits) => {
            let ctx = JoinContext::new(
                &limits,
                HostSharingMode::IsolatedAgentTree,
                None,
                boot_id.to_owned(),
                owner_scope.to_owned(),
                ProvenanceKind::ObservedKernel,
                ProcessRoleHint::AgentOrSubprocess,
            );
            match resolve_correlation_join(&candidates, &ctx) {
                JoinResult::Matched { session_id, .. } => session_id,
                JoinResult::Ambiguous { .. } | JoinResult::Unmatched { .. } => k4_sid.to_owned(),
            }
        }
        Err(error) => {
            tracing::warn!(%error, "session join limits unavailable; keeping the process-lineage session");
            k4_sid.to_owned()
        }
    };
    let root_sid = tracked
        .map_or(derived_root, |e| e.root_session_id.as_str())
        .to_owned();
    let parent_sid = tracked
        .and_then(|e| e.parent_session_id.clone())
        .or(derived_parent);
    let mut ancestors = tracked
        .filter(|e| !e.ancestor_session_ids.is_empty())
        .map_or(derived_ancestors, |e| e.ancestor_session_ids.clone());
    ancestors.retain(|id| !id.is_empty() && id != &matched_sid);
    (matched_sid, root_sid, parent_sid, ancestors)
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
        ActionClass, ApprovalGrade, ContainmentOrigin, ContainmentRecord, Grant, GrantScope,
        InstallProfile, KillScope,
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
        let err = verify_sibling_caller(&guard, &caller, &BROWSER_HOST_EXE_STEMS).unwrap_err();
        assert!(
            err.starts_with("GRDR-DAEM-0004"),
            "a process named like the browser host is not the host unless it is the verified sibling: {err}"
        );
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
            let err = validate_decide_control_point(&guard, &mediated_req, &caller).unwrap_err();
            assert!(err.starts_with("GRDR-DAEM-0004"), "{err}");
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
            guard.containments = vec![ContainmentRecord::freeze(
                "cnt-lineage".into(),
                ContainmentOrigin::Server,
                (KillScope::Session, root_sid.clone()),
                "parent root frozen".into(),
                now,
                now.checked_add(jiff::SignedDuration::from_secs(3600))
                    .unwrap(),
            )];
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
            guard.containments.clear();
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

    #[test]
    fn multihop_process_tree_preserves_intermediate_parent_kill_switch_grants_and_streak_freeze() {
        let base = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-multihop-{}", uuid::Uuid::now_v7().simple()));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .unwrap();

        let mut chains = BTreeMap::new();
        // A (claude 100) -> bash 150 -> B (codex 200) -> bash 250 -> C (gemini 300) -> bash 350 -> D (opencode 400)
        chains.insert(
            101,
            ParentChain {
                nodes: vec![
                    node(101, 100, "/usr/local/bin/grdr-hook", 11),
                    node(100, 1, "/usr/local/bin/claude", 10),
                ],
                end: ChainEnd::Root,
            },
        );
        chains.insert(
            201,
            ParentChain {
                nodes: vec![
                    node(201, 200, "/usr/local/bin/grdr-hook", 21),
                    node(200, 150, "/usr/local/bin/codex", 20),
                    node(150, 100, "/bin/bash", 15),
                    node(100, 1, "/usr/local/bin/claude", 10),
                ],
                end: ChainEnd::Root,
            },
        );
        chains.insert(
            301,
            ParentChain {
                nodes: vec![
                    node(301, 300, "/usr/local/bin/grdr-hook", 31),
                    node(300, 250, "/usr/local/bin/gemini", 30),
                    node(250, 200, "/bin/bash", 25),
                    node(200, 150, "/usr/local/bin/codex", 20),
                    node(150, 100, "/bin/bash", 15),
                    node(100, 1, "/usr/local/bin/claude", 10),
                ],
                end: ChainEnd::Root,
            },
        );
        chains.insert(
            401,
            ParentChain {
                nodes: vec![
                    node(401, 400, "/usr/local/bin/grdr-hook", 41),
                    node(400, 350, "/usr/local/bin/opencode", 40),
                    node(350, 300, "/bin/bash", 35),
                    node(300, 250, "/usr/local/bin/gemini", 30),
                    node(250, 200, "/bin/bash", 25),
                    node(200, 150, "/usr/local/bin/codex", 20),
                    node(150, 100, "/bin/bash", 15),
                    node(100, 1, "/usr/local/bin/claude", 10),
                ],
                end: ChainEnd::Root,
            },
        );
        chains.insert(
            901,
            ParentChain {
                nodes: vec![
                    node(901, 900, "/usr/local/bin/grdr-hook", 91),
                    node(900, 1, "/usr/local/bin/claude", 90),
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

        let make_caller = |pid, ticks| CallerPrincipal {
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
        let caller_a = make_caller(101, 11);
        let caller_b = make_caller(201, 21);
        let caller_c = make_caller(301, 31);
        let caller_d = make_caller(401, 41);
        let caller_e = make_caller(901, 91);

        let make_req = |id: &str, agent: &str, claim: &str, target: &str| DecideRequestFrame {
            request_id: id.to_owned(),
            agent: agent.to_owned(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            session_id: claim.to_owned(),
            target: target.to_owned(),
            ..Default::default()
        };
        let req_a = make_req("mh-a", "claude-code", "claim-a", "/work/a.txt");
        let req_b = make_req("mh-b", "codex", "claim-b", "/work/b.txt");
        let req_c = make_req("mh-c", "gemini-cli", "claim-c", "/work/c.txt");
        let req_d = make_req("mh-d", "opencode", "claim-d", "/work/d.txt");
        let req_e = make_req("mh-e", "claude-code", "claim-e", "/work/e.txt");

        let now = Timestamp::now();
        let (res_a, res_b, res_c, res_d, res_e) = {
            let mut guard = state.inner.lock().unwrap();
            let a = resolve_caller_session(
                &mut guard,
                &req_a,
                &caller_a,
                DecisionOrigin::Interactive,
                now,
            );
            let b = resolve_caller_session(
                &mut guard,
                &req_b,
                &caller_b,
                DecisionOrigin::Interactive,
                now,
            );
            let c = resolve_caller_session(
                &mut guard,
                &req_c,
                &caller_c,
                DecisionOrigin::Interactive,
                now,
            );
            let d = resolve_caller_session(
                &mut guard,
                &req_d,
                &caller_d,
                DecisionOrigin::Interactive,
                now,
            );
            let e = resolve_caller_session(
                &mut guard,
                &req_e,
                &caller_e,
                DecisionOrigin::Interactive,
                now,
            );
            (a, b, c, d, e)
        };

        assert_eq!(res_a.root_session_id, res_a.session_id);
        assert_eq!(res_a.parent_session_id, None);
        assert_eq!(res_b.root_session_id, res_a.session_id);
        assert_eq!(
            res_b.parent_session_id.as_deref(),
            Some(res_a.session_id.as_str())
        );
        assert_eq!(res_c.root_session_id, res_a.session_id);
        assert_eq!(
            res_c.parent_session_id.as_deref(),
            Some(res_b.session_id.as_str()),
            "3-hop C must bind parent_session_id to immediate parent B, not root A"
        );
        assert_eq!(res_d.root_session_id, res_a.session_id);
        assert_eq!(
            res_d.parent_session_id.as_deref(),
            Some(res_c.session_id.as_str()),
            "4-hop D must bind parent_session_id to immediate parent C, not root A"
        );

        let b_grant = Grant {
            grant_id: "gr-mid-b".into(),
            rule_id: "r1".into(),
            session_id: res_b.session_id.clone(),
            device_id: "dev-1".into(),
            action_class: ActionClass::FileRead,
            target_pattern: "/work/*".into(),
            scope: GrantScope::Session,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: None,
            remaining_uses: None,
            note: String::new(),
            key_id: None,
            signature: None,
        };
        assert!(grant_lineage_allows(&b_grant, Some(&res_c)));
        assert!(grant_lineage_allows(&b_grant, Some(&res_d)));
        assert!(!grant_lineage_allows(&b_grant, Some(&res_e)));

        // Kill-switch on intermediate agent B blocks C and D, leaving unrelated E allowed.
        {
            let mut guard = state.inner.lock().unwrap();
            guard.containments = vec![ContainmentRecord::freeze(
                "cnt-lineage".into(),
                ContainmentOrigin::Server,
                (KillScope::Session, res_b.session_id.clone()),
                "intermediate B frozen".into(),
                now,
                now.checked_add(jiff::SignedDuration::from_secs(3600))
                    .unwrap(),
            )];
        }
        let c_ks = state.decide_request(&req_c, Some(&caller_c)).unwrap();
        assert_eq!(c_ks.verdict, WireVerdict::Block as i32);
        assert_eq!(c_ks.rule_id, "system.kill-switch");
        assert!(
            c_ks.reason.contains("intermediate B frozen"),
            "{}",
            c_ks.reason
        );

        let d_ks = state.decide_request(&req_d, Some(&caller_d)).unwrap();
        assert_eq!(d_ks.verdict, WireVerdict::Block as i32);
        assert_eq!(d_ks.rule_id, "system.kill-switch");
        assert!(
            d_ks.reason.contains("intermediate B frozen"),
            "{}",
            d_ks.reason
        );

        let e_ks = state.decide_request(&req_e, Some(&caller_e)).unwrap();
        assert_eq!(e_ks.verdict, WireVerdict::Allow as i32);

        {
            let mut guard = state.inner.lock().unwrap();
            guard.containments.clear();
        }

        // Interactive approval-streak freeze on intermediate B blocks C and D, leaving E allowed.
        let mut approval_ids = Vec::new();
        {
            let mut guard = state.inner.lock().unwrap();
            for idx in 0..grdr_model::APPROVAL_STREAK_LIMIT {
                let mut b_apr_req = make_req(
                    &format!("mh-b-apr-{idx}"),
                    "codex",
                    &res_b.session_id,
                    &format!("/work/freeze-{idx}.txt"),
                );
                b_apr_req.session_id = res_b.session_id.clone();
                let frame = DecideVerdictFrame {
                    rule_id: "local.review".into(),
                    receipt_id: format!("rcp-mh-b-{idx}"),
                    ..Default::default()
                };
                let apr = crate::approvals::tests::queue(
                    &mut guard,
                    &b_apr_req,
                    &frame,
                    &caller_b,
                    crate::decision::ApprovalRequirement {
                        min_grade: Some(ApprovalGrade::G0),
                        policy_context: Some("b".repeat(64)),
                        ..Default::default()
                    },
                    now,
                )
                .unwrap();
                approval_ids.push(apr.request.id);
            }
        }
        for id in approval_ids {
            let resp = dispatch_local_command(
                &LocalRequestFrame {
                    kind: LocalCommandKind::AnswerApproval as i32,
                    payload: grdr_wire::messages::AnswerApprovalFrame::request_payload(
                        id,
                        grdr_wire::messages::ApprovalAnswer::Deny,
                    ),
                    ..Default::default()
                },
                &state,
                true,
                &caller_b,
            );
            assert!(resp.ok, "{resp:?}");
        }
        {
            let guard = state.inner.lock().unwrap();
            assert!(crate::approval_streaks::frozen(
                &guard,
                &caller_b,
                &res_b.session_id,
                now
            ));
        }

        let c_frozen = state.decide_request(&req_c, Some(&caller_c)).unwrap();
        assert_eq!(c_frozen.verdict, WireVerdict::Block as i32);
        assert_eq!(c_frozen.rule_id, "grdr.approval-streak");

        let d_frozen = state.decide_request(&req_d, Some(&caller_d)).unwrap();
        assert_eq!(d_frozen.verdict, WireVerdict::Block as i32);
        assert_eq!(d_frozen.rule_id, "grdr.approval-streak");

        let e_ok = state.decide_request(&req_e, Some(&caller_e)).unwrap();
        assert_eq!(e_ok.verdict, WireVerdict::Allow as i32);

        let _ = std::fs::remove_dir_all(&base);
    }
}
