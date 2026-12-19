// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! K1-K6 correlation join, tie-breaking, provenance evidence grades 0..4,
//! actor classification, and late attribution supersession (`docs/design/06`).

use grdr_model::{ActorKind, ApprovalGrade};
use grdr_schema::limits::EndpointSessionJoinLimits;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceGrade {
    Grade0 = 0,
    Grade1 = 1,
    Grade2 = 2,
    Grade3 = 3,
    Grade4 = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionActorKind {
    Agent,
    Human,
    System,
    Undetermined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationKeyKind {
    K1WrapperEnv,
    K2SocketToken,
    K3HookMetadata,
    K4ProcessLineage,
    K5CgroupKey,
    K6HeuristicFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum K4MatchStrength {
    PatternOnly,
    ExactPidStartTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinConsumptionState {
    Unconsumed,
    ConsumedByOtherRoot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceKind {
    ObservedKernel,
    Mediated,
    ObservedUser,
    Claimed,
    Reported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSharingMode {
    IsolatedAgentTree,
    SharedHostProcess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessRoleHint {
    AgentOrSubprocess,
    HostDaemon,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinCandidate {
    pub session_id: String,
    pub boot_id: String,
    pub key_kind: CorrelationKeyKind,
    pub k4_strength: K4MatchStrength,
    pub consumption: JoinConsumptionState,
    pub start_delta_ms: u64,
    pub user_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinContext {
    pub process_boot_id: String,
    pub actor_user_id: String,
    pub provenance: ProvenanceKind,
    pub process_role: ProcessRoleHint,
    /// `host_sharing` and `min_attribution_grade` are private and set only by
    /// [`JoinContext::new`], so the floor always agrees with the host kind.
    host_sharing: HostSharingMode,
    min_attribution_grade: EvidenceGrade,
}

impl JoinContext {
    /// The agent floor is the catalogue entry's `min_attribution_grade`, else the
    /// `[endpoint.session_join]` default for `host_sharing`.
    ///
    /// The host kind cannot be changed after construction, so the floor cannot go stale:
    ///
    /// ```compile_fail,E0616
    /// use grdr_session_join::{
    ///     HostSharingMode, JoinContext, ProcessRoleHint, ProvenanceKind,
    /// };
    /// let limits = grdr_model::session_join_limits().unwrap();
    /// let mut ctx = JoinContext::new(
    ///     &limits,
    ///     HostSharingMode::IsolatedAgentTree,
    ///     None,
    ///     "boot".into(),
    ///     "alice".into(),
    ///     ProvenanceKind::ObservedKernel,
    ///     ProcessRoleHint::AgentOrSubprocess,
    /// );
    /// ctx.host_sharing = HostSharingMode::SharedHostProcess;
    /// ```
    #[must_use]
    pub fn new(
        limits: &EndpointSessionJoinLimits,
        host_sharing: HostSharingMode,
        catalogue_floor: Option<EvidenceGrade>,
        process_boot_id: String,
        actor_user_id: String,
        provenance: ProvenanceKind,
        process_role: ProcessRoleHint,
    ) -> Self {
        Self {
            process_boot_id,
            actor_user_id,
            provenance,
            host_sharing,
            process_role,
            min_attribution_grade: catalogue_floor
                .unwrap_or_else(|| default_attribution_floor(limits, host_sharing)),
        }
    }

    #[must_use]
    pub const fn min_attribution_grade(&self) -> EvidenceGrade {
        self.min_attribution_grade
    }

    #[must_use]
    pub const fn host_sharing(&self) -> HostSharingMode {
        self.host_sharing
    }
}

/// The `[endpoint.session_join]` default floor for a host kind. Limits validation bounds the
/// values to 1..=4, so an unreadable value fails closed to the top grade.
#[must_use]
pub fn default_attribution_floor(
    limits: &EndpointSessionJoinLimits,
    host_sharing: HostSharingMode,
) -> EvidenceGrade {
    let raw = match host_sharing {
        HostSharingMode::IsolatedAgentTree => limits.min_attribution_grade_session_exclusive,
        HostSharingMode::SharedHostProcess => limits.min_attribution_grade_shared_host,
    };
    EvidenceGrade::from_u8(raw).unwrap_or(EvidenceGrade::Grade4)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinResult {
    Matched {
        session_id: String,
        key_kind: CorrelationKeyKind,
        grade: EvidenceGrade,
        actor_kind: SessionActorKind,
        tie_break_reason: String,
    },
    Ambiguous {
        candidate_ids: Vec<String>,
        grade: EvidenceGrade,
        actor_kind: SessionActorKind,
    },
    Unmatched {
        grade: EvidenceGrade,
        actor_kind: SessionActorKind,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionRecord {
    pub session_id: Option<String>,
    pub key_kind: Option<CorrelationKeyKind>,
    pub provenance: ProvenanceKind,
    pub grade: EvidenceGrade,
    pub actor_kind: SessionActorKind,
    pub superseded_previous: Option<String>,
    pub attribution_late: bool,
}

impl EvidenceGrade {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Grade0),
            1 => Some(Self::Grade1),
            2 => Some(Self::Grade2),
            3 => Some(Self::Grade3),
            4 => Some(Self::Grade4),
            _ => None,
        }
    }

    #[must_use]
    pub const fn to_approval_grade(self) -> ApprovalGrade {
        match self {
            Self::Grade0 => ApprovalGrade::G0,
            Self::Grade1 => ApprovalGrade::G1,
            Self::Grade2 => ApprovalGrade::G2,
            Self::Grade3 | Self::Grade4 => ApprovalGrade::G3,
        }
    }
}

impl From<SessionActorKind> for ActorKind {
    fn from(value: SessionActorKind) -> Self {
        match value {
            SessionActorKind::Agent => Self::Agent,
            SessionActorKind::Human => Self::Human,
            SessionActorKind::System => Self::System,
            SessionActorKind::Undetermined => Self::Undetermined,
        }
    }
}

impl CorrelationKeyKind {
    const fn priority_tier(self, k4_strength: K4MatchStrength) -> u8 {
        match (self, k4_strength) {
            (Self::K4ProcessLineage, K4MatchStrength::ExactPidStartTime) => 6,
            (Self::K1WrapperEnv, _) | (Self::K2SocketToken, _) => 5,
            (Self::K4ProcessLineage, K4MatchStrength::PatternOnly) => 4,
            (Self::K5CgroupKey, _) => 3,
            (Self::K3HookMetadata, _) => 2,
            (Self::K6HeuristicFallback, _) => 1,
        }
    }
}

#[must_use]
pub fn grade_for_evidence(
    provenance: ProvenanceKind,
    key_kind: CorrelationKeyKind,
    k4_strength: K4MatchStrength,
    unambiguous: bool,
) -> EvidenceGrade {
    if !unambiguous
        || matches!(provenance, ProvenanceKind::Reported)
        || key_kind == CorrelationKeyKind::K6HeuristicFallback
    {
        return EvidenceGrade::Grade0;
    }
    let ceiling = match provenance {
        ProvenanceKind::ObservedKernel | ProvenanceKind::Mediated => EvidenceGrade::Grade4,
        ProvenanceKind::ObservedUser => EvidenceGrade::Grade2,
        ProvenanceKind::Claimed => EvidenceGrade::Grade1,
        ProvenanceKind::Reported => EvidenceGrade::Grade0,
    };
    let key_grade = match (key_kind, k4_strength) {
        (CorrelationKeyKind::K1WrapperEnv, _)
        | (CorrelationKeyKind::K2SocketToken, _)
        | (CorrelationKeyKind::K4ProcessLineage, K4MatchStrength::ExactPidStartTime) => {
            EvidenceGrade::Grade4
        }
        (CorrelationKeyKind::K4ProcessLineage, K4MatchStrength::PatternOnly)
        | (CorrelationKeyKind::K5CgroupKey, _) => EvidenceGrade::Grade3,
        (CorrelationKeyKind::K3HookMetadata, _) => EvidenceGrade::Grade2,
        (CorrelationKeyKind::K6HeuristicFallback, _) => EvidenceGrade::Grade0,
    };
    if ceiling <= key_grade {
        ceiling
    } else {
        key_grade
    }
}

#[must_use]
pub fn satisfies_unless_floor(
    grade: EvidenceGrade,
    provenance: ProvenanceKind,
    min_grade: EvidenceGrade,
) -> bool {
    if grade < min_grade {
        return false;
    }
    if min_grade >= EvidenceGrade::Grade2
        && !matches!(
            provenance,
            ProvenanceKind::ObservedKernel | ProvenanceKind::Mediated
        )
    {
        return false;
    }
    true
}

#[must_use]
pub fn resolve_correlation_join(candidates: &[JoinCandidate], ctx: &JoinContext) -> JoinResult {
    if ctx.process_role == ProcessRoleHint::HostDaemon {
        return JoinResult::Unmatched {
            grade: EvidenceGrade::Grade3,
            actor_kind: SessionActorKind::System,
        };
    }

    if ctx.process_boot_id.trim().is_empty() {
        return JoinResult::Unmatched {
            grade: EvidenceGrade::Grade0,
            actor_kind: SessionActorKind::Undetermined,
        };
    }

    let mut eligible: Vec<&JoinCandidate> = candidates
        .iter()
        .filter(|c| !c.session_id.trim().is_empty() && !c.boot_id.trim().is_empty())
        .filter(|c| c.boot_id == ctx.process_boot_id)
        .filter(|c| {
            c.key_kind != CorrelationKeyKind::K3HookMetadata || c.user_id == ctx.actor_user_id
        })
        .collect();

    if eligible.is_empty() {
        return JoinResult::Unmatched {
            grade: EvidenceGrade::Grade0,
            actor_kind: SessionActorKind::Undetermined,
        };
    }

    eligible.sort_by(|a, b| compare_candidates(a, b));
    let Some(best) = eligible.first().copied() else {
        return JoinResult::Unmatched {
            grade: EvidenceGrade::Grade0,
            actor_kind: SessionActorKind::Undetermined,
        };
    };

    let tied: Vec<String> = eligible
        .iter()
        .filter(|c| same_rank(best, c) && c.session_id != best.session_id)
        .map(|c| c.session_id.clone())
        .collect();

    if !tied.is_empty() {
        let mut all_ids = vec![best.session_id.clone()];
        all_ids.extend(tied);
        all_ids.sort();
        all_ids.dedup();
        return JoinResult::Ambiguous {
            candidate_ids: all_ids,
            grade: EvidenceGrade::Grade0,
            actor_kind: SessionActorKind::Undetermined,
        };
    }

    // Shared hosts require positive corroboration beyond hook claims or heuristics (#665).
    if ctx.host_sharing() == HostSharingMode::SharedHostProcess
        && matches!(
            best.key_kind,
            CorrelationKeyKind::K3HookMetadata | CorrelationKeyKind::K6HeuristicFallback
        )
    {
        return JoinResult::Unmatched {
            grade: EvidenceGrade::Grade0,
            actor_kind: SessionActorKind::Undetermined,
        };
    }

    let grade = grade_for_evidence(ctx.provenance, best.key_kind, best.k4_strength, true);
    let actor_kind = if grade < ctx.min_attribution_grade()
        || best.key_kind == CorrelationKeyKind::K6HeuristicFallback
    {
        SessionActorKind::Undetermined
    } else {
        SessionActorKind::Agent
    };
    JoinResult::Matched {
        session_id: best.session_id.clone(),
        key_kind: best.key_kind,
        grade,
        actor_kind,
        tie_break_reason: format!(
            "tier={} consumption={:?} delta_ms={}",
            best.key_kind.priority_tier(best.k4_strength),
            best.consumption,
            best.start_delta_ms
        ),
    }
}

#[must_use]
pub fn supersede_attribution(
    prior: &AttributionRecord,
    late_outcome: &JoinResult,
    late_provenance: ProvenanceKind,
) -> AttributionRecord {
    match late_outcome {
        JoinResult::Matched {
            session_id,
            key_kind,
            grade,
            actor_kind,
            ..
        } if *grade > prior.grade || (*grade == prior.grade && prior.session_id.is_none()) => {
            AttributionRecord {
                session_id: Some(session_id.clone()),
                key_kind: Some(*key_kind),
                provenance: late_provenance,
                grade: *grade,
                actor_kind: *actor_kind,
                superseded_previous: prior.session_id.clone(),
                attribution_late: true,
            }
        }
        _ => prior.clone(),
    }
}

fn compare_candidates(a: &JoinCandidate, b: &JoinCandidate) -> std::cmp::Ordering {
    let tier_cmp = b
        .key_kind
        .priority_tier(b.k4_strength)
        .cmp(&a.key_kind.priority_tier(a.k4_strength));
    if tier_cmp != std::cmp::Ordering::Equal {
        return tier_cmp;
    }
    let cons_cmp = consumption_rank(a.consumption).cmp(&consumption_rank(b.consumption));
    if cons_cmp != std::cmp::Ordering::Equal {
        return cons_cmp;
    }
    a.start_delta_ms.cmp(&b.start_delta_ms)
}

fn same_rank(a: &JoinCandidate, b: &JoinCandidate) -> bool {
    compare_candidates(a, b) == std::cmp::Ordering::Equal
}

const fn consumption_rank(c: JoinConsumptionState) -> u8 {
    match c {
        JoinConsumptionState::Unconsumed => 0,
        JoinConsumptionState::ConsumedByOtherRoot => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> EndpointSessionJoinLimits {
        grdr_model::session_join_limits().expect("embedded limits load")
    }

    fn ctx_for(host: HostSharingMode, catalogue_floor: Option<EvidenceGrade>) -> JoinContext {
        JoinContext::new(
            &limits(),
            host,
            catalogue_floor,
            "boot-shared".into(),
            "alice".into(),
            ProvenanceKind::ObservedKernel,
            ProcessRoleHint::AgentOrSubprocess,
        )
    }

    fn shared_host_ctx() -> JoinContext {
        ctx_for(HostSharingMode::SharedHostProcess, None)
    }

    #[test]
    fn default_floor_follows_the_host_kind_and_catalogue_overrides_it() {
        let isolated = ctx_for(HostSharingMode::IsolatedAgentTree, None);
        let shared = ctx_for(HostSharingMode::SharedHostProcess, None);
        assert_eq!(isolated.min_attribution_grade(), EvidenceGrade::Grade1);
        assert_eq!(shared.min_attribution_grade(), EvidenceGrade::Grade2);
        let pinned = ctx_for(
            HostSharingMode::SharedHostProcess,
            Some(EvidenceGrade::Grade3),
        );
        assert_eq!(pinned.min_attribution_grade(), EvidenceGrade::Grade3);
    }

    fn candidate(session_id: &str, key_kind: CorrelationKeyKind) -> JoinCandidate {
        JoinCandidate {
            session_id: session_id.into(),
            boot_id: "boot-shared".into(),
            key_kind,
            k4_strength: K4MatchStrength::PatternOnly,
            consumption: JoinConsumptionState::Unconsumed,
            start_delta_ms: 5,
            user_id: "alice".into(),
        }
    }

    #[test]
    fn shared_host_empty_candidates_return_undetermined() {
        assert_eq!(
            resolve_correlation_join(&[], &shared_host_ctx()),
            JoinResult::Unmatched {
                grade: EvidenceGrade::Grade0,
                actor_kind: SessionActorKind::Undetermined,
            }
        );
    }

    #[test]
    fn shared_host_k3_only_returns_undetermined() {
        let candidates = [candidate("sess-k3", CorrelationKeyKind::K3HookMetadata)];
        assert_eq!(
            resolve_correlation_join(&candidates, &shared_host_ctx()),
            JoinResult::Unmatched {
                grade: EvidenceGrade::Grade0,
                actor_kind: SessionActorKind::Undetermined,
            }
        );
    }

    #[test]
    fn shared_host_k6_only_returns_undetermined() {
        let candidates = [candidate(
            "sess-k6",
            CorrelationKeyKind::K6HeuristicFallback,
        )];
        assert_eq!(
            resolve_correlation_join(&candidates, &shared_host_ctx()),
            JoinResult::Unmatched {
                grade: EvidenceGrade::Grade0,
                actor_kind: SessionActorKind::Undetermined,
            }
        );
    }

    #[test]
    fn floor_comes_from_the_context_not_the_host_kind() {
        let candidates = [candidate("sess-k4", CorrelationKeyKind::K4ProcessLineage)];
        let classify = |provenance, min_attribution_grade| {
            let ctx = JoinContext {
                provenance,
                ..ctx_for(
                    HostSharingMode::SharedHostProcess,
                    Some(min_attribution_grade),
                )
            };
            match resolve_correlation_join(&candidates, &ctx) {
                JoinResult::Matched { actor_kind, .. } => actor_kind,
                other => panic!("expected a match, got {other:?}"),
            }
        };
        // Pattern-only K4 on an observed kernel process is grade 3: it meets a multiplexer floor.
        assert_eq!(
            classify(ProvenanceKind::ObservedKernel, EvidenceGrade::Grade3),
            SessionActorKind::Agent
        );
        // Observed-user evidence caps at grade 2: it clears a shared-host floor, not a multiplexer's.
        assert_eq!(
            classify(ProvenanceKind::ObservedUser, EvidenceGrade::Grade2),
            SessionActorKind::Agent
        );
        assert_eq!(
            classify(ProvenanceKind::ObservedUser, EvidenceGrade::Grade3),
            SessionActorKind::Undetermined
        );
    }

    #[test]
    fn shared_host_strong_corroboration_still_attributes_agent() {
        let candidates = [candidate("sess-k1", CorrelationKeyKind::K1WrapperEnv)];
        assert!(matches!(
            resolve_correlation_join(&candidates, &shared_host_ctx()),
            JoinResult::Matched {
                actor_kind: SessionActorKind::Agent,
                grade: EvidenceGrade::Grade4,
                ..
            }
        ));
    }

    #[test]
    fn grade0_and_uncorroborated_shared_host_below_grade2_return_undetermined() {
        for key_kind in [
            CorrelationKeyKind::K1WrapperEnv,
            CorrelationKeyKind::K2SocketToken,
            CorrelationKeyKind::K5CgroupKey,
            CorrelationKeyKind::K4ProcessLineage,
        ] {
            let candidates = [candidate("sess-shared", key_kind)];
            let reported_ctx = JoinContext {
                provenance: ProvenanceKind::Reported,
                ..shared_host_ctx()
            };
            assert!(matches!(
                resolve_correlation_join(&candidates, &reported_ctx),
                JoinResult::Matched {
                    grade: EvidenceGrade::Grade0,
                    actor_kind: SessionActorKind::Undetermined,
                    ..
                }
            ));

            let claimed_ctx = JoinContext {
                provenance: ProvenanceKind::Claimed,
                ..shared_host_ctx()
            };
            assert!(matches!(
                resolve_correlation_join(&candidates, &claimed_ctx),
                JoinResult::Matched {
                    grade: EvidenceGrade::Grade1,
                    actor_kind: SessionActorKind::Undetermined,
                    ..
                }
            ));
        }

        let isolated_reported = JoinContext {
            provenance: ProvenanceKind::Reported,
            ..ctx_for(HostSharingMode::IsolatedAgentTree, None)
        };
        assert!(matches!(
            resolve_correlation_join(
                &[candidate("sess-iso", CorrelationKeyKind::K1WrapperEnv)],
                &isolated_reported
            ),
            JoinResult::Matched {
                grade: EvidenceGrade::Grade0,
                actor_kind: SessionActorKind::Undetermined,
                ..
            }
        ));

        let isolated_claimed = JoinContext {
            provenance: ProvenanceKind::Claimed,
            ..ctx_for(HostSharingMode::IsolatedAgentTree, None)
        };
        assert!(matches!(
            resolve_correlation_join(
                &[candidate("sess-iso", CorrelationKeyKind::K1WrapperEnv)],
                &isolated_claimed
            ),
            JoinResult::Matched {
                grade: EvidenceGrade::Grade1,
                actor_kind: SessionActorKind::Agent,
                ..
            }
        ));

        let shared_observed_user = JoinContext {
            provenance: ProvenanceKind::ObservedUser,
            ..shared_host_ctx()
        };
        assert!(matches!(
            resolve_correlation_join(
                &[candidate(
                    "sess-shared-u",
                    CorrelationKeyKind::K4ProcessLineage
                )],
                &shared_observed_user
            ),
            JoinResult::Matched {
                grade: EvidenceGrade::Grade2,
                actor_kind: SessionActorKind::Agent,
                ..
            }
        ));
    }
}
