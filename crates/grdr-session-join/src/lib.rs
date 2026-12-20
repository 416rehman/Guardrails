// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Rule-free session, process, effect, and hook correlation (`docs/design/06`).

pub mod graph;
pub mod hops;
mod hops_basis;
pub mod join;
pub mod k_join;
mod k_join_rank;
pub mod lifecycle;
pub mod outward;
pub mod reconcile;
pub mod shared_host;
mod shared_host_join;
pub mod spill;

pub use graph::{
    ChildSessionSpawnPlan, ChildSpawnRequest, EdgeKind, GraphNodeKind, LineageBreakKind,
    LineageEdge, LineageGraph, try_format_outward_identity,
};
pub use hops::{
    ActorDetermination, ActorOriginCandidate, ActorResolutionInput, AttributionHopsPack,
    BasisEvidenceItem, BasisValue, HopMediationState, HopObservation, HopResolution, HopRuleSpec,
    HumanDisqualifier, SensorScopeVisibility, compute_attribution_score, determine_actor_kind,
    evaluate_hop, provenance_floor_met, resolve_basis_grade,
};
pub use join::{
    AttributionRecord, CorrelationKeyKind, EvidenceGrade, HostSharingMode, JoinCandidate,
    JoinConsumptionState, JoinContext, JoinResult, K4MatchStrength, ProcessRoleHint,
    ProvenanceKind, SessionActorKind, grade_for_evidence, resolve_correlation_join,
    satisfies_unless_floor, supersede_attribution,
};
pub use k_join::{
    EffectJoinOutcome, EffectOriginRole, ExpectationConsumption, ExpectationMultiplicity,
    HostExclusivity, K4MatchKind, ObservedEffect, ProcessKey, ToolExpectation, UnboundEffectClass,
    resolve_effect_join,
};
pub use lifecycle::{
    ClaimClosureState, LineageDepthConstraints, SessionCloseTrigger, SessionLifecyclePhase,
    SessionRecord, SessionRegistry, StartBasis,
};
pub use outward::{
    GitNotesPushAssessment, GitOutwardReceipt, OutwardGrade, OutwardLaunchTags,
    assess_git_notes_push, build_git_outward_receipt, format_session_pseudonym_sp,
    outward_launch_tags,
};
pub use reconcile::{
    DivergenceKind, HookObservation, HousekeepingCalibration, ReconciliationFinding,
    ReconciliationInput, ReconciliationV2Input, SensorObservation, SessionTelemetryAnomaly,
    reconcile_session_evidence, reconcile_session_evidence_v2,
};
pub use shared_host::{
    AttributionEvaluationResult, AttributionScope, HostAttributionPolicy, SharedHostBindingMode,
    SharedHostEffectInput, evaluate_effect_attribution, evaluate_effect_attribution_indexed,
};
pub use shared_host_join::SharedHostExpectationIndex;
pub use spill::{RefuseSpill, embedded_session_limits};
