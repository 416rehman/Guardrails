// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Doc 06 basis provenance floors, attribution score calculus, and actor kind resolution.

use std::collections::BTreeSet;

use grdr_model::CodedError;
use serde::{Deserialize, Serialize};

use super::hops::hop_err;
use super::join::{EvidenceGrade, ProvenanceKind, SessionActorKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BasisValue {
    OsPrincipal,
    SessionCredential,
    SessionContainer,
    ExecTag,
    HumanEntry,
    SystemPrincipal,
    DeclaredMatched,
    DeclaredOnly,
    Lineage,
    Brokered,
    Connector,
    Traffic,
    Timing,
    Influenced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorOriginCandidate {
    ServiceOrComponent,
    SessionOrAgentHost,
    InteractiveHumanEntry,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanDisqualifier {
    AncestorIsSessionOrAgentHost,
    EntryOpenedByBroker,
    SyntheticOrUiActTarget,
    CarriesExecTag,
    ReachedByBrokerOrIpcEdge,
    SensorBlindToBrokerOrIpc,
    NonHumanPrincipal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasisEvidenceItem {
    pub basis: BasisValue,
    pub provenance: ProvenanceKind,
    pub consistency_valid: bool,
    pub is_registered_stamp: bool,
    pub heuristic_weight: u8,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorResolutionInput {
    pub attribution_grade: EvidenceGrade,
    pub min_attribution_grade: EvidenceGrade,
    pub origin_candidate: ActorOriginCandidate,
    pub human_disqualifiers: BTreeSet<HumanDisqualifier>,
    pub candidate_sessions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorDetermination {
    pub actor_kind: SessionActorKind,
    pub added_basis: Option<BasisValue>,
    pub candidate_sessions_local: Vec<String>,
}

impl Default for ActorResolutionInput {
    fn default() -> Self {
        Self {
            attribution_grade: EvidenceGrade::Grade0,
            min_attribution_grade: EvidenceGrade::Grade1,
            origin_candidate: ActorOriginCandidate::Other,
            human_disqualifiers: BTreeSet::new(),
            candidate_sessions: Vec::new(),
        }
    }
}

impl BasisValue {
    #[must_use]
    pub const fn max_grade(self) -> EvidenceGrade {
        match self {
            Self::OsPrincipal | Self::SessionCredential => EvidenceGrade::Grade4,
            Self::SessionContainer | Self::ExecTag | Self::HumanEntry | Self::SystemPrincipal => {
                EvidenceGrade::Grade3
            }
            Self::DeclaredMatched => EvidenceGrade::Grade2,
            Self::DeclaredOnly | Self::Lineage | Self::Brokered | Self::Connector => {
                EvidenceGrade::Grade1
            }
            Self::Traffic | Self::Timing | Self::Influenced => EvidenceGrade::Grade0,
        }
    }

    #[must_use]
    pub const fn may_appear_in_unless(self) -> bool {
        !matches!(
            self,
            Self::DeclaredOnly | Self::Traffic | Self::Timing | Self::Influenced
        )
    }

    #[must_use]
    pub const fn counts_toward_grade(self) -> bool {
        !matches!(self, Self::Influenced)
    }

    pub(crate) fn from_yaml_str(raw: &str) -> Result<Self, CodedError> {
        match raw.trim() {
            "os-principal" => Ok(Self::OsPrincipal),
            "session-credential" => Ok(Self::SessionCredential),
            "session-container" => Ok(Self::SessionContainer),
            "exec-tag" => Ok(Self::ExecTag),
            "human-entry" => Ok(Self::HumanEntry),
            "system-principal" => Ok(Self::SystemPrincipal),
            "declared-matched" => Ok(Self::DeclaredMatched),
            "declared-only" => Ok(Self::DeclaredOnly),
            "lineage" => Ok(Self::Lineage),
            "brokered" => Ok(Self::Brokered),
            "connector" => Ok(Self::Connector),
            "traffic" => Ok(Self::Traffic),
            "timing" => Ok(Self::Timing),
            "influenced" => Ok(Self::Influenced),
            other => Err(hop_err(format!("unknown attribution basis `{other}`"))),
        }
    }
}

#[must_use]
pub fn provenance_floor_met(item: &BasisEvidenceItem) -> bool {
    if !item.consistency_valid {
        return false;
    }
    match item.basis {
        BasisValue::OsPrincipal | BasisValue::HumanEntry | BasisValue::SessionContainer => {
            matches!(
                item.provenance,
                ProvenanceKind::ObservedKernel | ProvenanceKind::Mediated
            )
        }
        BasisValue::SessionCredential => matches!(item.provenance, ProvenanceKind::Mediated),
        BasisValue::ExecTag => {
            item.is_registered_stamp
                || matches!(
                    item.provenance,
                    ProvenanceKind::ObservedKernel | ProvenanceKind::Mediated
                )
        }
        BasisValue::SystemPrincipal
        | BasisValue::DeclaredMatched
        | BasisValue::Lineage
        | BasisValue::Brokered
        | BasisValue::Influenced => matches!(
            item.provenance,
            ProvenanceKind::ObservedKernel
                | ProvenanceKind::Mediated
                | ProvenanceKind::ObservedUser
        ),
        BasisValue::DeclaredOnly
        | BasisValue::Connector
        | BasisValue::Traffic
        | BasisValue::Timing => true,
    }
}

#[must_use]
pub fn resolve_basis_grade(
    items: &[BasisEvidenceItem],
) -> (EvidenceGrade, Option<BasisValue>, BTreeSet<BasisValue>) {
    let mut best_grade = EvidenceGrade::Grade0;
    let mut best_basis = None;
    let mut active_basis = BTreeSet::new();

    for item in items {
        if !provenance_floor_met(item) {
            continue;
        }
        active_basis.insert(item.basis);
        if !item.basis.counts_toward_grade() {
            continue;
        }
        let g = item.basis.max_grade();
        if best_basis.is_none() || g > best_grade {
            best_grade = g;
            best_basis = Some(item.basis);
        }
    }
    (best_grade, best_basis, active_basis)
}

#[must_use]
pub fn compute_attribution_score(items: &[BasisEvidenceItem], edge_weights_pct: &[u8]) -> u8 {
    let base = items
        .iter()
        .filter(|i| provenance_floor_met(i) && i.basis.counts_toward_grade())
        .map(|i| u64::from(i.heuristic_weight.min(100)))
        .max()
        .unwrap_or(0);
    let score = edge_weights_pct.iter().fold(base, |acc, w| {
        acc.saturating_mul(u64::from((*w).min(100)))
            .checked_div(100)
            .unwrap_or(0)
    });
    u8::try_from(score.min(100)).unwrap_or(100)
}

#[must_use]
pub fn determine_actor_kind(input: &ActorResolutionInput) -> ActorDetermination {
    if input.origin_candidate == ActorOriginCandidate::ServiceOrComponent {
        return ActorDetermination {
            actor_kind: SessionActorKind::System,
            added_basis: Some(BasisValue::SystemPrincipal),
            candidate_sessions_local: Vec::new(),
        };
    }
    if input.attribution_grade >= input.min_attribution_grade
        && !input.candidate_sessions.is_empty()
    {
        return ActorDetermination {
            actor_kind: SessionActorKind::Agent,
            added_basis: None,
            candidate_sessions_local: Vec::new(),
        };
    }
    if input.origin_candidate == ActorOriginCandidate::InteractiveHumanEntry
        && input.human_disqualifiers.is_empty()
    {
        return ActorDetermination {
            actor_kind: SessionActorKind::Human,
            added_basis: Some(BasisValue::HumanEntry),
            candidate_sessions_local: Vec::new(),
        };
    }
    let bounded_candidates = input.candidate_sessions.iter().take(3).cloned().collect();
    ActorDetermination {
        actor_kind: SessionActorKind::Undetermined,
        added_basis: None,
        candidate_sessions_local: bounded_candidates,
    }
}
