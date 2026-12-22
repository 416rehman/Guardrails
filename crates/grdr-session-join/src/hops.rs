// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Doc 06 `attribution-hops` pack loader and cross-process hop mediation evaluator (`docs/design/06`).

use std::sync::OnceLock;

use grdr_discover::yaml::{YamlValue, parse_yaml};
use grdr_model::{CodedError, Mode};
use serde::{Deserialize, Serialize};

use super::graph::EdgeKind;
use super::join::EvidenceGrade;

pub use super::hops_basis::{
    ActorDetermination, ActorOriginCandidate, ActorResolutionInput, BasisEvidenceItem, BasisValue,
    HumanDisqualifier, compute_attribution_score, determine_actor_kind, provenance_floor_met,
    resolve_basis_grade,
};

const EMBEDDED_HOPS_YAML: &str = include_str!("../../../packs/catalogue/attribution-hops.yaml");

static HOPS_PACK_CACHE: OnceLock<Option<AttributionHopsPack>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HopMediationState {
    Mediated,
    #[default]
    UnmediatedSingleSession,
    UnmediatedMultiSessionConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorScopeVisibility {
    #[default]
    FullHostAndVm,
    HostOnlyNoVmSensor,
}

// grdr:allow-s4 Independent declarative YAML flags for hop mediation behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HopRuleSpec {
    pub id: String,
    pub aliases: Vec<String>,
    pub elevates: bool,
    pub requires_elevate_decision: bool,
    pub broker_executables: Vec<String>,
    pub socket_patterns: Vec<String>,
    pub mediated_env_vars: Vec<String>,
    pub mediated_grade: u8,
    pub mediated_basis: BasisValue,
    pub unmediated_grade: u8,
    pub unmediated_basis: BasisValue,
    pub edge_kind: EdgeKind,
    pub min_sensor_tier: u8,
    pub requires_vm_guest_sensor_on_non_linux: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributionHopsPack {
    pub default_window_ms: u64,
    pub hops: Vec<HopRuleSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HopObservation {
    pub hop_id_or_exec: String,
    pub mediation: HopMediationState,
    pub host_sensor_tier: u8,
    pub scope_visibility: SensorScopeVisibility,
    pub elevate_decided_mode: Option<Mode>,
    pub host_os: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HopResolution {
    pub hop_id: String,
    pub edge_kind: Option<EdgeKind>,
    pub basis: BasisValue,
    pub grade: EvidenceGrade,
    pub requires_elevate_decision: bool,
    pub undeclared_elevate_hop: bool,
    pub coverage_gap_reason: Option<String>,
}

impl AttributionHopsPack {
    pub fn embedded() -> Result<&'static Self, CodedError> {
        HOPS_PACK_CACHE
            .get_or_init(|| Self::from_yaml_str(EMBEDDED_HOPS_YAML).ok())
            .as_ref()
            .ok_or_else(|| hop_err("embedded attribution-hops pack invalid"))
    }

    pub fn from_yaml_str(raw: &str) -> Result<Self, CodedError> {
        let doc = parse_yaml(raw).map_err(|e| hop_err(e.to_string()))?;
        let root = doc
            .as_map()
            .ok_or_else(|| hop_err("attribution-hops root must be a YAML map"))?;
        let default_window_ms = root
            .get("default_window_ms")
            .and_then(YamlValue::as_i64)
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(5_000);
        let hops_seq = root
            .get("hops")
            .and_then(YamlValue::as_seq)
            .ok_or_else(|| hop_err("attribution-hops missing `hops` list"))?;
        let mut hops = Vec::with_capacity(hops_seq.len());
        for entry in hops_seq {
            let map = entry
                .as_map()
                .ok_or_else(|| hop_err("hop entry must be a YAML map"))?;
            let id = req_hop_str(map, "id")?;
            let edge_kind = match req_hop_str(map, "edge_kind")?.as_str() {
                "brokered" => EdgeKind::Brokered,
                "ipc" => EdgeKind::Ipc,
                "influenced-by" => EdgeKind::InfluencedBy,
                other => return Err(hop_err(format!("unsupported hop edge_kind `{other}`"))),
            };
            hops.push(HopRuleSpec {
                id,
                aliases: str_seq(map, "aliases"),
                elevates: map
                    .get("elevates")
                    .and_then(YamlValue::as_bool)
                    .unwrap_or(false),
                requires_elevate_decision: map
                    .get("requires_elevate_decision")
                    .and_then(YamlValue::as_bool)
                    .unwrap_or(false),
                broker_executables: str_seq(map, "broker_executables"),
                socket_patterns: str_seq(map, "socket_patterns"),
                mediated_env_vars: str_seq(map, "mediated_env_vars"),
                mediated_grade: validated_u8_grade(map, "mediated_grade", 1)?,
                mediated_basis: BasisValue::from_yaml_str(&req_hop_str(map, "mediated_basis")?)?,
                unmediated_grade: validated_u8_grade(map, "unmediated_grade", 1)?,
                unmediated_basis: BasisValue::from_yaml_str(&req_hop_str(
                    map,
                    "unmediated_basis",
                )?)?,
                edge_kind,
                min_sensor_tier: u8_field(map, "min_sensor_tier", 1),
                requires_vm_guest_sensor_on_non_linux: map
                    .get("requires_vm_guest_sensor_on_non_linux")
                    .and_then(YamlValue::as_bool)
                    .unwrap_or(false),
            });
        }
        Ok(Self {
            default_window_ms,
            hops,
        })
    }

    #[must_use]
    pub fn resolve(&self, name_or_exec: &str) -> Option<&HopRuleSpec> {
        let needle = name_or_exec.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return None;
        }
        self.hops.iter().find(|h| {
            h.id.eq_ignore_ascii_case(&needle)
                || h.aliases.iter().any(|a| a.eq_ignore_ascii_case(&needle))
                || h.broker_executables
                    .iter()
                    .any(|exe| exe.eq_ignore_ascii_case(&needle))
        })
    }
}

#[must_use]
pub fn evaluate_hop(spec: &HopRuleSpec, obs: &HopObservation) -> HopResolution {
    if obs.host_sensor_tier < spec.min_sensor_tier {
        return HopResolution {
            hop_id: spec.id.clone(),
            edge_kind: None,
            basis: spec.unmediated_basis,
            grade: EvidenceGrade::Grade0,
            requires_elevate_decision: spec.requires_elevate_decision,
            undeclared_elevate_hop: spec.requires_elevate_decision
                && obs.elevate_decided_mode.is_none(),
            coverage_gap_reason: Some(format!(
                "sensor tier {} below required tier {} for `{}` hop",
                obs.host_sensor_tier, spec.min_sensor_tier, spec.id
            )),
        };
    }

    let undeclared_elevate = spec.requires_elevate_decision && obs.elevate_decided_mode.is_none();
    match obs.mediation {
        HopMediationState::Mediated => {
            let observed_os = obs.host_os.as_deref().unwrap_or(std::env::consts::OS);
            let gap = (spec.requires_vm_guest_sensor_on_non_linux
                && obs.scope_visibility == SensorScopeVisibility::HostOnlyNoVmSensor
                && !observed_os.eq_ignore_ascii_case("linux"))
            .then(|| "far-side container VM requires in-guest sensor".to_string());
            HopResolution {
                hop_id: spec.id.clone(),
                edge_kind: Some(spec.edge_kind),
                basis: spec.mediated_basis,
                grade: grade_from_u8(spec.mediated_grade),
                requires_elevate_decision: spec.requires_elevate_decision,
                undeclared_elevate_hop: undeclared_elevate,
                coverage_gap_reason: gap,
            }
        }
        HopMediationState::UnmediatedMultiSessionConflict => HopResolution {
            hop_id: spec.id.clone(),
            edge_kind: Some(spec.edge_kind),
            basis: BasisValue::Timing,
            grade: EvidenceGrade::Grade0,
            requires_elevate_decision: spec.requires_elevate_decision,
            undeclared_elevate_hop: undeclared_elevate,
            coverage_gap_reason: Some(
                "multiple sessions contacted unmediated broker in window".to_string(),
            ),
        },
        HopMediationState::UnmediatedSingleSession => HopResolution {
            hop_id: spec.id.clone(),
            edge_kind: Some(spec.edge_kind),
            basis: spec.unmediated_basis,
            grade: grade_from_u8(spec.unmediated_grade),
            requires_elevate_decision: spec.requires_elevate_decision,
            undeclared_elevate_hop: undeclared_elevate,
            coverage_gap_reason: None,
        },
    }
}

const fn grade_from_u8(raw: u8) -> EvidenceGrade {
    match raw {
        4 => EvidenceGrade::Grade4,
        3 => EvidenceGrade::Grade3,
        2 => EvidenceGrade::Grade2,
        1 => EvidenceGrade::Grade1,
        _ => EvidenceGrade::Grade0,
    }
}

pub(crate) fn hop_err(detail: impl Into<String>) -> CodedError {
    CodedError::new(
        "GRDR-SESS-0004",
        detail,
        "Verify packs/catalogue/attribution-hops.yaml schema and fields.",
    )
}

fn req_hop_str(
    map: &std::collections::BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<String, CodedError> {
    map.get(key)
        .and_then(YamlValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| hop_err(format!("missing hop string field `{key}`")))
}

fn str_seq(map: &std::collections::BTreeMap<String, YamlValue>, key: &str) -> Vec<String> {
    map.get(key)
        .and_then(YamlValue::as_seq)
        .map(|s| {
            s.iter()
                .filter_map(YamlValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn validated_u8_grade(
    map: &std::collections::BTreeMap<String, YamlValue>,
    key: &str,
    default: u8,
) -> Result<u8, CodedError> {
    match map.get(key) {
        None => Ok(default),
        Some(v) => {
            let n = v
                .as_i64()
                .ok_or_else(|| hop_err(format!("hop field `{key}` must be an integer 0..=4")))?;
            if !(0..=4).contains(&n) {
                return Err(hop_err(format!(
                    "hop field `{key}` out of range 0..=4: {n}"
                )));
            }
            Ok(u8::try_from(n).unwrap_or(default))
        }
    }
}

fn u8_field(map: &std::collections::BTreeMap<String, YamlValue>, key: &str, default: u8) -> u8 {
    map.get(key)
        .and_then(YamlValue::as_i64)
        .and_then(|v| u8::try_from(v).ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::join::{ProvenanceKind, SessionActorKind};

    #[test]
    fn basis_provenance_floors_and_hops_and_human_entry_gates_hold() {
        let pack = AttributionHopsPack::embedded().expect("hops pack loads");
        assert!(pack.resolve("docker").is_some());
        assert!(pack.resolve("svchost.exe").is_some());

        let docker = pack.resolve("docker").unwrap();
        let mac_gap = evaluate_hop(
            docker,
            &HopObservation {
                hop_id_or_exec: "docker".into(),
                mediation: HopMediationState::Mediated,
                host_sensor_tier: 2,
                scope_visibility: SensorScopeVisibility::HostOnlyNoVmSensor,
                elevate_decided_mode: Some(Mode::Block),
                host_os: Some("macos".into()),
            },
        );
        assert!(mac_gap.coverage_gap_reason.is_some());
        let linux_no_gap = evaluate_hop(
            docker,
            &HopObservation {
                host_os: Some("linux".into()),
                mediation: HopMediationState::Mediated,
                host_sensor_tier: 2,
                scope_visibility: SensorScopeVisibility::HostOnlyNoVmSensor,
                elevate_decided_mode: Some(Mode::Block),
                ..HopObservation::default()
            },
        );
        assert!(linux_no_gap.coverage_gap_reason.is_none());

        assert!(
            AttributionHopsPack::from_yaml_str(
                "hops:\n  - id: bad\n    mediated_grade: 9\n    mediated_basis: exec-tag\n    unmediated_basis: brokered\n    edge_kind: brokered\n"
            )
            .is_err()
        );

        let launchd = pack.resolve("launchd-xpc").unwrap();
        let mac_t2 = evaluate_hop(
            launchd,
            &HopObservation {
                hop_id_or_exec: "osascript".into(),
                mediation: HopMediationState::UnmediatedSingleSession,
                host_sensor_tier: 2,
                scope_visibility: SensorScopeVisibility::FullHostAndVm,
                elevate_decided_mode: None,
                host_os: None,
            },
        );
        assert!(mac_t2.edge_kind.is_none());
        assert!(mac_t2.coverage_gap_reason.is_some());

        let user_exec_tag = BasisEvidenceItem {
            basis: BasisValue::ExecTag,
            provenance: ProvenanceKind::ObservedUser,
            consistency_valid: true,
            is_registered_stamp: false,
            heuristic_weight: 95,
            session_id: None,
        };
        assert!(!provenance_floor_met(&user_exec_tag));
        let (g, _, _) = resolve_basis_grade(&[user_exec_tag]);
        assert_eq!(g, EvidenceGrade::Grade0);

        let broker_opened = determine_actor_kind(&ActorResolutionInput {
            origin_candidate: ActorOriginCandidate::InteractiveHumanEntry,
            human_disqualifiers: [HumanDisqualifier::EntryOpenedByBroker]
                .into_iter()
                .collect(),
            candidate_sessions: vec!["s1".into(), "s2".into(), "s3".into(), "s4".into()],
            ..ActorResolutionInput::default()
        });
        assert_eq!(broker_opened.actor_kind, SessionActorKind::Undetermined);
        assert_eq!(broker_opened.candidate_sessions_local.len(), 3);
        assert!(!BasisValue::DeclaredOnly.may_appear_in_unless());
        assert!(!BasisValue::Influenced.may_appear_in_unless());
    }
}
