// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::sha256_hex;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{ActionClass, ControlPoint};

const TARGET_FINGERPRINT_PREFIX: &str = "sha256:";

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SpanKind {
    InvokeAgent,
    Chat,
    #[default]
    ExecuteTool,
    McpCall,
    OsEffect,
    SubagentSpawn,
    Compaction,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceSource {
    Claimed,
    Observed,
    Mediated,
    Reconciled,
    #[default]
    #[serde(other)]
    Unverified,
}

/// The Kubernetes identity of a container-origin action. The node
/// that observed it is the device; the pod is a workload on that device, never a device itself.
/// `pod_uid` identifies the pod; `pod` is its name, which repeats across restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workload {
    pub cluster: String,
    #[serde(default)]
    pub cluster_uid: String,
    pub node: String,
    pub namespace: String,
    pub pod: String,
    #[serde(default)]
    pub pod_uid: String,
    pub container_name: String,
    pub container_id: String,
    pub image_digest: String,
    pub runtime_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spiffe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecondaryAction {
    pub command: String,
    pub action_class: ActionClass,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionAttempt {
    pub id: String,
    pub session_id: String,
    pub device_id: String,
    pub device_name: String,
    pub agent_name: String,
    pub action_class: ActionClass,
    pub control_point: ControlPoint,
    pub target: String,
    pub summary: String,
    pub timestamp: Timestamp,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub user_display: Option<String>,
    #[serde(default = "default_turn_index")]
    pub turn_index: u32,
    #[serde(default)]
    pub span_id: Option<String>,
    #[serde(default)]
    pub parent_span_id: Option<String>,
    #[serde(default)]
    pub span_kind: SpanKind,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub provenance: ProvenanceSource,
    #[serde(default)]
    pub secondary_actions: Vec<SecondaryAction>,
    #[serde(default)]
    pub skill_used: Option<String>,
    #[serde(default)]
    pub compaction: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<Box<Workload>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}

impl ProvenanceSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Claimed => "claimed",
            Self::Observed => "observed",
            Self::Mediated => "mediated",
            Self::Reconciled => "reconciled",
        }
    }

    #[must_use]
    pub const fn evidence_grade(self) -> u8 {
        match self {
            Self::Unverified => 0,
            Self::Claimed => 1,
            Self::Observed | Self::Mediated | Self::Reconciled => 2,
        }
    }

    #[must_use]
    pub const fn from_verified_source(source: ControlPoint) -> Self {
        match source {
            ControlPoint::Sensor => Self::Observed,
            ControlPoint::McpBroker | ControlPoint::Proxy | ControlPoint::Gateway => Self::Mediated,
            ControlPoint::Hook | ControlPoint::Connector => Self::Claimed,
            ControlPoint::Sandbox | ControlPoint::Browser => Self::Unverified,
        }
    }
}

impl Default for ActionAttempt {
    fn default() -> Self {
        Self {
            id: String::new(),
            session_id: String::new(),
            device_id: String::new(),
            device_name: String::new(),
            agent_name: String::new(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: String::new(),
            summary: String::new(),
            timestamp: Timestamp::UNIX_EPOCH,
            user_id: None,
            user_display: None,
            turn_index: default_turn_index(),
            span_id: None,
            parent_span_id: None,
            span_kind: SpanKind::ExecuteTool,
            duration_ms: 0,
            provenance: ProvenanceSource::default(),
            secondary_actions: Vec::new(),
            skill_used: None,
            compaction: false,
            workload: None,
            attributes: BTreeMap::new(),
        }
    }
}

#[must_use]
pub fn receipt_target_fingerprint(target: &str) -> String {
    let hex = sha256_hex(format!("grdr.target.v1\0{target}").as_bytes());
    format!("{TARGET_FINGERPRINT_PREFIX}{hex}")
}

/// True when a receipt carries the fingerprint of its target rather than the target.
#[must_use]
pub fn is_target_fingerprint(target: &str) -> bool {
    target
        .strip_prefix(TARGET_FINGERPRINT_PREFIX)
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn default_turn_index() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto_conv::{proto_to_provenance, provenance_to_proto};

    #[test]
    fn missing_and_unknown_provenance_are_unverified() {
        let mut step = serde_json::to_value(ActionAttempt::default()).unwrap();
        step.as_object_mut().unwrap().remove("provenance");
        assert_eq!(
            serde_json::from_value::<ActionAttempt>(step.clone())
                .unwrap()
                .provenance,
            ProvenanceSource::Unverified
        );
        step["provenance"] = serde_json::json!("future_source");
        assert_eq!(
            serde_json::from_value::<ActionAttempt>(step)
                .unwrap()
                .provenance,
            ProvenanceSource::Unverified
        );
        assert_eq!(proto_to_provenance(0.into()), ProvenanceSource::Unverified);
        assert_eq!(
            proto_to_provenance(i32::MAX.into()),
            ProvenanceSource::Unverified
        );
        assert_eq!(
            proto_to_provenance(provenance_to_proto(ProvenanceSource::Observed)),
            ProvenanceSource::Observed
        );
    }
}
