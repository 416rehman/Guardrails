// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Verdict-free protobuf and ProtoJSON schema codecs for `grdr.kit.v1alpha1` (`ADR-0058`).

use prost::Message as _;

pub mod common;
pub mod event_details;
pub mod kit;
pub mod kit_enums;
mod kit_event_serde;
pub mod serde_kit;
pub mod serde_time;

pub use common::{
    ActionOutcome, ActionPhase, CaptureLevelWire, ChannelKind, ControlPoint, ExecutableRef,
    GapReason, PathClass, PathRef, ProvenanceKind, Redaction,
};
pub use event_details::{CredAction, ExecAction, FileAction, McpAction, NetAction, Source};
pub use kit::{
    AgentDetected, AgentRemoved, FileAccess, KitEnvelope, KitEvent, KitHealth, KitIdentity,
    KitSourceGap, McpCall, NetworkEgress, PromptSubmitted, SecretAccess, SessionEnded,
    SessionStarted, ToolCall, kit_event,
};
pub use kit_enums::{
    AgentDiscoveryKind, AgentRemovalReason, CredentialClass, FileAccessOperation, KitHealthKind,
    KitSourceDegradationReason, KitSourceStatus, McpMethod, NetworkEgressKind, SecretStoreKind,
    SessionEndReason, SessionStartReason,
};
pub use serde_time::ProtoTimestamp;

/// Current published `grdr.kit.v1alpha1` schema revision number (`D-71`).
pub const KIT_SCHEMA_REV: u32 = 1;

/// Codec errors returned when encoding or decoding `grdr.kit.v1alpha1.KitEvent` messages.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KitSchemaError {
    /// Binary protobuf decoding failed (`GRDR-KITSCHEMA-0001`).
    #[error("GRDR-KITSCHEMA-0001: invalid kit protobuf payload: {0}")]
    DecodeProto(String),
    /// ProtoJSON encoding or decoding failed (`GRDR-KITSCHEMA-0002`).
    #[error("GRDR-KITSCHEMA-0002: invalid kit ProtoJSON payload: {0}")]
    ProtoJson(String),
}

impl KitEvent {
    /// Encodes this [`KitEvent`] as canonical binary protobuf bytes.
    #[must_use]
    pub fn encode_proto(&self) -> Vec<u8> {
        self.encode_to_vec()
    }

    /// Decodes a [`KitEvent`] from canonical binary protobuf bytes.
    pub fn decode_proto(bytes: &[u8]) -> Result<Self, KitSchemaError> {
        <Self as prost::Message>::decode(bytes)
            .map_err(|err| KitSchemaError::DecodeProto(err.to_string()))
    }

    /// Encodes this [`KitEvent`] using the `design/04` section 15 ProtoJSON profile
    /// (`wire_name` enums, string IDs/digests, RFC 3339 UTC nanosecond timestamps).
    pub fn to_proto_json(&self) -> Result<String, KitSchemaError> {
        serde_json::to_string(self).map_err(|err| KitSchemaError::ProtoJson(err.to_string()))
    }

    /// Decodes a [`KitEvent`] from its ProtoJSON representation.
    pub fn from_proto_json(raw: &str) -> Result<Self, KitSchemaError> {
        serde_json::from_str(raw).map_err(|err| KitSchemaError::ProtoJson(err.to_string()))
    }
}
