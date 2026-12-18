// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Protobuf frames between `grdr-daemon` and `grdr-uplink`: commands, and the events that carry
//! flush acknowledgements and check-in replies with their proof.

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UplinkCommandFrame {
    #[prost(string, tag = "1")]
    pub command_id: String,
    #[prost(string, tag = "2")]
    pub action: String,
    #[prost(string, tag = "3")]
    pub lane: String,
    #[prost(uint64, tag = "4")]
    pub seq_hint: u64,
    #[prost(bytes = "vec", tag = "5")]
    pub payload: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UplinkEventFrame {
    #[prost(string, tag = "1")]
    pub command_id: String,
    #[prost(string, tag = "2")]
    pub ack_lane: String,
    #[prost(uint64, tag = "3")]
    pub durable_through_seq: u64,
    #[prost(string, tag = "4")]
    pub durable_through_hash: String,
    #[prost(bytes = "vec", tag = "5")]
    pub checkin_blob: Vec<u8>,
    #[prost(string, tag = "6")]
    pub staged_manifest_path: String,
    #[prost(string, tag = "7")]
    pub degraded_reason: String,
    /// Response-key signature over `checkin_blob`, empty on every other event.
    #[prost(string, tag = "8")]
    pub checkin_signature_b64: String,
    /// Base64 JSON of the response key certificate that vouches for the signature.
    #[prost(string, tag = "9")]
    pub checkin_response_cert_b64: String,
    /// The `GRDR-<AREA>-<NNNN>` code of the failure `degraded_reason` describes, empty when the
    /// event reports no failure. Readers decide on the code, never on the text.
    #[prost(string, tag = "10")]
    pub error_code: String,
    /// The failure is one a retry cannot fix: the server refused the request, or its reply failed
    /// the pinned fleet trust.
    #[prost(bool, tag = "11")]
    pub refusal_final: bool,
}

/// Why a `check_in` command is sent, so non-join routine check-ins never re-present enrolment
/// credentials.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckinIntent {
    Join,
    #[default]
    Routine,
    Leave,
}

/// Typed `check_in` command payload carrying both the intent and the device check-in request.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UplinkCheckinCommand {
    pub intent: CheckinIntent,
    pub request: grdr_model::DeviceCheckinRequest,
}
