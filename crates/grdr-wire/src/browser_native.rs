// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The `hello`, `decide`, `verdict` and `event` messages a browser extension exchanges with the
//! native messaging host, and their length-prefixed JSON framing (`docs/design/17` section 4).

use std::fmt;

use grdr_fastpath::FastActionClass;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::browser_frames::{WireBrowser, WireBrowserEventKind};
use crate::codes::{CODE_WIRE_NATIVE_FRAME_CODEC, CODE_WIRE_NATIVE_FRAME_LIMIT};

pub const NATIVE_PROTOCOL_VERSION: u32 = 1;
/// The largest message a browser accepts from a native host; the host holds both directions to it.
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 1_048_576;
pub const NATIVE_FRAME_HEADER_LEN: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeBrowserTarget {
    Chrome,
    Edge,
    Firefox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeActionClass {
    NetRequest,
    LlmRequest,
    #[serde(rename = "mcp.call")]
    McpCall,
    CredUse,
    DataFlow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeVerdict {
    Allow,
    StepUp,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeEventKind {
    #[serde(rename = "upload")]
    Upload,
    #[serde(rename = "prompt")]
    Prompt,
    #[serde(rename = "mcp.call")]
    McpCall,
    #[serde(rename = "toolactivated")]
    ToolActivated,
    #[serde(rename = "toolcancel")]
    ToolCancel,
    #[serde(rename = "dnr.applied")]
    DnrApplied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeHelloRequest {
    pub protocol_version: u32,
    pub extension_version: String,
    pub browser: NativeBrowserTarget,
    #[serde(default)]
    pub organization_id: String,
}

/// What the extension learns about the machine's policy; it never receives the policy itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeHelloReply {
    pub protocol_version: u32,
    pub host_version: String,
    pub device_id: String,
    pub policy_revision: String,
    pub policy_epoch: u64,
    pub floor_digest: String,
    pub policy_digest: String,
    pub floor_signer_key_id: String,
    pub floor_signature_b64: String,
    pub fail_closed_on_degraded: bool,
    /// The person's language, read where the person runs; absent when the host cannot tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_locale: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeDecideRequest {
    pub request_id: String,
    #[serde(default)]
    pub budget_ms: u32,
    pub action_class: NativeActionClass,
    pub hostname: String,
    #[serde(default)]
    pub url_path: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub has_file_upload: bool,
    #[serde(default)]
    pub file_extensions: Vec<String>,
    #[serde(default)]
    pub secret_rule_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeVerdictReply {
    pub request_id: String,
    pub verdict: NativeVerdict,
    pub rule_id: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeEventMessage {
    pub event_id: String,
    pub kind: NativeEventKind,
    pub hostname: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    #[serde(default)]
    pub secret_rule_ids: Vec<String>,
    #[serde(default)]
    pub file_extensions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeEventAckReply {
    pub event_id: String,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeClientMessage {
    Hello(NativeHelloRequest),
    Decide(NativeDecideRequest),
    Event(NativeEventMessage),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeHostMessage {
    Hello(NativeHelloReply),
    Verdict(NativeVerdictReply),
    EventAck(NativeEventAckReply),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeFrameError {
    ZeroLength,
    FrameTooLarge { len: usize },
    Truncated { expected: usize, available: usize },
    Codec { detail: String },
}

impl NativeBrowserTarget {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Edge => "edge",
            Self::Firefox => "firefox",
        }
    }

    #[must_use]
    pub const fn to_wire(self) -> WireBrowser {
        match self {
            Self::Chrome => WireBrowser::Chrome,
            Self::Edge => WireBrowser::Edge,
            Self::Firefox => WireBrowser::Firefox,
        }
    }
}

impl NativeActionClass {
    #[must_use]
    pub const fn to_fast(self) -> FastActionClass {
        match self {
            Self::NetRequest => FastActionClass::NetRequest,
            Self::LlmRequest => FastActionClass::LlmRequest,
            Self::McpCall => FastActionClass::McpCall,
            Self::CredUse => FastActionClass::CredUse,
            Self::DataFlow => FastActionClass::DataFlow,
        }
    }
}

impl NativeEventKind {
    #[must_use]
    pub const fn to_wire(self) -> WireBrowserEventKind {
        match self {
            Self::Upload => WireBrowserEventKind::Upload,
            Self::Prompt => WireBrowserEventKind::Prompt,
            Self::McpCall => WireBrowserEventKind::McpCall,
            Self::ToolActivated => WireBrowserEventKind::ToolActivated,
            Self::ToolCancel => WireBrowserEventKind::ToolCancel,
            Self::DnrApplied => WireBrowserEventKind::DnrApplied,
        }
    }
}

impl NativeFrameError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ZeroLength | Self::FrameTooLarge { .. } => CODE_WIRE_NATIVE_FRAME_LIMIT,
            Self::Truncated { .. } | Self::Codec { .. } => CODE_WIRE_NATIVE_FRAME_CODEC,
        }
    }
}

impl fmt::Display for NativeFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.code();
        match self {
            Self::ZeroLength => write!(f, "{code}: native frame cannot be zero-length"),
            Self::FrameTooLarge { len } => write!(
                f,
                "{code}: native frame of {len} bytes exceeds the {MAX_NATIVE_MESSAGE_BYTES}-byte limit"
            ),
            Self::Truncated {
                expected,
                available,
            } => write!(
                f,
                "{code}: truncated native frame (expected {expected} bytes, have {available})"
            ),
            Self::Codec { detail } => write!(f, "{code}: invalid native frame JSON: {detail}"),
        }
    }
}

impl std::error::Error for NativeFrameError {}

pub fn encode_native_frame<T: Serialize>(message: &T) -> Result<Vec<u8>, NativeFrameError> {
    let payload = serde_json::to_vec(message).map_err(codec_error)?;
    check_payload_len(payload.len())?;
    let len = u32::try_from(payload.len())
        .map_err(|_| NativeFrameError::FrameTooLarge { len: payload.len() })?;
    let mut out = Vec::with_capacity(NATIVE_FRAME_HEADER_LEN.saturating_add(payload.len()));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decodes the first frame of `buf` and returns it with the number of bytes it used.
pub fn decode_native_frame<T: DeserializeOwned>(
    buf: &[u8],
) -> Result<(T, usize), NativeFrameError> {
    let truncated = |expected| NativeFrameError::Truncated {
        expected,
        available: buf.len(),
    };
    let header: [u8; NATIVE_FRAME_HEADER_LEN] = buf
        .get(..NATIVE_FRAME_HEADER_LEN)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| truncated(NATIVE_FRAME_HEADER_LEN))?;
    let payload_len = usize::try_from(u32::from_le_bytes(header)).unwrap_or(usize::MAX);
    check_payload_len(payload_len)?;
    let total = NATIVE_FRAME_HEADER_LEN.saturating_add(payload_len);
    let payload = buf
        .get(NATIVE_FRAME_HEADER_LEN..total)
        .ok_or_else(|| truncated(total))?;
    Ok((decode_native_payload(payload)?, total))
}

pub fn decode_native_payload<T: DeserializeOwned>(payload: &[u8]) -> Result<T, NativeFrameError> {
    check_payload_len(payload.len())?;
    serde_json::from_slice(payload).map_err(codec_error)
}

fn check_payload_len(len: usize) -> Result<(), NativeFrameError> {
    if len == 0 {
        return Err(NativeFrameError::ZeroLength);
    }
    if len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(NativeFrameError::FrameTooLarge { len });
    }
    Ok(())
}

fn codec_error(err: serde_json::Error) -> NativeFrameError {
    NativeFrameError::Codec {
        detail: err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello_request() -> NativeClientMessage {
        NativeClientMessage::Hello(NativeHelloRequest {
            protocol_version: NATIVE_PROTOCOL_VERSION,
            extension_version: "0.1.0".into(),
            browser: NativeBrowserTarget::Chrome,
            organization_id: "org-1".into(),
        })
    }

    #[test]
    fn a_client_message_survives_a_frame_round_trip() {
        let framed = encode_native_frame(&hello_request()).expect("encode");
        let (decoded, used): (NativeClientMessage, usize) =
            decode_native_frame(&framed).expect("decode");
        assert_eq!(used, framed.len());
        assert_eq!(decoded, hello_request());
    }

    #[test]
    fn a_host_reply_uses_snake_case_type_tags() {
        let ack = NativeHostMessage::EventAck(NativeEventAckReply {
            event_id: "e1".into(),
            accepted: true,
            attempt_id: None,
        });
        let framed = encode_native_frame(&ack).expect("encode");
        let body = std::str::from_utf8(framed.get(NATIVE_FRAME_HEADER_LEN..).expect("body"))
            .expect("utf8");
        assert!(body.contains(r#""type":"event_ack""#), "{body}");
    }

    #[test]
    fn a_decide_request_ignores_fields_the_host_does_not_know() {
        let raw = br#"{"type":"decide","request_id":"r1","action_class":"mcp.call","hostname":"h","annotations":{"a":1}}"#;
        let message: NativeClientMessage = decode_native_payload(raw).expect("decode");
        let NativeClientMessage::Decide(decide) = message else {
            panic!("expected decide");
        };
        assert_eq!(decide.action_class, NativeActionClass::McpCall);
        assert_eq!(decide.budget_ms, 0);
    }

    #[test]
    fn zero_oversize_and_truncated_frames_are_refused_with_codes() {
        let zero = [0u8; NATIVE_FRAME_HEADER_LEN];
        let err = decode_native_frame::<NativeClientMessage>(&zero).expect_err("zero");
        assert_eq!(err.code(), CODE_WIRE_NATIVE_FRAME_LIMIT);

        let too_big = u32::try_from(MAX_NATIVE_MESSAGE_BYTES.saturating_add(1))
            .unwrap_or(u32::MAX)
            .to_le_bytes();
        let err = decode_native_frame::<NativeClientMessage>(&too_big).expect_err("big");
        assert_eq!(err.code(), CODE_WIRE_NATIVE_FRAME_LIMIT);

        let mut cut = encode_native_frame(&hello_request()).expect("encode");
        cut.truncate(cut.len().saturating_sub(3));
        let err = decode_native_frame::<NativeClientMessage>(&cut).expect_err("cut");
        assert_eq!(err.code(), CODE_WIRE_NATIVE_FRAME_CODEC);
    }

    #[test]
    fn malformed_json_is_a_codec_error() {
        let err = decode_native_payload::<NativeClientMessage>(b"{not json").expect_err("codec");
        assert!(matches!(err, NativeFrameError::Codec { .. }));
        assert_eq!(err.code(), CODE_WIRE_NATIVE_FRAME_CODEC);
    }
}
