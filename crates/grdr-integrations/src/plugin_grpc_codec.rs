// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Length-prefixed gRPC frame encoding, metadata status checks, and plugin text sanitization.

use bytes::{BufMut, Bytes, BytesMut};
use http::HeaderMap;
use prost::Message;

use crate::IntegrationError;

pub(crate) const GRPC_HEADER_LEN: usize = 5;
pub(crate) const CONTENT_TYPE_GRPC: &str = "application/grpc";

pub fn sanitize_plugin_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !is_bidi_or_invisible_format(*c))
        .take(max_chars)
        .collect()
}

const fn is_bidi_or_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

pub fn encode_grpc_frame<M: Message>(
    msg: &M,
    max_message_bytes: usize,
) -> Result<Bytes, IntegrationError> {
    let encoded_len = msg.encoded_len();
    if encoded_len > max_message_bytes {
        return Err(IntegrationError::PluginRpc(format!(
            "encoded message size {encoded_len} exceeds limit {max_message_bytes}"
        )));
    }
    let len_u32 = u32::try_from(encoded_len)
        .map_err(|_| IntegrationError::PluginRpc("encoded message length overflow".into()))?;
    let total = GRPC_HEADER_LEN
        .checked_add(encoded_len)
        .ok_or_else(|| IntegrationError::PluginRpc("frame length overflow".into()))?;
    let mut buf = BytesMut::with_capacity(total);
    buf.put_u8(0);
    buf.put_u32(len_u32);
    msg.encode(&mut buf)
        .map_err(|e| IntegrationError::PluginRpc(format!("protobuf encode: {e}")))?;
    Ok(buf.freeze())
}

pub fn decode_grpc_frame<M: Message + Default>(
    frame: &[u8],
    max_message_bytes: usize,
) -> Result<M, IntegrationError> {
    let header = frame
        .get(..GRPC_HEADER_LEN)
        .ok_or_else(|| IntegrationError::PluginRpc("truncated 5-byte gRPC header".into()))?;
    let compressed = header.first().copied().unwrap_or(1);
    if compressed != 0 {
        return Err(IntegrationError::PluginRpc(format!(
            "unsupported gRPC compression flag {compressed}"
        )));
    }
    let len_bytes: [u8; 4] = header
        .get(1..5)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| IntegrationError::PluginRpc("invalid gRPC length prefix".into()))?;
    let payload_len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| IntegrationError::PluginRpc("gRPC length exceeds usize".into()))?;
    if payload_len > max_message_bytes {
        return Err(IntegrationError::PluginRpc(format!(
            "gRPC payload length {payload_len} exceeds limit {max_message_bytes}"
        )));
    }
    let body = frame
        .get(GRPC_HEADER_LEN..)
        .ok_or_else(|| IntegrationError::PluginRpc("truncated gRPC frame body".into()))?;
    if body.len() != payload_len {
        return Err(IntegrationError::PluginRpc(format!(
            "gRPC frame expected {payload_len} bytes, got {}",
            body.len()
        )));
    }
    M::decode(body).map_err(|e| IntegrationError::PluginRpc(format!("protobuf decode: {e}")))
}

pub(crate) fn validate_grpc_content_type(
    headers: &HeaderMap,
    context: &str,
) -> Result<(), IntegrationError> {
    let mut values = headers.get_all(http::header::CONTENT_TYPE).iter();
    let Some(raw) = values.next() else {
        return Err(IntegrationError::PluginRpc(format!(
            "missing content-type header on gRPC {context}"
        )));
    };
    if values.next().is_some() {
        return Err(IntegrationError::PluginRpc(format!(
            "duplicate content-type header on gRPC {context}"
        )));
    }
    let text = raw.to_str().map_err(|_| {
        IntegrationError::PluginRpc(format!("non-UTF-8 content-type header on gRPC {context}"))
    })?;
    let trimmed = text.trim();
    let matches_grpc = trimmed
        .get(..CONTENT_TYPE_GRPC.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(CONTENT_TYPE_GRPC))
        && trimmed
            .as_bytes()
            .get(CONTENT_TYPE_GRPC.len())
            .is_none_or(|b| matches!(b, b'+' | b';'));
    if !matches_grpc {
        return Err(IntegrationError::PluginRpc(format!(
            "invalid gRPC content-type `{trimmed}` on {context}"
        )));
    }
    Ok(())
}

pub(crate) fn parse_grpc_status_checked(
    headers: &HeaderMap,
) -> Result<Option<(i32, String)>, IntegrationError> {
    let mut values = headers.get_all("grpc-status").iter();
    let Some(raw) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(IntegrationError::PluginRpc(
            "duplicate grpc-status metadata".into(),
        ));
    }
    let raw_code = raw
        .to_str()
        .map_err(|_| IntegrationError::PluginRpc("non-UTF-8 grpc-status metadata".into()))?
        .trim();
    let code = raw_code
        .parse::<i32>()
        .map_err(|_| IntegrationError::PluginRpc(format!("invalid grpc-status `{raw_code}`")))?;
    let msg = headers
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    Ok(Some((code, msg)))
}

pub(crate) fn check_grpc_status(
    method: &str,
    code: i32,
    msg: &str,
    error_max_chars: usize,
) -> Result<(), IntegrationError> {
    if code == 0 {
        return Ok(());
    }
    Err(map_grpc_status_error(
        method,
        code,
        &sanitize_plugin_text(msg, error_max_chars),
    ))
}

fn map_grpc_status_error(method: &str, code: i32, msg: &str) -> IntegrationError {
    if matches!(code, 4 | 8 | 10 | 14) {
        IntegrationError::Transient(format!("plugin RPC {method} grpc-status={code}: {msg}"))
    } else {
        IntegrationError::PluginRpc(format!("plugin RPC {method} grpc-status={code}: {msg}"))
    }
}
