// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::borrow::Cow;
use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use buffa::{Message, MessageName};
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use grdr_proto::common::{ErrorClass, IdempotencyLevel, MethodDescriptor};
use grdr_proto::proto3_json::{ProtoJsonOptions, decode_proto3_json_slice, validate_json_bytes};

use crate::aip::revision::etag_matches;
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_INTERNAL, CODE_API_UNSUPPORTED_MEDIA,
    ConnectCode, REQUEST_ID_HEADER, WireEncoding, apply_common_headers, encode_connect_error,
    wrap_connect_frame,
};

type ExtractedPayload<'a> = (WireEncoding, Option<Cow<'a, [u8]>>);

const MAX_PROTO_MESSAGE_BYTES_CAP: usize = i32::MAX as usize;
const MAX_PROTO_UNKNOWN_FIELDS: usize = grdr_proto::unknown_fields::MAX_UNKNOWN_FIELD_COUNT;
const PROTO_ELEMENT_MEMORY_MULTIPLIER: usize = 8;

pub(crate) fn proto_decode_options(max_bytes: usize, max_depth: usize) -> buffa::DecodeOptions {
    let max_message_size = max_bytes.min(MAX_PROTO_MESSAGE_BYTES_CAP);
    buffa::DecodeOptions::new()
        .with_max_message_size(max_message_size)
        .with_recursion_limit(u32::try_from(max_depth).unwrap_or(u32::MAX))
        .with_unknown_field_limit(MAX_PROTO_UNKNOWN_FIELDS)
        .with_element_memory_limit(max_message_size.saturating_mul(PROTO_ELEMENT_MEMORY_MULTIPLIER))
}

pub fn extract_request_id(headers: &HeaderMap) -> String {
    if let Some(raw) = headers.get(REQUEST_ID_HEADER).and_then(|v| v.to_str().ok()) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.len() <= 96 {
            return trimmed.to_string();
        }
    }
    format!("req_{}", Uuid::now_v7().simple())
}

pub fn negotiate_encoding(
    method: &Method,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<WireEncoding, ApiError> {
    if method == Method::GET {
        let query = uri.query().unwrap_or("");
        let encoding = query_param(query, "encoding").unwrap_or_else(|| "json".into());
        return match encoding.to_ascii_lowercase().as_str() {
            "json" => Ok(WireEncoding::Json),
            "proto" => Ok(WireEncoding::Proto),
            other => Err(ApiError::invalid_argument(
                CODE_API_UNSUPPORTED_MEDIA,
                "UNSUPPORTED_ENCODING",
                format!("Unsupported Connect GET encoding '{other}'."),
                "Use encoding=json or encoding=proto.",
            )),
        };
    }

    if let Some(proto_ver) = headers
        .get("connect-protocol-version")
        .and_then(|v| v.to_str().ok())
        && proto_ver.trim() != "1"
    {
        return Err(ApiError::invalid_argument(
            CODE_API_BAD_REQUEST,
            "UNSUPPORTED_CONNECT_PROTOCOL",
            format!("Unsupported Connect-Protocol-Version '{proto_ver}'."),
            "Send Connect-Protocol-Version: 1.",
        ));
    }

    let raw_ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json");
    let media = raw_ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match media.as_str() {
        "" | "application/json" => Ok(WireEncoding::Json),
        "application/proto" | "application/protobuf" => Ok(WireEncoding::Proto),
        "application/connect+json" => Ok(WireEncoding::ConnectJson),
        "application/connect+proto" => Ok(WireEncoding::ConnectProto),
        _ => Err(ApiError::invalid_argument(
            CODE_API_UNSUPPORTED_MEDIA,
            "UNSUPPORTED_MEDIA_TYPE",
            format!("Unsupported Content-Type '{media}'."),
            "Use application/json, application/proto, application/connect+json, or application/connect+proto.",
        )),
    }
}

pub fn decode_connect_request<M>(
    desc: &MethodDescriptor,
    http_method: &Method,
    headers: &HeaderMap,
    uri: &Uri,
    body: &Bytes,
    max_json_depth: usize,
    max_body_bytes: usize,
) -> Result<(WireEncoding, M), ApiError>
where
    M: Message + MessageName + DeserializeOwned + Default,
{
    let (encoding, payload) =
        extract_connect_request_payload(desc, http_method, headers, uri, body)?;
    let parsed = match payload {
        None => M::default(),
        Some(bytes) => {
            decode_payload::<M>(encoding, bytes.as_ref(), max_json_depth, max_body_bytes)?
        }
    };
    Ok((encoding, parsed))
}

/// Transitional `#938` decoder for canonical `prost::Message` fleet RPCs (`ReportUpdate`,
/// `PendingCommands`) until canonical packages migrate to Buffa codegen.
pub(crate) fn decode_connect_prost_request<M>(
    desc: &MethodDescriptor,
    http_method: &Method,
    headers: &HeaderMap,
    uri: &Uri,
    body: &Bytes,
    max_json_depth: usize,
) -> Result<(WireEncoding, M), ApiError>
where
    M: prost::Message + DeserializeOwned + Default,
{
    let (encoding, payload) =
        extract_connect_request_payload(desc, http_method, headers, uri, body)?;
    let parsed = match payload {
        None => M::default(),
        Some(bytes) => decode_prost_payload::<M>(encoding, bytes.as_ref(), max_json_depth)?,
    };
    Ok((encoding, parsed))
}

fn extract_connect_request_payload<'a>(
    desc: &MethodDescriptor,
    http_method: &Method,
    headers: &HeaderMap,
    uri: &Uri,
    body: &'a Bytes,
) -> Result<ExtractedPayload<'a>, ApiError> {
    let encoding = negotiate_encoding(http_method, headers, uri)?;

    if http_method == Method::GET {
        if desc.idempotency != IdempotencyLevel::NoSideEffects {
            return Err(ApiError::invalid_argument(
                CODE_API_BAD_REQUEST,
                "METHOD_NOT_IDEMPOTENT",
                format!("Method {} does not support HTTP GET.", desc.path),
                "Invoke mutating RPC methods with HTTP POST.",
            ));
        }
        let query = uri.query().unwrap_or("");
        let msg_raw = query_param(query, "message").unwrap_or_default();
        if msg_raw.trim().is_empty() {
            return Ok((encoding, None));
        }
        let is_b64 = query_param(query, "base64").as_deref() == Some("1");
        let payload = if is_b64 {
            B64_URL
                .decode(msg_raw.as_bytes())
                .or_else(|_| B64_STD.decode(msg_raw.as_bytes()))
                .map_err(|e| {
                    ApiError::invalid_argument(
                        CODE_API_BAD_REQUEST,
                        "INVALID_GET_MESSAGE",
                        format!("Invalid base64 message query parameter: {e}"),
                        "Provide valid base64url encoded message bytes.",
                    )
                })?
        } else {
            msg_raw.into_bytes()
        };
        return Ok((encoding, Some(Cow::Owned(payload))));
    }

    if http_method != Method::POST {
        return Err(ApiError::invalid_argument(
            CODE_API_BAD_REQUEST,
            "METHOD_NOT_ALLOWED",
            format!("HTTP {http_method} is not supported on Connect endpoint."),
            "Use HTTP POST, or HTTP GET for NO_SIDE_EFFECTS methods.",
        ));
    }

    let payload = if encoding.is_framed() {
        unwrap_connect_frame(body)?
    } else {
        body.as_ref()
    };
    Ok((encoding, Some(Cow::Borrowed(payload))))
}

pub fn encode_connect_response<M: Message + Serialize>(
    encoding: WireEncoding,
    http_method: &Method,
    headers: &HeaderMap,
    request_id: &str,
    etag: Option<&str>,
    msg: &M,
) -> Response {
    finish_connect_response(
        encoding,
        http_method,
        headers,
        request_id,
        etag,
        || msg.encode_to_vec(),
        || serde_json::to_vec(msg),
    )
}

pub(crate) fn encode_connect_prost_response<M: prost::Message + Serialize>(
    encoding: WireEncoding,
    http_method: &Method,
    headers: &HeaderMap,
    request_id: &str,
    etag: Option<&str>,
    msg: &M,
) -> Response {
    finish_connect_response(
        encoding,
        http_method,
        headers,
        request_id,
        etag,
        || msg.encode_to_vec(),
        || serde_json::to_vec(msg),
    )
}

fn finish_connect_response(
    encoding: WireEncoding,
    http_method: &Method,
    headers: &HeaderMap,
    request_id: &str,
    etag: Option<&str>,
    encode_proto: impl FnOnce() -> Vec<u8>,
    serialize_json: impl FnOnce() -> Result<Vec<u8>, serde_json::Error>,
) -> Response {
    if http_method == Method::GET
        && let Some(tag) = etag
        && etag_matches(
            headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok()),
            tag,
        )
    {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        apply_common_headers(resp.headers_mut(), request_id, Some(tag));
        return resp;
    }

    let payload = match encoding {
        WireEncoding::Json | WireEncoding::ConnectJson => match serialize_json() {
            Ok(v) => v,
            Err(e) => {
                return encode_connect_error(
                    encoding,
                    request_id,
                    &ApiError::new(ApiErrorInner {
                        code: ConnectCode::Internal,
                        grdr_code: CODE_API_INTERNAL.into(),
                        reason: "SERIALIZATION_FAILED".into(),
                        class: ErrorClass::Internal,
                        message: format!("Response JSON serialization failed: {e}"),
                        fix: "Inspect server logs.".into(),
                        metadata: BTreeMap::new(),
                    }),
                );
            }
        },
        WireEncoding::Proto | WireEncoding::ConnectProto => encode_proto(),
    };

    let wire_bytes = if encoding.is_framed() {
        wrap_connect_frame(0, &payload)
    } else {
        payload
    };

    let mut resp = (StatusCode::OK, wire_bytes).into_response();
    if let Ok(ct) = HeaderValue::from_str(encoding.content_type()) {
        resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    apply_common_headers(resp.headers_mut(), request_id, etag);
    resp
}

fn decode_prost_payload<M: prost::Message + DeserializeOwned + Default>(
    encoding: WireEncoding,
    payload: &[u8],
    max_json_depth: usize,
) -> Result<M, ApiError> {
    match encoding {
        WireEncoding::Json | WireEncoding::ConnectJson => {
            validate_json_bytes(payload, max_json_depth).map_err(|e| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_JSON_PAYLOAD",
                    format!("Invalid Connect JSON request payload: {e}"),
                    "Verify request JSON fields against the service schema.",
                )
            })?;
            serde_json::from_slice(payload).map_err(|e| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_JSON_PAYLOAD",
                    format!("Invalid Connect JSON request payload: {e}"),
                    "Verify request JSON fields against the service schema.",
                )
            })
        }
        WireEncoding::Proto | WireEncoding::ConnectProto => M::decode(payload).map_err(|e| {
            ApiError::invalid_argument(
                CODE_API_BAD_REQUEST,
                "INVALID_PROTO_PAYLOAD",
                format!("Invalid Protobuf wire payload: {e}"),
                "Verify request binary payload against the .proto schema.",
            )
        }),
    }
}

fn decode_payload<M: Message + MessageName + DeserializeOwned + Default>(
    encoding: WireEncoding,
    payload: &[u8],
    max_json_depth: usize,
    max_body_bytes: usize,
) -> Result<M, ApiError> {
    decode_payload_with_options(
        encoding,
        payload,
        ProtoJsonOptions::server_pre_941_compat().with_max_depth(max_json_depth),
        max_body_bytes,
    )
}

pub(crate) fn decode_payload_with_options<M: Message + MessageName + DeserializeOwned + Default>(
    encoding: WireEncoding,
    payload: &[u8],
    json_opts: ProtoJsonOptions,
    max_body_bytes: usize,
) -> Result<M, ApiError> {
    match encoding {
        WireEncoding::Json | WireEncoding::ConnectJson => {
            decode_proto3_json_slice(payload, json_opts).map_err(|e| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_JSON_PAYLOAD",
                    format!("Invalid Connect JSON request payload: {e}"),
                    "Verify request JSON fields against the service schema.",
                )
            })
        }
        WireEncoding::Proto | WireEncoding::ConnectProto => {
            proto_decode_options(max_body_bytes, json_opts.max_depth)
                .decode_from_slice(payload)
                .map_err(|e| {
                    ApiError::invalid_argument(
                        CODE_API_BAD_REQUEST,
                        "INVALID_PROTO_PAYLOAD",
                        format!("Invalid Protobuf wire payload: {e}"),
                        "Verify request binary payload against the .proto schema.",
                    )
                })
        }
    }
}

fn unwrap_connect_frame(body: &[u8]) -> Result<&[u8], ApiError> {
    let Some(len_bytes) = body.get(1..5) else {
        return Err(ApiError::invalid_argument(
            CODE_API_BAD_REQUEST,
            "INVALID_CONNECT_FRAME",
            "Missing 5-byte Connect envelope header.",
            "Prefix payload with [flags:1][u32_be_len:4].",
        ));
    };
    let len_arr: [u8; 4] = len_bytes.try_into().map_err(|_| {
        ApiError::invalid_argument(
            CODE_API_BAD_REQUEST,
            "INVALID_CONNECT_FRAME",
            "Invalid Connect frame length header.",
            "Prefix payload with [flags:1][u32_be_len:4].",
        )
    })?;
    let expected_len = usize::try_from(u32::from_be_bytes(len_arr)).unwrap_or(usize::MAX);
    let Some(payload) = body.get(5..5usize.saturating_add(expected_len)) else {
        return Err(ApiError::invalid_argument(
            CODE_API_BAD_REQUEST,
            "INVALID_CONNECT_FRAME",
            "Truncated Connect frame payload.",
            "Ensure full frame bytes match header length.",
        ));
    };
    Ok(payload)
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == key {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(raw: &str) -> String {
    percent_decode_with_plus(raw, true)
}

pub(crate) fn percent_decode_segment_strict(raw: &str) -> Option<String> {
    if !raw.contains('%') {
        return (!raw.bytes().any(|b| b == 0)).then(|| raw.to_owned());
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(b) = bytes.get(i).copied() {
        if b == b'%' {
            let h1 = bytes.get(i.saturating_add(1)).copied().and_then(hex_val)?;
            let h2 = bytes.get(i.saturating_add(2)).copied().and_then(hex_val)?;
            let decoded = (h1 << 4) | h2;
            if decoded == 0 {
                return None;
            }
            out.push(decoded);
            i = i.saturating_add(3);
        } else if b == 0 {
            return None;
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    String::from_utf8(out).ok()
}

fn percent_decode_with_plus(raw: &str, plus_as_space: bool) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(b) = bytes.get(i).copied() {
        if plus_as_space && b == b'+' {
            out.push(b' ');
            i = i.saturating_add(1);
        } else if b == b'%'
            && let (Some(h1), Some(h2)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            )
            && let (Some(n1), Some(n2)) = (hex_val(*h1), hex_val(*h2))
        {
            out.push((n1 << 4) | n2);
            i = i.saturating_add(3);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_proto::api::activity::GetSessionRequest;
    use grdr_proto::buffa::encoding::{WireType, encode_varint};
    use grdr_proto::buffa_types::google::protobuf::{ListValue, Value as ProtoValue, value::Kind};

    fn nested_list_value(depth: usize) -> ProtoValue {
        let mut cur = ProtoValue::default();
        for _ in 0..depth {
            let mut list = ListValue::default();
            list.values.push(cur);
            cur = ProtoValue {
                kind: Some(Kind::ListValue(Box::new(list))),
                ..ProtoValue::default()
            };
        }
        cur
    }

    #[test]
    fn proto_decode_options_rejects_excessive_recursion_depth() {
        let max_depth = 16;
        let opts = proto_decode_options(1024 * 1024, max_depth);
        let deep = nested_list_value(max_depth + 4).encode_to_vec();
        let err = opts
            .decode_from_slice::<ProtoValue>(&deep)
            .expect_err("deeply nested protobuf must hit recursion limit");
        assert!(
            matches!(err, grdr_proto::buffa::DecodeError::RecursionLimitExceeded),
            "unexpected error: {err:?}"
        );

        let shallow = nested_list_value(4).encode_to_vec();
        assert!(opts.decode_from_slice::<ProtoValue>(&shallow).is_ok());
    }

    #[test]
    fn proto_decode_options_rejects_excessive_unknown_fields_and_oversized_body() {
        let make_unknowns = |count: usize| {
            let mut buf = Vec::new();
            let tag = (900u64 << 3) | u64::from(WireType::Varint as u8);
            for _ in 0..count {
                encode_varint(tag, &mut buf);
                encode_varint(1, &mut buf);
            }
            buf
        };

        let at_cap = make_unknowns(MAX_PROTO_UNKNOWN_FIELDS);
        assert!(
            decode_payload_with_options::<GetSessionRequest>(
                WireEncoding::Proto,
                &at_cap,
                ProtoJsonOptions::server_pre_941_compat().with_max_depth(16),
                1024 * 1024,
            )
            .is_ok()
        );

        let over_cap = make_unknowns(MAX_PROTO_UNKNOWN_FIELDS + 1);
        let err = decode_payload_with_options::<GetSessionRequest>(
            WireEncoding::Proto,
            &over_cap,
            ProtoJsonOptions::server_pre_941_compat().with_max_depth(16),
            1024 * 1024,
        )
        .expect_err("unknown fields beyond cap must be rejected");
        let err_dbg = format!("{err:?}");
        assert!(
            err_dbg.contains("INVALID_PROTO_PAYLOAD"),
            "unexpected error: {err_dbg}"
        );

        let oversized = vec![0u8; 65];
        let size_err = decode_payload_with_options::<GetSessionRequest>(
            WireEncoding::Proto,
            &oversized,
            ProtoJsonOptions::server_pre_941_compat().with_max_depth(16),
            64,
        )
        .expect_err("payload exceeding max_body_bytes must be rejected");
        let size_err_dbg = format!("{size_err:?}");
        assert!(
            size_err_dbg.contains("INVALID_PROTO_PAYLOAD"),
            "unexpected error: {size_err_dbg}"
        );
    }
}
