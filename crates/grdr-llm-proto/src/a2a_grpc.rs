// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A2A HTTP/2 gRPC transport framing (`application/grpc`) and bounded protobuf wire inspection.

use crate::a2a::{A2aMethodKind, A2aParsedMessage};
use crate::compression::{ContentEncodingKind, decompress_bounded};
use crate::error::ProtoError;
use crate::strict_json::{MAX_DECOMPRESSION_RATIO, MAX_JSON_DEPTH, MAX_LLM_REQUEST_BYTES};

const GRPC_HEADER_LEN: usize = 5;
const MAX_GRPC_FRAMES: usize = 64;
const MAX_PROTO_WALK_FIELDS: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcFrame<'a> {
    pub compressed: bool,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct A2aGrpcInspection {
    pub parsed: A2aParsedMessage,
    pub text_bytes: usize,
    pub file_part_count: usize,
    pub data_part_count: usize,
    pub has_push_config: bool,
}

#[derive(Debug, Default)]
struct WireMessageSummary {
    field_count: usize,
    text_bytes: usize,
    part_count: usize,
    file_part_count: usize,
    data_part_count: usize,
    push_config_count: usize,
    task_id: Option<String>,
    context_id: Option<String>,
    push_webhook_url: Option<String>,
}

struct ProtoWalkBudget {
    remaining_bytes: usize,
    remaining_fields: usize,
}

impl ProtoWalkBudget {
    fn new() -> Self {
        Self {
            remaining_bytes: MAX_LLM_REQUEST_BYTES.saturating_mul(2),
            remaining_fields: MAX_PROTO_WALK_FIELDS,
        }
    }

    fn consume_field(&mut self, bytes: usize) -> Result<(), ProtoError> {
        if self.remaining_fields == 0 || bytes > self.remaining_bytes {
            return Err(ProtoError::PayloadTooLarge);
        }
        self.remaining_fields = self.remaining_fields.saturating_sub(1);
        self.remaining_bytes = self.remaining_bytes.saturating_sub(bytes);
        Ok(())
    }
}

#[must_use]
pub fn is_a2a_grpc_request(path: &str, content_type: Option<&str>) -> bool {
    let ct_grpc = content_type
        .map(str::trim)
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/grpc"));
    let clean_path = path.split('?').next().unwrap_or(path);
    ct_grpc || clean_path.starts_with("/a2a.v1.A2AService/")
}

pub fn decode_grpc_frames(body: &[u8]) -> Result<Vec<GrpcFrame<'_>>, ProtoError> {
    let mut offset = 0usize;
    let mut frames = Vec::new();
    while offset < body.len() {
        if frames.len() >= MAX_GRPC_FRAMES {
            return Err(ProtoError::PayloadTooLarge);
        }
        let header = body
            .get(offset..offset.saturating_add(GRPC_HEADER_LEN))
            .ok_or_else(|| ProtoError::Parse("truncated gRPC frame header".to_string()))?;
        let comp_flag = *header
            .first()
            .ok_or_else(|| ProtoError::Parse("missing gRPC compression flag".to_string()))?;
        if comp_flag > 1 {
            return Err(ProtoError::Parse(format!(
                "invalid gRPC compression flag {comp_flag}"
            )));
        }
        let len_bytes: [u8; 4] = [
            header.get(1).copied().unwrap_or(0),
            header.get(2).copied().unwrap_or(0),
            header.get(3).copied().unwrap_or(0),
            header.get(4).copied().unwrap_or(0),
        ];
        let msg_len = usize::try_from(u32::from_be_bytes(len_bytes))
            .map_err(|_| ProtoError::PayloadTooLarge)?;
        if msg_len > MAX_LLM_REQUEST_BYTES {
            return Err(ProtoError::PayloadTooLarge);
        }
        let payload_start = offset.saturating_add(GRPC_HEADER_LEN);
        let payload_end = payload_start.saturating_add(msg_len);
        let payload = body
            .get(payload_start..payload_end)
            .ok_or_else(|| ProtoError::Parse("truncated gRPC frame payload".to_string()))?;
        frames.push(GrpcFrame {
            compressed: comp_flag == 1,
            payload,
        });
        offset = payload_end;
    }
    if frames.is_empty() {
        return Err(ProtoError::Parse("empty gRPC request body".to_string()));
    }
    Ok(frames)
}

pub fn parse_a2a_grpc_request(
    path: &str,
    content_type: Option<&str>,
    grpc_encoding: Option<&str>,
    body: &[u8],
) -> Result<A2aGrpcInspection, ProtoError> {
    if !is_a2a_grpc_request(path, content_type) {
        return Err(ProtoError::Parse("not an A2A gRPC request".to_string()));
    }
    let frames = decode_grpc_frames(body)?;
    let method_kind = classify_grpc_method(path);
    let encodings = match grpc_encoding.map(str::trim) {
        Some(enc) if !enc.is_empty() && !enc.eq_ignore_ascii_case("identity") => {
            if enc.eq_ignore_ascii_case("gzip") {
                vec![ContentEncodingKind::Gzip]
            } else {
                return Err(ProtoError::DecompressionRejected(
                    "unsupported grpc-encoding",
                ));
            }
        }
        _ => Vec::new(),
    };

    let mut summary = WireMessageSummary::default();
    let mut budget = ProtoWalkBudget::new();
    let start_in_push = matches!(method_kind, A2aMethodKind::PushNotificationSet);
    for frame in frames {
        let owned: Vec<u8>;
        let msg_bytes = if frame.compressed {
            let active_enc = if encodings.is_empty() {
                &[ContentEncodingKind::Gzip][..]
            } else {
                &encodings[..]
            };
            owned = decompress_bounded(
                frame.payload,
                active_enc,
                MAX_LLM_REQUEST_BYTES,
                MAX_DECOMPRESSION_RATIO,
            )?;
            &owned
        } else {
            frame.payload
        };
        inspect_proto_message(msg_bytes, 0, start_in_push, &mut budget, &mut summary)?;
    }

    Ok(A2aGrpcInspection {
        parsed: A2aParsedMessage {
            method_kind,
            id: None,
            task_id: summary.task_id,
            context_id: summary.context_id,
            skill_id: None,
            push_webhook_url: summary.push_webhook_url,
            part_count: summary.part_count,
        },
        text_bytes: summary.text_bytes,
        file_part_count: summary.file_part_count,
        data_part_count: summary.data_part_count,
        has_push_config: summary.push_config_count > 0,
    })
}

fn classify_grpc_method(path: &str) -> A2aMethodKind {
    let clean = path.split('?').next().unwrap_or(path);
    let method_name = clean.rsplit('/').next().unwrap_or(clean);
    match method_name {
        "SendMessage" => A2aMethodKind::MessageSend,
        "SendStreamingMessage" => A2aMethodKind::MessageStream,
        "GetTask" | "ListTasks" => A2aMethodKind::TasksGet,
        "CancelTask" => A2aMethodKind::TasksCancel,
        "SubscribeToTask" => A2aMethodKind::TasksResubscribe,
        "CreateTaskPushNotificationConfig" | "DeleteTaskPushNotificationConfig" => {
            A2aMethodKind::PushNotificationSet
        }
        "GetTaskPushNotificationConfig" | "ListTaskPushNotificationConfigs" => {
            A2aMethodKind::PushNotificationGet
        }
        "GetExtendedAgentCard" => A2aMethodKind::AgentCardFetch,
        other => A2aMethodKind::Custom(other.to_string()),
    }
}

fn inspect_proto_message(
    buf: &[u8],
    depth: usize,
    in_push_config: bool,
    budget: &mut ProtoWalkBudget,
    summary: &mut WireMessageSummary,
) -> Result<(), ProtoError> {
    if depth >= MAX_JSON_DEPTH {
        return Err(ProtoError::DepthLimitExceeded);
    }
    let mut pos = 0usize;
    while pos < buf.len() {
        let field_start = pos;
        let (tag, after_tag) = read_varint(buf, pos)?;
        pos = after_tag;
        let field_num = tag >> 3;
        if field_num == 0 {
            return Err(ProtoError::Parse("protobuf field number 0 invalid".into()));
        }
        let wire_type = tag & 0x07;
        summary.field_count = summary.field_count.saturating_add(1);
        match wire_type {
            0 => {
                let (_, next) = read_varint(buf, pos)?;
                budget.consume_field(next.saturating_sub(field_start))?;
                pos = next;
            }
            1 => {
                let next = pos.saturating_add(8);
                if next > buf.len() {
                    return Err(ProtoError::Parse("truncated fixed64 protobuf field".into()));
                }
                budget.consume_field(next.saturating_sub(field_start))?;
                pos = next;
            }
            2 => {
                let (len_u64, start) = read_varint(buf, pos)?;
                let len = usize::try_from(len_u64).map_err(|_| ProtoError::PayloadTooLarge)?;
                let end = start.saturating_add(len);
                let slice = buf.get(start..end).ok_or_else(|| {
                    ProtoError::Parse("truncated delimited protobuf field".into())
                })?;
                budget.consume_field(start.saturating_sub(field_start).saturating_add(1))?;
                pos = end;
                classify_delimited_field(depth, field_num, in_push_config, slice, budget, summary)?;
            }
            5 => {
                let next = pos.saturating_add(4);
                if next > buf.len() {
                    return Err(ProtoError::Parse("truncated fixed32 protobuf field".into()));
                }
                budget.consume_field(next.saturating_sub(field_start))?;
                pos = next;
            }
            _ => {
                return Err(ProtoError::Parse(format!(
                    "unsupported protobuf wire type {wire_type}"
                )));
            }
        }
    }
    Ok(())
}

fn classify_delimited_field(
    depth: usize,
    field_num: u64,
    in_push_config: bool,
    slice: &[u8],
    budget: &mut ProtoWalkBudget,
    summary: &mut WireMessageSummary,
) -> Result<(), ProtoError> {
    if depth == 0 && field_num == 3 && !slice.is_empty() {
        summary.push_config_count = summary.push_config_count.saturating_add(1);
    }
    let child_push = in_push_config || (depth == 0 && field_num == 3);

    if depth == 0
        && field_num == 1
        && let Ok(text) = std::str::from_utf8(slice)
        && is_safe_id(text)
    {
        if summary.task_id.is_none() {
            summary.task_id = Some(text.to_string());
        }
        return Ok(());
    }
    if depth == 1
        && field_num == 2
        && let Ok(text) = std::str::from_utf8(slice)
        && is_safe_id(text)
    {
        if summary.context_id.is_none() {
            summary.context_id = Some(text.to_string());
        }
        return Ok(());
    }

    if !slice.is_empty() {
        let mut child_summary = WireMessageSummary::default();
        match inspect_proto_message(
            slice,
            depth.saturating_add(1),
            child_push,
            budget,
            &mut child_summary,
        ) {
            Ok(()) if child_summary.field_count > 0 => {
                let has_semantic_content = child_summary.text_bytes > 0
                    || child_summary.part_count > 0
                    || child_summary.file_part_count > 0
                    || child_summary.data_part_count > 0
                    || child_summary.push_config_count > 0
                    || child_summary.task_id.is_some()
                    || child_summary.context_id.is_some()
                    || child_summary.push_webhook_url.is_some();
                if has_semantic_content || std::str::from_utf8(slice).is_err() {
                    merge_child_summary(summary, child_summary);
                    return Ok(());
                }
            }
            Err(err @ (ProtoError::DepthLimitExceeded | ProtoError::PayloadTooLarge)) => {
                return Err(err);
            }
            Ok(()) | Err(_) => {}
        }
    }

    if depth >= 2 && field_num == 3 && !slice.is_empty() {
        summary.file_part_count = summary.file_part_count.saturating_add(1);
        summary.part_count = summary.part_count.saturating_add(1);
        return Ok(());
    }
    if depth >= 2 && field_num == 4 && !slice.is_empty() {
        summary.data_part_count = summary.data_part_count.saturating_add(1);
        summary.part_count = summary.part_count.saturating_add(1);
        return Ok(());
    }
    if let Ok(text) = std::str::from_utf8(slice)
        && is_plain_text(text)
        && !text.is_empty()
    {
        if in_push_config
            && (field_num == 1 || field_num == 2)
            && (text.starts_with("https://") || text.starts_with("http://"))
            && summary.push_webhook_url.is_none()
        {
            summary.push_webhook_url = Some(text.to_string());
        }
        if depth >= 2 && (field_num == 1 || field_num == 2) {
            summary.text_bytes = summary.text_bytes.saturating_add(text.len());
            summary.part_count = summary.part_count.saturating_add(1);
        }
    }
    Ok(())
}

fn merge_child_summary(dst: &mut WireMessageSummary, src: WireMessageSummary) {
    dst.text_bytes = dst.text_bytes.saturating_add(src.text_bytes);
    dst.part_count = dst.part_count.saturating_add(src.part_count);
    dst.file_part_count = dst.file_part_count.saturating_add(src.file_part_count);
    dst.data_part_count = dst.data_part_count.saturating_add(src.data_part_count);
    dst.push_config_count = dst.push_config_count.saturating_add(src.push_config_count);
    if dst.task_id.is_none() {
        dst.task_id = src.task_id;
    }
    if dst.context_id.is_none() {
        dst.context_id = src.context_id;
    }
    if dst.push_webhook_url.is_none() {
        dst.push_webhook_url = src.push_webhook_url;
    }
}

fn is_plain_text(s: &str) -> bool {
    !s.chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
}

fn is_safe_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn read_varint(buf: &[u8], start: usize) -> Result<(u64, usize), ProtoError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut pos = start;
    for idx in 0..10 {
        let byte = *buf
            .get(pos)
            .ok_or_else(|| ProtoError::Parse("truncated protobuf varint".to_string()))?;
        if idx == 9 && byte > 0x01 {
            return Err(ProtoError::Parse(
                "64-bit protobuf varint overflow".to_string(),
            ));
        }
        pos = pos.saturating_add(1);
        val |= u64::from(byte & 0x7F).checked_shl(shift).unwrap_or(0);
        if (byte & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift = shift.saturating_add(7);
    }
    Err(ProtoError::Parse("overlong protobuf varint".to_string()))
}
