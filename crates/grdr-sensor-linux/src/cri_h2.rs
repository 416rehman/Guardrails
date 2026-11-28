// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::SensorError;
use crate::cri::{
    CriLimits, CriRawContainerMeta, CriRuntimeKind, CriWorkloadIdentity, normalize_cri_metadata,
};
use crate::fs_safe::embedded_limit_u64;

pub const CRI_LIST_CONTAINERS_PATH: &str = "/runtime.v1.RuntimeService/ListContainers";
pub const HTTP2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn max_cri_containers() -> usize {
    embedded_limit_u64("broker.circuit_breaker", "max_outcomes")
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(4096)
        .clamp(64, 16_384)
}

pub fn encode_grpc_list_containers_request() -> Vec<u8> {
    let mut wire = Vec::with_capacity(256);
    wire.extend_from_slice(HTTP2_CLIENT_PREFACE);
    wire.extend_from_slice(&encode_h2_frame(4, 0, 0, &[]));
    let mut hpack = Vec::new();
    hpack.push(0x83);
    hpack.push(0x86);
    push_hpack_literal(&mut hpack, b":path", CRI_LIST_CONTAINERS_PATH.as_bytes());
    push_hpack_literal(&mut hpack, b":authority", b"localhost");
    push_hpack_literal(&mut hpack, b"content-type", b"application/grpc");
    push_hpack_literal(&mut hpack, b"te", b"trailers");
    wire.extend_from_slice(&encode_h2_frame(1, 0x04, 1, &hpack));
    let grpc_empty_msg = [0u8, 0, 0, 0, 0];
    wire.extend_from_slice(&encode_h2_frame(0, 0x01, 1, &grpc_empty_msg));
    wire
}

pub fn encode_grpc_response_wire(containers_proto: &[u8]) -> Vec<u8> {
    let mut grpc_msg = Vec::with_capacity(5usize.saturating_add(containers_proto.len()));
    grpc_msg.push(0);
    let len_u32 = u32::try_from(containers_proto.len()).unwrap_or(u32::MAX);
    grpc_msg.extend_from_slice(&len_u32.to_be_bytes());
    grpc_msg.extend_from_slice(containers_proto);

    let mut out = Vec::new();
    out.extend_from_slice(&encode_h2_frame(4, 0x01, 0, &[]));
    let hdr = vec![0x88];
    out.extend_from_slice(&encode_h2_frame(1, 0x04, 1, &hdr));
    out.extend_from_slice(&encode_h2_frame(0, 0x01, 1, &grpc_msg));
    out
}

pub fn encode_container_proto_entry(
    id: &str,
    image_ref: &str,
    labels: &BTreeMap<String, String>,
    annotations: &BTreeMap<String, String>,
) -> Vec<u8> {
    let mut c_msg = Vec::new();
    push_pb_str(&mut c_msg, 1, id);
    push_pb_str(&mut c_msg, 5, image_ref);
    for (k, v) in labels {
        let mut entry = Vec::new();
        push_pb_str(&mut entry, 1, k);
        push_pb_str(&mut entry, 2, v);
        push_pb_bytes(&mut c_msg, 8, &entry);
    }
    for (k, v) in annotations {
        let mut entry = Vec::new();
        push_pb_str(&mut entry, 1, k);
        push_pb_str(&mut entry, 2, v);
        push_pb_bytes(&mut c_msg, 9, &entry);
    }
    let mut resp = Vec::new();
    push_pb_bytes(&mut resp, 1, &c_msg);
    resp
}

pub fn decode_grpc_list_containers_response(
    grpc_payload: &[u8],
    runtime: CriRuntimeKind,
    cluster: &str,
    limits: &CriLimits,
) -> Result<Vec<CriWorkloadIdentity>, SensorError> {
    if grpc_payload.len() < 5 {
        return Err(SensorError::CriNormalize {
            detail: "gRPC response frame truncated".into(),
        });
    }
    let Some(comp_flag) = grpc_payload.first().copied() else {
        return Err(SensorError::CriNormalize {
            detail: "gRPC response frame truncated".into(),
        });
    };
    if comp_flag != 0 {
        return Err(SensorError::CriNormalize {
            detail: format!("compressed CRI gRPC frames unsupported (flag={comp_flag})"),
        });
    }
    let len_hdr = grpc_payload
        .get(1..5)
        .ok_or_else(|| SensorError::CriNormalize {
            detail: "gRPC response frame truncated".into(),
        })?;
    let mut len_arr = [0u8; 4];
    len_arr.copy_from_slice(len_hdr);
    let msg_len = usize::try_from(u32::from_be_bytes(len_arr)).unwrap_or(0);
    let body = grpc_payload
        .get(5..5usize.saturating_add(msg_len))
        .ok_or_else(|| SensorError::CriNormalize {
            detail: "gRPC protobuf payload length exceeds received buffer".into(),
        })?;

    let container_cap = max_cri_containers();
    let mut identities = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let (field_no, wire_type, next) = read_pb_key(body, pos)?;
        pos = next;
        if field_no == 1 && wire_type == 2 {
            if identities.len() >= container_cap {
                return Err(SensorError::CriNormalize {
                    detail: format!(
                        "CRI ListContainers response exceeds {container_cap} container limit"
                    ),
                });
            }
            let (slice, after) = read_pb_bytes(body, pos)?;
            pos = after;
            let raw = decode_single_container_proto(slice, runtime, cluster)?;
            identities.push(normalize_cri_metadata(&raw, limits)?);
        } else {
            pos = skip_pb_field(body, pos, wire_type)?;
        }
    }
    Ok(identities)
}

pub(crate) fn encode_h2_frame(
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9usize.saturating_add(len));
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_single_container_proto(
    src: &[u8],
    runtime: CriRuntimeKind,
    cluster: &str,
) -> Result<CriRawContainerMeta, SensorError> {
    let mut raw = CriRawContainerMeta {
        runtime,
        cluster: cluster.to_string(),
        container_id: String::new(),
        image_digest: String::new(),
        runtime_class: String::new(),
        cgroup_path: String::new(),
        cgroup_inode: 0,
        labels: BTreeMap::new(),
        annotations: BTreeMap::new(),
    };
    let mut pos = 0usize;
    while pos < src.len() {
        let (field_no, wire_type, next) = read_pb_key(src, pos)?;
        pos = next;
        match (field_no, wire_type) {
            (1, 2) => {
                let (s, after) = read_pb_str(src, pos)?;
                raw.container_id = s;
                pos = after;
            }
            (5, 2) => {
                let (s, after) = read_pb_str(src, pos)?;
                raw.image_digest = s;
                pos = after;
            }
            (8, 2) | (9, 2) => {
                let (entry_bytes, after) = read_pb_bytes(src, pos)?;
                pos = after;
                let (k, v) = decode_pb_map_entry(entry_bytes)?;
                if field_no == 8 {
                    raw.labels.insert(k, v);
                } else {
                    raw.annotations.insert(k, v);
                }
            }
            _ => {
                pos = skip_pb_field(src, pos, wire_type)?;
            }
        }
    }
    Ok(raw)
}

fn decode_pb_map_entry(src: &[u8]) -> Result<(String, String), SensorError> {
    let mut k = String::new();
    let mut v = String::new();
    let mut pos = 0usize;
    while pos < src.len() {
        let (field_no, wire_type, next) = read_pb_key(src, pos)?;
        pos = next;
        match (field_no, wire_type) {
            (1, 2) => {
                let (s, after) = read_pb_str(src, pos)?;
                k = s;
                pos = after;
            }
            (2, 2) => {
                let (s, after) = read_pb_str(src, pos)?;
                v = s;
                pos = after;
            }
            _ => pos = skip_pb_field(src, pos, wire_type)?,
        }
    }
    Ok((k, v))
}

fn push_hpack_literal(out: &mut Vec<u8>, name: &[u8], val: &[u8]) {
    out.push(0x00);
    out.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(name);
    out.push(u8::try_from(val.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(val);
}

fn push_pb_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn push_pb_bytes(out: &mut Vec<u8>, field_no: u64, bytes: &[u8]) {
    push_pb_varint(out, (field_no << 3) | 2);
    push_pb_varint(out, u64::try_from(bytes.len()).unwrap_or(0));
    out.extend_from_slice(bytes);
}

fn push_pb_str(out: &mut Vec<u8>, field_no: u64, text: &str) {
    if !text.is_empty() {
        push_pb_bytes(out, field_no, text.as_bytes());
    }
}

fn read_pb_varint(src: &[u8], start: usize) -> Result<(u64, usize), SensorError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut pos = start;
    for _ in 0..10 {
        let b = *src.get(pos).ok_or_else(|| SensorError::CriNormalize {
            detail: "protobuf varint truncated".into(),
        })?;
        pos = pos.saturating_add(1);
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift = shift.saturating_add(7);
    }
    Err(SensorError::CriNormalize {
        detail: "protobuf varint exceeded 64 bits".into(),
    })
}

fn read_pb_key(src: &[u8], start: usize) -> Result<(u64, u8, usize), SensorError> {
    let (key, next) = read_pb_varint(src, start)?;
    Ok((key >> 3, (key & 0x07) as u8, next))
}

fn read_pb_bytes(src: &[u8], start: usize) -> Result<(&[u8], usize), SensorError> {
    let (len_u64, off) = read_pb_varint(src, start)?;
    let len = usize::try_from(len_u64).map_err(|_| SensorError::CriNormalize {
        detail: "protobuf length overflow".into(),
    })?;
    let end = off
        .checked_add(len)
        .ok_or_else(|| SensorError::CriNormalize {
            detail: "protobuf slice overflow".into(),
        })?;
    let slice = src.get(off..end).ok_or_else(|| SensorError::CriNormalize {
        detail: "protobuf slice truncated".into(),
    })?;
    Ok((slice, end))
}

fn read_pb_str(src: &[u8], start: usize) -> Result<(String, usize), SensorError> {
    let (bytes, end) = read_pb_bytes(src, start)?;
    Ok((String::from_utf8_lossy(bytes).into_owned(), end))
}

fn skip_pb_field(src: &[u8], start: usize, wire_type: u8) -> Result<usize, SensorError> {
    match wire_type {
        0 => read_pb_varint(src, start).map(|(_, next)| next),
        1 => start
            .checked_add(8)
            .ok_or_else(|| SensorError::CriNormalize {
                detail: "protobuf 64-bit skip overflow".into(),
            }),
        2 => read_pb_bytes(src, start).map(|(_, next)| next),
        5 => start
            .checked_add(4)
            .ok_or_else(|| SensorError::CriNormalize {
                detail: "protobuf 32-bit skip overflow".into(),
            }),
        other => Err(SensorError::CriNormalize {
            detail: format!("unsupported protobuf wire type {other}"),
        }),
    }
}
