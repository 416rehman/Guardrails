// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Schema-backed bounded payload decode and content-scan limits (`D-10`, `P14`).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use grdr_schema::limits::{EMBEDDED_LIMITS_TOML, load_embedded_limits};

const DEFAULT_FRAME_MAX_BYTES: usize = 1_048_576;
const MAX_FRAME_BYTE_CAP: usize = 16 * 1024 * 1024;
const DEFAULT_DECODE_MAX_LAYERS: u8 = 3;
const DEFAULT_DECODE_MAX_NODES: usize = 128;
const DEFAULT_DEFLATE_MAX_BLOCKS: usize = 16_384;
const DEFAULT_DEFLATE_MAX_EMPTY_BLOCKS: usize = 256;
const DEFAULT_DEFLATE_MAX_MEMBERS: usize = 64;

static CACHED_DECODE_LIMITS: OnceLock<PayloadDecodeLimits> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadDecodeLimits {
    pub decode_max_layers: u8,
    pub decode_max_bytes: usize,
    pub decode_max_nodes: usize,
    pub deflate_max_blocks: usize,
    pub deflate_max_empty_blocks: usize,
    pub deflate_max_members: usize,
    pub content_max_scan_bytes: usize,
}

impl PayloadDecodeLimits {
    #[must_use]
    pub fn from_schema() -> Self {
        decode_limits_from_schema()
    }
}

#[must_use]
pub fn decode_limits_from_schema() -> PayloadDecodeLimits {
    *CACHED_DECODE_LIMITS.get_or_init(|| decode_limits_from_toml(EMBEDDED_LIMITS_TOML))
}

#[must_use]
pub fn decode_limits_from_toml(src: &str) -> PayloadDecodeLimits {
    let sections = parse_toml_kv_sections(src);
    decode_limits_from_sections(&sections)
}

#[must_use]
pub fn decode_limits_from_sections(
    sections: &BTreeMap<String, BTreeMap<String, String>>,
) -> PayloadDecodeLimits {
    let embedded_frame = load_embedded_limits()
        .map(|cfg| cfg.endpoint.ipc.max_frame_bytes)
        .unwrap_or(DEFAULT_FRAME_MAX_BYTES);
    let frame_bytes = lookup_bound_usize(
        sections,
        "endpoint.ipc",
        &["max_frame_bytes", "max-frame-bytes"],
        embedded_frame,
    )
    .unwrap_or(embedded_frame)
    .clamp(4096, MAX_FRAME_BYTE_CAP);

    let decode_max_layers = lookup_bound_usize(
        sections,
        "bound.analyze.decode",
        &["max-layers", "max_layers"],
        usize::from(DEFAULT_DECODE_MAX_LAYERS),
    )
    .and_then(|v| u8::try_from(v).ok())
    .filter(|&v| v > 0 && v <= 8)
    .unwrap_or(DEFAULT_DECODE_MAX_LAYERS);

    let decode_max_bytes = lookup_bound_usize(
        sections,
        "bound.analyze.decode",
        &["max-bytes", "max_bytes"],
        frame_bytes,
    )
    .filter(|&v| v > 0 && v <= MAX_FRAME_BYTE_CAP)
    .unwrap_or(frame_bytes);

    let decode_max_nodes = lookup_bound_usize(
        sections,
        "bound.analyze.decode",
        &["max-nodes", "max_nodes"],
        DEFAULT_DECODE_MAX_NODES,
    )
    .filter(|&v| v > 0 && v <= 65_536)
    .unwrap_or(DEFAULT_DECODE_MAX_NODES);

    let deflate_max_blocks = lookup_bound_usize(
        sections,
        "bound.analyze.deflate",
        &["max-blocks", "max_blocks"],
        DEFAULT_DEFLATE_MAX_BLOCKS,
    )
    .filter(|&v| v > 0 && v <= 1_048_576)
    .unwrap_or(DEFAULT_DEFLATE_MAX_BLOCKS);

    let deflate_max_empty_blocks = lookup_bound_usize(
        sections,
        "bound.analyze.deflate",
        &["max-empty-blocks", "max_empty_blocks"],
        DEFAULT_DEFLATE_MAX_EMPTY_BLOCKS,
    )
    .filter(|&v| v > 0 && v <= 65_536)
    .unwrap_or(DEFAULT_DEFLATE_MAX_EMPTY_BLOCKS);

    let deflate_max_members = lookup_bound_usize(
        sections,
        "bound.analyze.deflate",
        &["max-members", "max_members"],
        DEFAULT_DEFLATE_MAX_MEMBERS,
    )
    .filter(|&v| v > 0 && v <= 4_096)
    .unwrap_or(DEFAULT_DEFLATE_MAX_MEMBERS);

    let half_frame = frame_bytes.checked_div(2).unwrap_or(frame_bytes);
    let content_max_scan_bytes = lookup_bound_usize(
        sections,
        "bound.analyze.content",
        &["max-scan-bytes", "max_scan_bytes"],
        half_frame,
    )
    .filter(|&v| v > 0 && v <= MAX_FRAME_BYTE_CAP)
    .unwrap_or(half_frame);

    PayloadDecodeLimits {
        decode_max_layers,
        decode_max_bytes,
        decode_max_nodes,
        deflate_max_blocks,
        deflate_max_empty_blocks,
        deflate_max_members,
        content_max_scan_bytes,
    }
}

#[must_use]
pub fn parse_toml_kv_sections(src: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut map: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current = String::new();
    for raw_line in src.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current = inner.trim().to_owned();
            map.entry(current.clone()).or_default();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty() && !val.is_empty() {
                map.entry(current.clone())
                    .or_default()
                    .insert(key.to_owned(), val.to_owned());
            }
        }
    }
    map
}

#[must_use]
pub fn lookup_bound_usize(
    sections: &BTreeMap<String, BTreeMap<String, String>>,
    prefix: &str,
    keys: &[&str],
    default: usize,
) -> Option<usize> {
    for &key in keys {
        if let Some(raw) = sections.get(prefix).and_then(|m| m.get(key)) {
            return raw.trim().replace('_', "").parse::<usize>().ok();
        }
        let sub = format!("{prefix}.{key}");
        if let Some(raw) = sections.get(&sub).and_then(|m| m.get("value")) {
            return raw.trim().replace('_', "").parse::<usize>().ok();
        }
    }
    Some(default)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return line.get(..idx).unwrap_or(line),
            _ => {}
        }
    }
    line
}
