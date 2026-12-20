// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Schema-backed analyzer limit loading from `grdr_schema::limits` (`D-10`, `P14`).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use grdr_model::decode_limits::{
    decode_limits_from_sections, lookup_bound_usize, parse_toml_kv_sections,
};
use grdr_schema::limits::{EMBEDDED_LIMITS_TOML, load_embedded_limits};

use crate::analyze::types::{
    AnalyzeLimits, DEFAULT_SHELL_INPUT_MAX_BYTES, DEFAULT_SHELL_NESTING_DEPTH_MAX,
    DEFAULT_SHELL_WORDS_MAX, LimitKind, MAX_SHELL_BYTE_CAP, ShellLimits, ShellLimitsError,
};

const DEFAULT_NET_LONG_QUERY_CHARS: usize = 512;
const DEFAULT_NET_HIGH_ENTROPY_MILLI_BITS: u32 = 3_900;
const DEFAULT_INSTRUCTION_MAX_SCAN_BYTES: usize = 262_144;
const MAX_INSTRUCTION_SCAN_CAP_BYTES: usize = 16 * 1024 * 1024;

static CACHED_SHELL_LIMITS: OnceLock<ShellLimits> = OnceLock::new();
static CACHED_ANALYZE_LIMITS: OnceLock<AnalyzeLimits> = OnceLock::new();

pub(crate) fn shell_limits_from_schema() -> ShellLimits {
    *CACHED_SHELL_LIMITS.get_or_init(|| {
        shell_limits_from_toml(EMBEDDED_LIMITS_TOML)
            .unwrap_or_else(|_| ShellLimits::default_bounds())
    })
}

pub(crate) fn shell_limits_from_toml(src: &str) -> Result<ShellLimits, ShellLimitsError> {
    let sections = parse_toml_kv_sections(src);
    let embedded_frame = load_embedded_limits()
        .ok()
        .and_then(|cfg| u32::try_from(cfg.endpoint.ipc.max_frame_bytes).ok())
        .filter(|&v| v > 0 && v <= MAX_SHELL_BYTE_CAP)
        .unwrap_or(DEFAULT_SHELL_INPUT_MAX_BYTES);
    let schema_frame = lookup_bound_u32(
        &sections,
        "endpoint.ipc",
        &["max_frame_bytes", "max-frame-bytes"],
        embedded_frame,
        LimitKind::InputBytes,
    )?
    .clamp(1, MAX_SHELL_BYTE_CAP);

    let input_max = lookup_bound_u32(
        &sections,
        "bound.analyze.shell",
        &["input-max", "input_max"],
        schema_frame,
        LimitKind::InputBytes,
    )?;
    let env_max = lookup_bound_u32(
        &sections,
        "bound.analyze.shell",
        &["env-max", "env_max"],
        schema_frame,
        LimitKind::EnvBytes,
    )?;
    let nesting_depth_max = lookup_bound_u32(
        &sections,
        "bound.analyze.shell",
        &["nesting-depth-max", "nesting_depth_max"],
        DEFAULT_SHELL_NESTING_DEPTH_MAX,
        LimitKind::NestingDepth,
    )?;
    let words_max = lookup_bound_u32(
        &sections,
        "bound.analyze.shell",
        &["words-max", "words_max"],
        DEFAULT_SHELL_WORDS_MAX,
        LimitKind::Words,
    )?;
    let expanded_max = lookup_bound_u32(
        &sections,
        "bound.analyze.shell",
        &["expanded-max", "expanded_max"],
        schema_frame,
        LimitKind::ExpandedBytes,
    )?;
    ShellLimits::new(
        input_max,
        env_max,
        nesting_depth_max,
        words_max,
        expanded_max,
    )
}

pub(crate) fn analyze_limits_from_schema() -> AnalyzeLimits {
    *CACHED_ANALYZE_LIMITS.get_or_init(|| analyze_limits_from_toml(EMBEDDED_LIMITS_TOML))
}

pub(crate) fn analyze_limits_from_toml(src: &str) -> AnalyzeLimits {
    let sections = parse_toml_kv_sections(src);
    let decode = decode_limits_from_sections(&sections);

    let net_long_query_chars = lookup_bound_usize(
        &sections,
        "bound.analyze.net",
        &["long-query-chars", "long_query_chars"],
        DEFAULT_NET_LONG_QUERY_CHARS,
    )
    .filter(|&v| v > 0 && v <= 65_536)
    .unwrap_or(DEFAULT_NET_LONG_QUERY_CHARS);

    let net_high_entropy_milli_bits = lookup_bound_usize(
        &sections,
        "bound.analyze.net",
        &["high-entropy-milli-bits", "high_entropy_milli_bits"],
        usize::try_from(DEFAULT_NET_HIGH_ENTROPY_MILLI_BITS).unwrap_or(3_900),
    )
    .and_then(|v| u32::try_from(v).ok())
    .filter(|&v| v > 0 && v <= 8_000)
    .unwrap_or(DEFAULT_NET_HIGH_ENTROPY_MILLI_BITS);

    let embedded_instruction_max = load_embedded_limits()
        .ok()
        .map(|cfg| cfg.packs.instruction_max_scan_bytes)
        .filter(|&v| v > 0 && v <= MAX_INSTRUCTION_SCAN_CAP_BYTES)
        .unwrap_or(DEFAULT_INSTRUCTION_MAX_SCAN_BYTES);
    let instruction_max_scan_bytes = lookup_bound_usize(
        &sections,
        "packs",
        &["instruction_max_scan_bytes", "instruction-max-scan-bytes"],
        embedded_instruction_max,
    )
    .filter(|&v| v > 0 && v <= MAX_INSTRUCTION_SCAN_CAP_BYTES)
    .unwrap_or(embedded_instruction_max);

    AnalyzeLimits {
        decode_max_layers: decode.decode_max_layers,
        decode_max_bytes: decode.decode_max_bytes,
        decode_max_nodes: decode.decode_max_nodes,
        deflate_max_blocks: decode.deflate_max_blocks,
        deflate_max_empty_blocks: decode.deflate_max_empty_blocks,
        deflate_max_members: decode.deflate_max_members,
        content_max_scan_bytes: decode.content_max_scan_bytes,
        instruction_max_scan_bytes,
        net_long_query_chars,
        net_high_entropy_milli_bits,
    }
}

fn lookup_bound_u32(
    sections: &BTreeMap<String, BTreeMap<String, String>>,
    prefix: &str,
    keys: &[&str],
    default: u32,
    kind: LimitKind,
) -> Result<u32, ShellLimitsError> {
    for &key in keys {
        if let Some(raw) = sections.get(prefix).and_then(|m| m.get(key)) {
            return parse_toml_u32(raw, kind);
        }
        let sub = format!("{prefix}.{key}");
        if let Some(raw) = sections.get(&sub).and_then(|m| m.get("value")) {
            return parse_toml_u32(raw, kind);
        }
    }
    Ok(default)
}

fn parse_toml_u32(raw: &str, kind: LimitKind) -> Result<u32, ShellLimitsError> {
    let clean = raw.trim().replace('_', "");
    match clean.parse::<u64>() {
        Ok(0) => Err(ShellLimitsError::ZeroLimit(kind)),
        Ok(v) => u32::try_from(v).map_err(|_| ShellLimitsError::OutOfRange(kind)),
        Err(_) => Err(ShellLimitsError::OutOfRange(kind)),
    }
}
