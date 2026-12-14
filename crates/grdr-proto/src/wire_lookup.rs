// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Descriptor-driven `(wire_name)` enum lookups for non-Connect REST and GitOps boundaries.

use buffa::Enumeration;
use serde_json::Value;

use crate::descriptor_schema::{embedded_schema, strip_leading_dot};

/// Resolves a protobuf enum variant number from either its `(wire_name)` option or its
/// canonical protobuf variant name (`raw` is trimmed; canonical/wire matching is exact first, then
/// ASCII case-insensitive).
pub fn enum_from_wire_or_proto(enum_fqn: &str, raw: &str) -> Option<i32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let schema = embedded_schema().ok()?;
    let enm = schema.enums.get(strip_leading_dot(enum_fqn))?;

    if let Some(&n) = enm.canonical_to_number.get(trimmed) {
        return Some(n);
    }
    if let Some(&n) = enm.wire_to_number.get(trimmed) {
        return Some(n);
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(&n) = enm.canonical_lower_to_number.get(&lower) {
        return Some(n);
    }
    enm.wire_lower_to_number.get(&lower).copied()
}

/// Resolves a protobuf enum variant number from an exact `(wire_name)` option spelling.
pub fn enum_from_wire_exact(enum_fqn: &str, wire_name: &str) -> Option<i32> {
    let schema = embedded_schema().ok()?;
    let enm = schema.enums.get(strip_leading_dot(enum_fqn))?;
    enm.wire_to_number.get(wire_name).copied()
}

/// Returns the descriptor's `(wire_name)` option for an enum variant number.
pub fn enum_to_wire_name(enum_fqn: &str, number: i32) -> Option<&'static str> {
    let schema = embedded_schema().ok()?;
    let enm = schema.enums.get(strip_leading_dot(enum_fqn))?;
    enm.number_to_wire.get(&number).map(String::as_str)
}

/// Returns the canonical protobuf variant name for an enum variant number.
pub fn enum_to_proto_name(enum_fqn: &str, number: i32) -> Option<&'static str> {
    let schema = embedded_schema().ok()?;
    let enm = schema.enums.get(strip_leading_dot(enum_fqn))?;
    enm.number_to_canonical.get(&number).map(String::as_str)
}

/// Parses a JSON value (integer tag, canonical proto name, or `(wire_name)` string) into a
/// generated `buffa::Enumeration` at a non-Connect edge (GitOps or `/v1` REST).
pub fn enum_from_json_wire_or_proto<E: Enumeration>(enum_fqn: &str, val: &Value) -> Option<E> {
    if let Some(n) = val.as_i64().and_then(|v| i32::try_from(v).ok()) {
        return E::from_i32(n);
    }
    let raw = val.as_str()?;
    let num = enum_from_wire_or_proto(enum_fqn, raw)?;
    E::from_i32(num)
}
