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
    if let Some(&n) = enm.wire_lower_to_number.get(&lower) {
        return Some(n);
    }
    let dashed = lower.replace('_', "-");
    enm.wire_lower_to_number
        .iter()
        .find(|(wire, _)| wire.replace('_', "-") == dashed)
        .map(|(_, &n)| n)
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

/// A generated enum bound to its descriptor full name, so non-Connect edges never type the name
/// as a string. `wire_lookup_binds_every_proto_enum_to_the_descriptor` checks each binding.
pub trait ProtoEnum: Enumeration {
    const FULL_NAME: &'static str;
}

macro_rules! bind_proto_enums {
    ($($ty:ident),* $(,)?) => {$(
        impl ProtoEnum for crate::common::$ty {
            const FULL_NAME: &'static str = concat!("grdr.common.v1alpha1.", stringify!($ty));
        }
    )*};
}

bind_proto_enums!(
    ActionClass,
    ApprovalGrade,
    ControlPoint,
    KillAction,
    KillScope,
    Mode,
    Verdict
);

/// Parses a canonical proto name or `(wire_name)` string into the generated enum.
pub fn parse_enum<E: ProtoEnum>(raw: &str) -> Option<E> {
    enum_from_wire_or_proto(E::FULL_NAME, raw).and_then(E::from_i32)
}

/// Parses a JSON value (integer tag, canonical proto name, or `(wire_name)` string) into a
/// generated enum at a non-Connect edge (GitOps or `/v1` REST).
pub fn parse_enum_json<E: ProtoEnum>(val: &Value) -> Option<E> {
    if let Some(n) = val.as_i64().and_then(|v| i32::try_from(v).ok()) {
        return E::from_i32(n);
    }
    parse_enum(val.as_str()?)
}

/// The `(wire_name)` option of a generated enum variant.
pub fn wire_name_of<E: ProtoEnum>(value: E) -> Option<&'static str> {
    enum_to_wire_name(E::FULL_NAME, value.to_i32())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{
        ActionClass, ApprovalGrade, ControlPoint, KillAction, KillScope, Mode, Verdict,
    };

    fn check<E: ProtoEnum + 'static>() {
        let schema = embedded_schema().expect("schema");
        assert!(
            schema.enums.contains_key(E::FULL_NAME),
            "{} missing from proto.binpb",
            E::FULL_NAME
        );
        for &value in E::values() {
            let proto = value.proto_name();
            assert_eq!(parse_enum::<E>(proto), Some(value), "{proto}");
            if value.to_i32() != 0 {
                let wire = wire_name_of(value).expect("wire name");
                assert_eq!(parse_enum::<E>(wire), Some(value), "{wire}");
            }
        }
    }

    #[test]
    fn wire_lookup_binds_every_proto_enum_to_the_descriptor() {
        check::<ActionClass>();
        check::<ApprovalGrade>();
        check::<ControlPoint>();
        check::<KillAction>();
        check::<KillScope>();
        check::<Mode>();
        check::<Verdict>();
    }

    #[test]
    fn separators_in_wire_names_match_either_spelling() {
        assert_eq!(
            parse_enum::<ControlPoint>("mcp_broker"),
            Some(ControlPoint::McpBroker)
        );
        assert_eq!(parse_enum::<KillScope>("organization"), None);
        assert_eq!(parse_enum::<Mode>("nonsense"), None);
    }
}
