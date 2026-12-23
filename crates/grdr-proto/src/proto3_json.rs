// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Canonical proto3 JSON validation and decoding driven by `descriptors/proto.binpb`.

use std::collections::BTreeSet;

use buffa::{Message, MessageName};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::ProtoError;
use crate::descriptor::FieldType;
use crate::descriptor_schema::{
    DescriptorSchema, FieldSchema, embedded_schema, is_well_known_freeform_object,
    is_well_known_non_object, strip_leading_dot,
};
use crate::proto3_json_scan::parse_json_bytes;

pub const DEFAULT_MAX_JSON_BYTES: usize = 10_485_760;
pub const DEFAULT_MAX_JSON_DEPTH: usize = 64;
pub const DEFAULT_MAX_JSON_COLLECTION_ITEMS: usize = 4_096;

/// Controls proto3 JSON strictness during request decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtoJsonOptions {
    pub reject_unknown_fields: bool,
    pub reject_legacy_wire_enums: bool,
    /// Decode an enum name this build does not know as the field default (repeated entries are
    /// dropped) instead of failing, so an older client survives an additive server enum value.
    pub ignore_unknown_enum_values: bool,
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_collection_items: usize,
}

/// Error returned when a JSON payload violates proto3 JSON mapping rules.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProtoJsonError {
    #[error("GRDR-PROTO-0005: unknown JSON field `{field}` in `{message}`")]
    UnknownField { message: String, field: String },
    #[error("GRDR-PROTO-0006: duplicate JSON key `{key}`")]
    DuplicateKey { key: String },
    #[error(
        "GRDR-PROTO-0007: non-canonical enum value `{value}` for `{enum_type}` on field `{field}`; use canonical protobuf enum names"
    )]
    NonCanonicalEnum {
        enum_type: String,
        field: String,
        value: String,
    },
    #[error("GRDR-PROTO-0008: invalid JSON shape for `{context}`: {detail}")]
    InvalidShape { context: String, detail: String },
    #[error("GRDR-PROTO-0009: JSON nesting depth exceeded {0}")]
    DepthExceeded(usize),
    #[error("GRDR-PROTO-0010: malformed JSON payload: {0}")]
    MalformedJson(String),
    #[error("GRDR-PROTO-0011: embedded descriptor schema unavailable: {0}")]
    SchemaUnavailable(#[from] ProtoError),
}

impl ProtoJsonOptions {
    /// Full canonical proto3 JSON enforcement: rejects unknown keys and `(wire_name)` enum
    /// spellings.
    pub const fn strict() -> Self {
        Self {
            reject_unknown_fields: true,
            reject_legacy_wire_enums: true,
            ignore_unknown_enum_values: false,
            max_bytes: DEFAULT_MAX_JSON_BYTES,
            max_depth: DEFAULT_MAX_JSON_DEPTH,
            max_collection_items: DEFAULT_MAX_JSON_COLLECTION_ITEMS,
        }
    }

    /// Server-side setting while `#941` console migration is open: enforces strict unknown-key
    /// rejection while translating legacy lowercase `(wire_name)` enum values to canonical names.
    /// Exit: follow-up issue #1200 switches the server to `strict()` once the console sends
    /// canonical names.
    pub const fn server_pre_941_compat() -> Self {
        Self {
            reject_unknown_fields: true,
            reject_legacy_wire_enums: false,
            ignore_unknown_enum_values: false,
            max_bytes: DEFAULT_MAX_JSON_BYTES,
            max_depth: DEFAULT_MAX_JSON_DEPTH,
            max_collection_items: DEFAULT_MAX_JSON_COLLECTION_ITEMS,
        }
    }

    /// First-party client decoding of server replies. Keeps the empty-body, duplicate-key and
    /// depth checks but tolerates unknown fields and enum names, so an older device keeps working
    /// after an additive server change (docs/design/23: first-party clients tolerate unknown
    /// fields and enum values). Strict rejection (ADR-0058) applies to server input only.
    pub const fn client_tolerant() -> Self {
        Self {
            reject_unknown_fields: false,
            reject_legacy_wire_enums: false,
            ignore_unknown_enum_values: true,
            max_bytes: DEFAULT_MAX_JSON_BYTES,
            max_depth: DEFAULT_MAX_JSON_DEPTH,
            max_collection_items: DEFAULT_MAX_JSON_COLLECTION_ITEMS,
        }
    }

    /// Overrides the maximum input JSON byte length.
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Overrides the JSON container nesting depth limit.
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Overrides the maximum number of keys per JSON object or items per JSON array.
    pub const fn with_max_collection_items(mut self, max_collection_items: usize) -> Self {
        self.max_collection_items = max_collection_items;
        self
    }
}

impl Default for ProtoJsonOptions {
    fn default() -> Self {
        Self::strict()
    }
}

/// Validates JSON syntax, UTF-8, byte size, duplicate keys, collection limits, and `max_depth`.
pub fn validate_json_bytes(bytes: &[u8], max_depth: usize) -> Result<(), ProtoJsonError> {
    parse_json_bytes(
        bytes,
        DEFAULT_MAX_JSON_BYTES,
        max_depth,
        DEFAULT_MAX_JSON_COLLECTION_ITEMS,
    )
    .map(|_| ())
}

/// Validates and decodes a generated `buffa` message from canonical proto3 JSON bytes.
pub fn decode_proto3_json_slice<M>(
    bytes: &[u8],
    opts: ProtoJsonOptions,
) -> Result<M, ProtoJsonError>
where
    M: Message + MessageName + DeserializeOwned,
{
    if bytes.len() > opts.max_bytes {
        return Err(ProtoJsonError::MalformedJson(format!(
            "JSON payload exceeds maximum size of {} bytes",
            opts.max_bytes
        )));
    }
    let mut val = parse_json_bytes(
        bytes,
        opts.max_bytes,
        opts.max_depth,
        opts.max_collection_items,
    )?;
    let schema = embedded_schema()?;

    let msg_fqn = strip_leading_dot(M::FULL_NAME);
    if val.is_null() {
        return Err(ProtoJsonError::InvalidShape {
            context: msg_fqn.to_owned(),
            detail: "expected JSON object".to_owned(),
        });
    }
    validate_message_value(schema, msg_fqn, &mut val, opts, 1)?;

    serde_json::from_value(val).map_err(|e| ProtoJsonError::MalformedJson(e.to_string()))
}

/// Encodes a generated `buffa` message as canonical proto3 JSON bytes (lowerCamelCase fields,
/// canonical enum names).
pub fn encode_proto3_json_vec<M: Serialize>(msg: &M) -> Result<Vec<u8>, ProtoJsonError> {
    serde_json::to_vec(msg).map_err(|e| ProtoJsonError::MalformedJson(e.to_string()))
}

fn validate_freeform_depth(
    root: &Value,
    max_depth: usize,
    start_depth: usize,
) -> Result<(), ProtoJsonError> {
    let mut stack = vec![(start_depth, root)];
    while let Some((depth, val)) = stack.pop() {
        match val {
            Value::Object(map) => {
                if depth > max_depth {
                    return Err(ProtoJsonError::DepthExceeded(max_depth));
                }
                let next_depth = depth.saturating_add(1);
                for child in map.values() {
                    stack.push((next_depth, child));
                }
            }
            Value::Array(items) => {
                if depth > max_depth {
                    return Err(ProtoJsonError::DepthExceeded(max_depth));
                }
                let next_depth = depth.saturating_add(1);
                for child in items {
                    stack.push((next_depth, child));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_message_value(
    schema: &DescriptorSchema,
    msg_fqn: &str,
    val: &mut Value,
    opts: ProtoJsonOptions,
    depth: usize,
) -> Result<bool, ProtoJsonError> {
    if depth > opts.max_depth {
        return Err(ProtoJsonError::DepthExceeded(opts.max_depth));
    }
    if val.is_null() {
        return Ok(false);
    }
    if is_well_known_freeform_object(msg_fqn) || is_well_known_non_object(msg_fqn) {
        validate_freeform_depth(val, opts.max_depth, depth)?;
        return Ok(false);
    }

    let obj = val
        .as_object_mut()
        .ok_or_else(|| ProtoJsonError::InvalidShape {
            context: msg_fqn.to_owned(),
            detail: "expected JSON object".to_owned(),
        })?;

    let msg_schema = schema.messages.get(msg_fqn).ok_or_else(|| {
        ProtoJsonError::SchemaUnavailable(ProtoError::ConstraintViolation(format!(
            "message `{msg_fqn}` missing from descriptor schema"
        )))
    })?;

    let next_depth = depth.saturating_add(1);
    let mut seen_fields = BTreeSet::new();
    let mut mutated = false;

    for (key, field_val) in obj.iter_mut() {
        let Some(field) = msg_schema.fields_by_key.get(key.as_str()) else {
            if opts.reject_unknown_fields {
                return Err(ProtoJsonError::UnknownField {
                    message: msg_fqn.to_owned(),
                    field: key.clone(),
                });
            }
            continue;
        };

        if !seen_fields.insert(field.number) {
            return Err(ProtoJsonError::DuplicateKey { key: key.clone() });
        }

        if validate_field_value(schema, key, field, field_val, opts, next_depth)? {
            mutated = true;
        }
    }

    Ok(mutated)
}

fn validate_field_value(
    schema: &DescriptorSchema,
    field_key: &str,
    field: &FieldSchema,
    val: &mut Value,
    opts: ProtoJsonOptions,
    depth: usize,
) -> Result<bool, ProtoJsonError> {
    if val.is_null() {
        if field.kind == FieldType::Enum
            && !field.is_repeated
            && !field.is_map
            && !field.is_optional
            && !opts.ignore_unknown_enum_values
        {
            return Err(ProtoJsonError::InvalidShape {
                context: field_key.to_owned(),
                detail: format!("expected enum value for `{}`, got null", field.type_name),
            });
        }
        return Ok(false);
    }

    if field.is_map {
        if depth > opts.max_depth {
            return Err(ProtoJsonError::DepthExceeded(opts.max_depth));
        }
        let map_obj = val
            .as_object_mut()
            .ok_or_else(|| ProtoJsonError::InvalidShape {
                context: field_key.to_owned(),
                detail: "expected JSON object for map field".to_owned(),
            })?;
        let map_entry = schema.messages.get(&field.type_name).ok_or_else(|| {
            ProtoJsonError::SchemaUnavailable(ProtoError::ConstraintViolation(format!(
                "map entry `{}` missing from descriptor schema",
                field.type_name
            )))
        })?;
        let Some(val_schema) = &map_entry.map_value_field else {
            return Ok(false);
        };
        let next_depth = depth.saturating_add(1);
        let mut mutated = false;
        if val_schema.kind == FieldType::Enum && opts.ignore_unknown_enum_values {
            let before = map_obj.len();
            map_obj.retain(|_, item| !is_unknown_enum_name(schema, &val_schema.type_name, item));
            mutated = map_obj.len() != before;
        }
        for (_, item) in map_obj.iter_mut() {
            if validate_singular_value(schema, field_key, val_schema, item, opts, next_depth)? {
                mutated = true;
            }
        }
        return Ok(mutated);
    }

    if field.is_repeated {
        if depth > opts.max_depth {
            return Err(ProtoJsonError::DepthExceeded(opts.max_depth));
        }
        let arr = val
            .as_array_mut()
            .ok_or_else(|| ProtoJsonError::InvalidShape {
                context: field_key.to_owned(),
                detail: "expected JSON array for repeated field".to_owned(),
            })?;
        let next_depth = depth.saturating_add(1);
        let mut mutated = false;
        if field.kind == FieldType::Enum && opts.ignore_unknown_enum_values {
            let before = arr.len();
            arr.retain(|item| !is_unknown_enum_name(schema, &field.type_name, item));
            mutated = arr.len() != before;
        }
        for item in arr.iter_mut() {
            if validate_singular_value(schema, field_key, field, item, opts, next_depth)? {
                mutated = true;
            }
        }
        return Ok(mutated);
    }

    validate_singular_value(schema, field_key, field, val, opts, depth)
}

fn validate_singular_value(
    schema: &DescriptorSchema,
    field_key: &str,
    field: &FieldSchema,
    val: &mut Value,
    opts: ProtoJsonOptions,
    depth: usize,
) -> Result<bool, ProtoJsonError> {
    if val.is_null() {
        if field.kind == FieldType::Enum && !opts.ignore_unknown_enum_values {
            return Err(ProtoJsonError::InvalidShape {
                context: field_key.to_owned(),
                detail: format!("expected enum value for `{}`, got null", field.type_name),
            });
        }
        return Ok(false);
    }
    match field.kind {
        FieldType::Message => validate_message_value(schema, &field.type_name, val, opts, depth),
        FieldType::Enum => validate_enum_value(schema, field_key, &field.type_name, val, opts),
        _ => Ok(false),
    }
}

fn validate_enum_value(
    schema: &DescriptorSchema,
    field_key: &str,
    enum_fqn: &str,
    val: &mut Value,
    opts: ProtoJsonOptions,
) -> Result<bool, ProtoJsonError> {
    let Some(enum_schema) = schema.enums.get(enum_fqn) else {
        return Ok(false);
    };
    if let Some(num) = val.as_i64() {
        let valid = i32::try_from(num)
            .ok()
            .is_some_and(|tag| enum_schema.number_to_canonical.contains_key(&tag));
        if valid || opts.ignore_unknown_enum_values {
            return Ok(false);
        }
        return Err(ProtoJsonError::NonCanonicalEnum {
            enum_type: enum_fqn.to_owned(),
            field: field_key.to_owned(),
            value: num.to_string(),
        });
    }
    let Some(raw_str) = val.as_str() else {
        if opts.ignore_unknown_enum_values {
            return Ok(false);
        }
        return Err(ProtoJsonError::InvalidShape {
            context: field_key.to_owned(),
            detail: format!("expected enum name or defined integer tag for `{enum_fqn}`"),
        });
    };
    if enum_schema.canonical_to_number.contains_key(raw_str) {
        return Ok(false);
    }
    let Some(canonical) = enum_schema.legacy_canonical(raw_str) else {
        if opts.ignore_unknown_enum_values {
            *val = Value::from(0);
            return Ok(true);
        }
        return Err(ProtoJsonError::NonCanonicalEnum {
            enum_type: enum_fqn.to_owned(),
            field: field_key.to_owned(),
            value: raw_str.to_owned(),
        });
    };
    if opts.reject_legacy_wire_enums {
        return Err(ProtoJsonError::NonCanonicalEnum {
            enum_type: enum_fqn.to_owned(),
            field: field_key.to_owned(),
            value: raw_str.to_owned(),
        });
    }
    *val = Value::String(canonical.clone());
    Ok(true)
}

fn is_unknown_enum_name(schema: &DescriptorSchema, enum_fqn: &str, val: &Value) -> bool {
    let (Some(name), Some(enum_schema)) = (val.as_str(), schema.enums.get(enum_fqn)) else {
        return false;
    };
    !enum_schema.canonical_to_number.contains_key(name)
        && enum_schema.legacy_canonical(name).is_none()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;
    use crate::descriptor_schema::{EnumSchema, MessageSchema};

    #[test]
    fn client_tolerant_drops_unknown_map_enum_entries_instead_of_coercing_to_zero() {
        let enum_fqn = "grdr.test.Color";
        let entry_fqn = "grdr.test.Holder.ColorsEntry";
        let val_schema = FieldSchema {
            number: 2,
            kind: FieldType::Enum,
            is_repeated: false,
            is_map: false,
            is_optional: false,
            type_name: enum_fqn.to_owned(),
        };
        let map_field = FieldSchema {
            number: 1,
            kind: FieldType::Message,
            is_repeated: true,
            is_map: true,
            is_optional: false,
            type_name: entry_fqn.to_owned(),
        };
        let mut enums = BTreeMap::new();
        enums.insert(
            enum_fqn.to_owned(),
            EnumSchema {
                canonical_to_number: BTreeMap::from([
                    ("COLOR_UNSPECIFIED".to_owned(), 0),
                    ("COLOR_RED".to_owned(), 1),
                ]),
                canonical_lower_to_number: BTreeMap::from([
                    ("color_unspecified".to_owned(), 0),
                    ("color_red".to_owned(), 1),
                ]),
                number_to_canonical: BTreeMap::from([
                    (0, "COLOR_UNSPECIFIED".to_owned()),
                    (1, "COLOR_RED".to_owned()),
                ]),
                wire_to_canonical: BTreeMap::new(),
                wire_to_number: BTreeMap::new(),
                wire_lower_to_number: BTreeMap::new(),
                number_to_wire: BTreeMap::new(),
            },
        );
        let mut messages = BTreeMap::new();
        messages.insert(
            entry_fqn.to_owned(),
            MessageSchema {
                is_map_entry: true,
                fields_by_key: BTreeMap::new(),
                map_value_field: Some(val_schema),
            },
        );
        let schema = DescriptorSchema { messages, enums };
        let mut val = json!({
            "known": "COLOR_RED",
            "future": "COLOR_ULTRAVIOLET",
            "future_num": 99
        });

        let mutated = validate_field_value(
            &schema,
            "colors",
            &map_field,
            &mut val,
            ProtoJsonOptions::client_tolerant(),
            1,
        )
        .expect("client_tolerant must succeed on unknown map enum values");
        assert!(mutated);
        let obj = val.as_object().expect("map remains object");
        assert_eq!(obj.get("known"), Some(&json!("COLOR_RED")));
        assert!(
            !obj.contains_key("future"),
            "unknown enum name must be dropped, not coerced to 0"
        );
        assert_eq!(obj.get("future_num"), Some(&json!(99)));
    }

    #[test]
    fn strict_and_compat_reject_unknown_enum_string_with_non_canonical_enum() {
        let payload =
            br#"{"title":"t","description":"d","mode":"MODE_UNKNOWN_FUTURE","reasonTemplate":"r"}"#;
        for opts in [
            ProtoJsonOptions::strict(),
            ProtoJsonOptions::server_pre_941_compat(),
        ] {
            let err =
                decode_proto3_json_slice::<crate::api::policy::CreateRuleRequest>(payload, opts)
                    .expect_err("unknown enum string must fail with GRDR-PROTO-0007");
            assert_eq!(
                err,
                ProtoJsonError::NonCanonicalEnum {
                    enum_type: "grdr.common.v1alpha1.Mode".into(),
                    field: "mode".into(),
                    value: "MODE_UNKNOWN_FUTURE".into(),
                }
            );
            assert!(err.to_string().contains("GRDR-PROTO-0007"));
        }
    }

    #[test]
    fn compat_reads_a_legacy_wire_enum_in_any_case_and_strict_refuses_it() {
        let payload = br#"{"id":"a","assurance_level":"AL1"}"#;
        let agent = decode_proto3_json_slice::<crate::common::DiscoveredAgent>(
            payload,
            ProtoJsonOptions::server_pre_941_compat(),
        )
        .expect("compat translates the legacy spelling");
        assert_eq!(
            agent.assurance_level,
            crate::common::AssuranceLevel::ASSURANCE_LEVEL_AL1
        );
        assert!(matches!(
            decode_proto3_json_slice::<crate::common::DiscoveredAgent>(
                payload,
                ProtoJsonOptions::strict(),
            ),
            Err(ProtoJsonError::NonCanonicalEnum { .. })
        ));
    }

    #[test]
    fn enforces_max_bytes_collection_items_utf8_and_malformed_json() {
        let payload = br#"{"id":"sess-1"}"#;
        let err = decode_proto3_json_slice::<crate::api::activity::GetSessionRequest>(
            payload,
            ProtoJsonOptions::strict().with_max_bytes(payload.len().saturating_sub(1)),
        )
        .expect_err("oversized payload must be rejected");
        assert!(matches!(err, ProtoJsonError::MalformedJson(_)));
        assert!(
            decode_proto3_json_slice::<crate::api::activity::GetSessionRequest>(
                payload,
                ProtoJsonOptions::strict().with_max_bytes(payload.len()),
            )
            .is_ok()
        );

        let deep = format!("{}{}", "[".repeat(5), "]".repeat(5));
        assert_eq!(
            parse_json_bytes(deep.as_bytes(), 128, 4, 16),
            Err(ProtoJsonError::DepthExceeded(4))
        );

        let too_many_items = br#"{"toolNames":["a","b","c"]}"#;
        assert!(matches!(
            parse_json_bytes(too_many_items, 128, 8, 2),
            Err(ProtoJsonError::MalformedJson(_))
        ));
        let too_many_keys = br#"{"a":1,"b":2,"c":3}"#;
        assert!(matches!(
            parse_json_bytes(too_many_keys, 128, 8, 2),
            Err(ProtoJsonError::MalformedJson(_))
        ));
        assert!(matches!(
            parse_json_bytes(br#"{"a":1}"#, 128, 8, 0),
            Err(ProtoJsonError::MalformedJson(_))
        ));

        for bad in [
            b"\xff\xfe".as_slice(),
            br#"{"id":"\xff"}"#.as_slice(),
            br#"{"id":"a",}"#.as_slice(),
            br#"{"id":"a"} trailing"#.as_slice(),
            br#"{"n":01}"#.as_slice(),
            br#"{"n":1e400}"#.as_slice(),
            br#"{"s":"\uD83D"}"#.as_slice(),
            br#"{"a":[1,]}"#.as_slice(),
            b"   ".as_slice(),
        ] {
            assert!(
                matches!(
                    parse_json_bytes(bad, 128, 8, 16),
                    Err(ProtoJsonError::MalformedJson(_))
                ),
                "expected MalformedJson for {bad:?}"
            );
        }

        let parsed = parse_json_bytes(
            br#"{"i":-42,"u":18446744073709551615,"f":1.5,"negZero":-0,"emoji":"\uD83D\uDE00","ok":true,"nil":null}"#,
            256,
            8,
            16,
        )
        .expect("valid JSON document must parse");
        assert_eq!(parsed["i"], json!(-42));
        assert_eq!(parsed["u"], json!(u64::MAX));
        assert_eq!(parsed["f"], json!(1.5));
        assert_eq!(parsed["negZero"], json!(0));
        assert_eq!(parsed["emoji"], json!("\u{1F600}"));
        assert_eq!(parsed["ok"], json!(true));
        assert!(parsed["nil"].is_null());
    }
}
