// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The JSON Schema of the Activity location, generated into `grdr.ui.v1alpha1`. The group
//! fields and the id prefixes come from the registries, so the schema cannot drift from them.

use grdr_model::activity::{FieldUse, check_field_use, registry};
use serde_json::{Value, json};

use crate::lens::ID_PATTERN;
use crate::lens_rules::LensRules;

pub const LENS_SCHEMA_ID: &str = "grdr.ui.v1alpha1/ActivityLocation";
const JSON_SCHEMA_DRAFT: &str = "https://json-schema.org/draft/2020-12/schema";

/// The schema of an `ActivityLocation`, as served at `/vm/<route>` and read by the browser.
#[must_use]
pub fn location_schema(rules: &LensRules) -> Value {
    let group_fields: Vec<String> = registry()
        .map(|reg| {
            reg.fields
                .iter()
                .filter(|f| check_field_use(&f.name, FieldUse::GroupBy).is_ok())
                .map(|f| f.name.clone())
                .collect()
        })
        .unwrap_or_default();
    json!({
        "$schema": JSON_SCHEMA_DRAFT,
        "$id": LENS_SCHEMA_ID,
        "title": "ActivityLocation",
        "type": "object",
        "additionalProperties": false,
        "required": ["lens", "focus", "detail", "only", "saved_view"],
        "properties": {
            "lens": { "$ref": "#/$defs/Lens" },
            "focus": { "$ref": "#/$defs/Focus" },
            "detail": { "type": ["string", "null"], "pattern": ID_PATTERN },
            "only": { "type": "boolean" },
            "saved_view": { "type": ["string", "null"], "pattern": ID_PATTERN }
        },
        "$defs": {
            "Scope": scope_schema(),
            "Window": window_schema(rules),
            "Compare": compare_schema(),
            "Lens": {
                "type": "object",
                "additionalProperties": false,
                "required": ["scope", "window", "filter", "group", "compare"],
                "properties": {
                    "scope": { "$ref": "#/$defs/Scope" },
                    "window": { "$ref": "#/$defs/Window" },
                    "filter": {
                        "type": "string",
                        "maxLength": rules.filter_limits.max_chars,
                        "description": "Canonical AIP-160. Empty for no filter."
                    },
                    "group": {
                        "type": "array",
                        "maxItems": rules.group_by_max,
                        "uniqueItems": true,
                        "items": { "enum": group_fields }
                    },
                    "compare": { "oneOf": [{ "type": "null" }, { "$ref": "#/$defs/Compare" }] }
                }
            },
            "Focus": {
                "type": "object",
                "additionalProperties": false,
                "required": ["session", "turn", "event"],
                "properties": {
                    "session": prefixed_id(&rules.session_prefix),
                    "turn": { "type": ["integer", "null"], "minimum": 1 },
                    "event": prefixed_id(&rules.event_prefix)
                }
            }
        }
    })
}

fn prefixed_id(prefix: &str) -> Value {
    json!({
        "type": ["string", "null"],
        "pattern": format!("^{prefix}[A-Za-z0-9_.:-]*$")
    })
}

fn scope_schema() -> Value {
    json!({
        "oneOf": [
            tagged("local", json!({})),
            tagged("organisation", json!({ "id": { "type": "string", "minLength": 1 } })),
            tagged("provider", json!({ "id": { "type": "string", "minLength": 1 } }))
        ]
    })
}

fn window_schema(rules: &LensRules) -> Value {
    json!({
        "description": format!("Relative windows are at most {} seconds.", rules.retention_secs),
        "oneOf": [
            tagged("live", json!({})),
            tagged("relative", json!({
                "seconds": { "type": "integer", "minimum": 1, "maximum": rules.retention_secs }
            })),
            tagged("absolute", json!({
                "from_ms": { "type": "integer" },
                "to_ms": { "type": "integer" }
            }))
        ]
    })
}

fn compare_schema() -> Value {
    json!({
        "oneOf": [
            tagged("previous", json!({})),
            tagged("baseline", json!({
                "from_ms": { "type": "integer" },
                "to_ms": { "type": "integer" }
            }))
        ]
    })
}

/// An object whose `kind` names the variant and whose other properties are all required.
fn tagged(kind: &str, extra: Value) -> Value {
    let mut properties = extra.as_object().cloned().unwrap_or_default();
    let mut required = vec![json!("kind")];
    required.extend(properties.keys().map(|k| json!(k)));
    properties.insert("kind".to_owned(), json!({ "const": kind }));
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties
    })
}
