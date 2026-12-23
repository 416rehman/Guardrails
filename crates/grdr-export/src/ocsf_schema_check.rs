// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Checks an event against the OCSF schema subsets in `contracts/ocsf/` (1.9.0 and 1.3.0) and the
//! provisional `adr` extension: the class exists, every attribute is one the class (or its
//! object) defines, with the type and enum values the schema gives, and every required
//! attribute is present.

use std::sync::OnceLock;

use serde_json::Value;

const SUBSET_19: &str = include_str!("../../../contracts/ocsf/ocsf-1.9.0.subset.json");
const SUBSET_13: &str = include_str!("../../../contracts/ocsf/ocsf-1.3.0.subset.json");
const ADR_EXTENSION: &str = include_str!("../../../contracts/ocsf/adr-0.1.0.extension.json");
const FREE_FORM_OBJECT: &str = "object";
const ADR_PROFILE: &str = "adr/adr";

struct Schemas {
    v19: Value,
    v13: Value,
    adr: Value,
}

/// The schema one event is checked against: the subset of its OCSF version, and the extension
/// when the version is the one the extension targets.
struct Schema<'a> {
    subset: &'a Value,
    extension: Option<&'a Value>,
}

static PARSED: OnceLock<Schemas> = OnceLock::new();

fn schemas() -> &'static Schemas {
    PARSED.get_or_init(|| Schemas {
        v19: serde_json::from_str(SUBSET_19).expect("the 1.9.0 subset is valid JSON"),
        v13: serde_json::from_str(SUBSET_13).expect("the 1.3.0 subset is valid JSON"),
        adr: serde_json::from_str(ADR_EXTENSION).expect("the adr extension is valid JSON"),
    })
}

pub(crate) fn validate_event(event: &Value) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    let version = event["metadata"]["version"].as_str().unwrap_or_default();
    let schemas = schemas();
    let schema = match version {
        "1.9.0" => Schema {
            subset: &schemas.v19,
            extension: Some(&schemas.adr),
        },
        "1.3.0" => Schema {
            subset: &schemas.v13,
            extension: None,
        },
        other => {
            return Err(vec![format!(
                "metadata.version `{other}` has no schema subset"
            )]);
        }
    };
    let uid = event.get("class_uid").and_then(Value::as_u64);
    let class = uid.and_then(|uid| schema.class(uid));
    match class {
        None => problems.push("class_uid is not in the schema subset".to_owned()),
        Some(class) => {
            if class["category_uid"] != event["category_uid"] {
                problems.push("category_uid does not belong to the class".to_owned());
            }
            let mut attributes = class["attributes"].clone();
            if schema.has_adr_profile(event)
                && let (Some(defined), Some(extension)) = (
                    attributes.as_object_mut(),
                    schema
                        .extension
                        .and_then(|ext| ext["profile_attributes"].as_object()),
                )
            {
                defined.extend(extension.clone());
            }
            check_object(
                event,
                &attributes,
                &Value::Null,
                "event",
                &schema,
                &mut problems,
            );
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

impl Schema<'_> {
    fn class(&self, uid: u64) -> Option<&Value> {
        self.subset["classes"]
            .as_object()?
            .values()
            .chain(
                self.extension
                    .and_then(|ext| ext["classes"].as_object())
                    .into_iter()
                    .flat_map(|classes| classes.values()),
            )
            .find(|class| class["class_uid"].as_u64() == Some(uid))
    }

    fn object(&self, name: &str) -> Option<&Value> {
        let definition = &self.subset["objects"][name];
        let extended = self.extension.map(|ext| &ext["objects"][name]);
        [Some(definition), extended]
            .into_iter()
            .flatten()
            .find(|candidate| !candidate.is_null())
    }

    fn has_adr_profile(&self, event: &Value) -> bool {
        event["metadata"]["profiles"]
            .as_array()
            .is_some_and(|profiles| profiles.iter().any(|p| p == ADR_PROFILE))
    }
}

fn check_object(
    value: &Value,
    attributes: &Value,
    at_least_one: &Value,
    path: &str,
    schema: &Schema<'_>,
    problems: &mut Vec<String>,
) {
    let (Some(fields), Some(defined)) = (value.as_object(), attributes.as_object()) else {
        problems.push(format!("{path}: expected an object"));
        return;
    };
    for (name, attribute) in defined {
        if attribute["required"] == true && !fields.contains_key(name) {
            problems.push(format!("{path}: required `{name}` is missing"));
        }
    }
    if let Some(any_of) = at_least_one.as_array()
        && !any_of
            .iter()
            .any(|name| name.as_str().is_some_and(|name| fields.contains_key(name)))
    {
        problems.push(format!("{path}: needs one of {any_of:?}"));
    }
    for (name, field) in fields {
        match defined.get(name) {
            None => problems.push(format!("{path}: `{name}` is not an attribute here")),
            Some(attribute) => check_attribute(
                field,
                attribute,
                &format!("{path}.{name}"),
                schema,
                problems,
            ),
        }
    }
}

fn check_attribute(
    value: &Value,
    attribute: &Value,
    path: &str,
    schema: &Schema<'_>,
    problems: &mut Vec<String>,
) {
    if attribute["is_array"] == true {
        let Some(items) = value.as_array() else {
            problems.push(format!("{path}: expected an array"));
            return;
        };
        for (index, item) in items.iter().enumerate() {
            check_scalar_or_object(
                item,
                attribute,
                &format!("{path}[{index}]"),
                schema,
                problems,
            );
        }
        return;
    }
    check_scalar_or_object(value, attribute, path, schema, problems);
}

fn check_scalar_or_object(
    value: &Value,
    attribute: &Value,
    path: &str,
    schema: &Schema<'_>,
    problems: &mut Vec<String>,
) {
    let kind = attribute["type"].as_str().unwrap_or_default();
    match kind {
        "object_t" => check_nested(value, attribute, path, schema, problems),
        "integer_t" | "long_t" | "timestamp_t" | "port_t" => {
            let Some(number) = value.as_i64() else {
                problems.push(format!("{path}: expected an integer"));
                return;
            };
            if let Some(allowed) = attribute["enum"].as_array()
                && !allowed.iter().any(|id| id.as_i64() == Some(number))
            {
                problems.push(format!("{path}: {number} is not in the schema's enum"));
            }
        }
        "boolean_t" => {
            if !value.is_boolean() {
                problems.push(format!("{path}: expected a boolean"));
            }
        }
        "json_t" => {}
        _ => {
            if !value.is_string() {
                problems.push(format!("{path}: expected a string"));
            }
        }
    }
}

fn check_nested(
    value: &Value,
    attribute: &Value,
    path: &str,
    schema: &Schema<'_>,
    problems: &mut Vec<String>,
) {
    let object = attribute["object"].as_str().unwrap_or_default();
    if object == FREE_FORM_OBJECT {
        if !value.is_object() {
            problems.push(format!("{path}: expected an object"));
        }
        return;
    }
    let Some(definition) = schema.object(object) else {
        problems.push(format!(
            "{path}: object `{object}` is not in the schema subset"
        ));
        return;
    };
    check_object(
        value,
        &definition["attributes"],
        &definition["at_least_one"],
        path,
        schema,
        problems,
    );
}
