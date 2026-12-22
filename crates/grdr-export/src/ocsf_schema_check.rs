// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Checks an event against the OCSF 1.9.0 schema subset in `contracts/ocsf/`: the class exists,
//! every attribute is one the class (or its object) defines, with the type and enum values the
//! schema gives, and every required attribute is present.

use std::sync::OnceLock;

use serde_json::Value;

const SUBSET: &str = include_str!("../../../contracts/ocsf/ocsf-1.9.0.subset.json");
const FREE_FORM_OBJECT: &str = "object";

static PARSED: OnceLock<Value> = OnceLock::new();

fn subset() -> &'static Value {
    PARSED.get_or_init(|| serde_json::from_str(SUBSET).expect("the schema subset is valid JSON"))
}

pub(crate) fn validate_event(event: &Value) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    let class = event
        .get("class_uid")
        .and_then(Value::as_u64)
        .and_then(|uid| {
            subset()["classes"]
                .as_object()?
                .values()
                .find(|class| class["class_uid"].as_u64() == Some(uid))
        });
    match class {
        None => problems.push("class_uid is not in the schema subset".to_owned()),
        Some(class) => {
            if class["category_uid"] != event["category_uid"] {
                problems.push("category_uid does not belong to the class".to_owned());
            }
            check_object(
                event,
                &class["attributes"],
                &Value::Null,
                "event",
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

fn check_object(
    value: &Value,
    attributes: &Value,
    at_least_one: &Value,
    path: &str,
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
            Some(attribute) => {
                check_attribute(field, attribute, &format!("{path}.{name}"), problems)
            }
        }
    }
}

fn check_attribute(value: &Value, attribute: &Value, path: &str, problems: &mut Vec<String>) {
    if attribute["is_array"] == true {
        let Some(items) = value.as_array() else {
            problems.push(format!("{path}: expected an array"));
            return;
        };
        for (index, item) in items.iter().enumerate() {
            check_scalar_or_object(item, attribute, &format!("{path}[{index}]"), problems);
        }
        return;
    }
    check_scalar_or_object(value, attribute, path, problems);
}

fn check_scalar_or_object(
    value: &Value,
    attribute: &Value,
    path: &str,
    problems: &mut Vec<String>,
) {
    let kind = attribute["type"].as_str().unwrap_or_default();
    match kind {
        "object_t" => check_nested(value, attribute, path, problems),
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

fn check_nested(value: &Value, attribute: &Value, path: &str, problems: &mut Vec<String>) {
    let object = attribute["object"].as_str().unwrap_or_default();
    if object == FREE_FORM_OBJECT {
        if !value.is_object() {
            problems.push(format!("{path}: expected an object"));
        }
        return;
    }
    let definition = &subset()["objects"][object];
    if definition.is_null() {
        problems.push(format!(
            "{path}: object `{object}` is not in the schema subset"
        ));
        return;
    }
    check_object(
        value,
        &definition["attributes"],
        &definition["at_least_one"],
        path,
        problems,
    );
}
