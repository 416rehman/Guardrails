// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Reads `schema/health.toml`, refuses a registry that breaks its rules, and writes
//! `generated.rs`. The committed file must equal what this module generates.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;

use serde::Deserialize;

use super::{HealthScope, HealthSeverity};

const SOURCE: &str = include_str!("../../../../schema/health.toml");
const COMMITTED: &str = include_str!("generated.rs");
const SCHEMA: &str = "grdr.health.v1alpha1";
const MAX_CODE_BYTES: usize = 63;
const SPDX_LICENCE: &str = concat!("SPDX-", "License-Identifier");
const SPDX_COPYRIGHT: &str = concat!("SPDX-", "FileCopyrightText");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    schema: String,
    condition: Vec<Condition>,
    sensor_reason: Vec<SensorReason>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Condition {
    code: String,
    severity: HealthSeverity,
    scopes: Vec<HealthScope>,
    owner: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SensorReason {
    code: String,
}

fn is_code(code: &str, separator: char) -> bool {
    code.len() <= MAX_CODE_BYTES
        && code.starts_with(|ch: char| ch.is_ascii_lowercase())
        && code.split(separator).all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

fn is_owner(owner: &str) -> bool {
    owner
        .strip_prefix("design/")
        .is_some_and(|number| number.len() == 2 && number.bytes().all(|byte| byte.is_ascii_digit()))
}

fn pascal_case(code: &str) -> String {
    code.split('_')
        .flat_map(|part| {
            let mut chars = part.chars();
            chars
                .next()
                .map(|first| first.to_ascii_uppercase())
                .into_iter()
                .chain(chars)
        })
        .collect()
}

fn validate(registry: &Registry) -> Result<(), String> {
    if registry.schema != SCHEMA {
        return Err(format!("schema must be {SCHEMA}"));
    }
    let mut seen = BTreeSet::new();
    for condition in &registry.condition {
        let code = &condition.code;
        if !is_code(code, '-') || !seen.insert(code.as_str()) {
            return Err(format!("condition code {code} is invalid or repeated"));
        }
        if condition.scopes.is_empty() {
            return Err(format!("condition {code} needs a scope"));
        }
        let scopes: BTreeSet<_> = condition.scopes.iter().collect();
        if scopes.len() != condition.scopes.len() {
            return Err(format!("condition {code} repeats a scope"));
        }
        if !is_owner(&condition.owner) {
            return Err(format!("condition {code} owner must look like design/11"));
        }
    }
    for reason in &registry.sensor_reason {
        let code = &reason.code;
        if !is_code(code, '_') || !seen.insert(code.as_str()) {
            return Err(format!("sensor reason {code} is invalid or repeated"));
        }
    }
    Ok(())
}

fn binding(code: &str) -> String {
    code.replace('-', "_").to_ascii_uppercase()
}

fn render(mut registry: Registry) -> Result<String, String> {
    registry.condition.sort_by(|a, b| a.code.cmp(&b.code));
    registry.sensor_reason.sort_by(|a, b| a.code.cmp(&b.code));
    for condition in &mut registry.condition {
        condition.scopes.sort_unstable();
    }
    let holder = &crate::brand::embedded()
        .map_err(|err| err.to_string())?
        .legal
        .copyright_holder;
    let mut out = format!(
        "// {SPDX_LICENCE}: Apache-2.0\n// {SPDX_COPYRIGHT}: {holder}\n// @generated from schema/health.toml. Regenerate with\n// `cargo test -p grdr-schema --locked -- --ignored regenerate_health_registry`.\n\nuse super::{{HealthCode, HealthCondition, HealthScope, HealthSeverity}};\n\n"
    );
    for condition in &registry.condition {
        let name = binding(&condition.code);
        let code = &condition.code;
        writeln!(out, "pub const {name}: HealthCode = HealthCode({code:?});").map_err(fmt_error)?;
    }
    out.push_str("\npub const ALL: &[HealthCondition] = &[\n");
    for condition in &registry.condition {
        let scopes: Vec<String> = condition
            .scopes
            .iter()
            .map(|scope| format!("HealthScope::{scope:?}"))
            .collect();
        writeln!(
            out,
            "    HealthCondition {{\n        code: {},\n        severity: HealthSeverity::{:?},\n        scopes: &[{}],\n        owner: {:?},\n    }},",
            binding(&condition.code),
            condition.severity,
            scopes.join(", "),
            condition.owner,
        )
        .map_err(fmt_error)?;
    }
    out.push_str(
        "];\n\n#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum SensorReasonCode {\n",
    );
    for reason in &registry.sensor_reason {
        writeln!(out, "    {},", pascal_case(&reason.code)).map_err(fmt_error)?;
    }
    out.push_str("}\n\nimpl SensorReasonCode {\n    pub const ALL: &[Self] = &[\n");
    for reason in &registry.sensor_reason {
        writeln!(out, "        Self::{},", pascal_case(&reason.code)).map_err(fmt_error)?;
    }
    out.push_str(
        "    ];\n\n    #[must_use]\n    pub const fn as_str(self) -> &'static str {\n        match self {\n",
    );
    for reason in &registry.sensor_reason {
        let variant = pascal_case(&reason.code);
        writeln!(out, "            Self::{variant} => {:?},", reason.code).map_err(fmt_error)?;
    }
    out.push_str("        }\n    }\n}\n");
    Ok(out)
}

fn fmt_error(_: std::fmt::Error) -> String {
    "could not write generated source".to_owned()
}

fn generate(source: &str) -> Result<String, String> {
    let registry: Registry = toml::from_str(source).map_err(|err| err.to_string())?;
    validate(&registry)?;
    render(registry)
}

fn registry_with(replacement: (&str, &str)) -> String {
    SOURCE.replacen(replacement.0, replacement.1, 1)
}

#[test]
fn committed_generated_source_matches_the_registry() {
    assert_eq!(
        COMMITTED.replace("\r\n", "\n"),
        generate(&SOURCE.replace("\r\n", "\n")).expect("registry is valid")
    );
}

#[test]
fn the_two_sensor_conditions_and_every_reason_are_registered() {
    let codes: Vec<&str> = super::ALL
        .iter()
        .map(|entry| entry.code().as_str())
        .collect();
    assert_eq!(codes, ["sensor-reduced", "sensor-unavailable"]);
    assert_eq!(
        super::find("sensor-unavailable").map(|entry| entry.severity),
        Some(HealthSeverity::Degraded)
    );
    assert!(super::find("poll_failed").is_none());
    assert!(
        super::SensorReasonCode::ALL
            .iter()
            .any(|reason| reason.as_str() == "ring_buffer_not_attached")
    );
    for reason in super::SensorReasonCode::ALL {
        assert_eq!(
            serde_json::to_value(reason).expect("serialise"),
            reason.as_str()
        );
    }
}

#[test]
fn a_registry_that_breaks_a_rule_is_refused() {
    let refusals = [
        ("schema = \"grdr.health.v1alpha1\"", "schema = \"other\""),
        ("code = \"sensor-reduced\"", "code = \"Sensor_Reduced\""),
        ("code = \"sensor-reduced\"", "code = \"sensor-unavailable\""),
        ("scopes = [\"collector\"]", "scopes = []"),
        (
            "scopes = [\"collector\"]",
            "scopes = [\"collector\", \"collector\"]",
        ),
        ("owner = \"design/11\"", "owner = \"11\""),
        ("code = \"poll_failed\"", "code = \"dispatch_failed\""),
        ("code = \"poll_failed\"", "code = \"poll-failed\""),
        ("severity = \"warn\"", "severity = \"loud\""),
        ("owner = \"design/11\"", "owner = \"design/11\"\nextra = 1"),
    ];
    for refusal in refusals {
        assert!(
            generate(&registry_with(refusal)).is_err(),
            "accepted {refusal:?}"
        );
    }
}

#[test]
#[ignore = "writes generated.rs when asked to"]
fn regenerate_health_registry() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/health/generated.rs");
    std::fs::write(
        path,
        generate(&SOURCE.replace("\r\n", "\n")).expect("registry is valid"),
    )
    .expect("write generated.rs");
}
