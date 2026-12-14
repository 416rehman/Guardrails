// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Deterministic `fields.json`, `registry.rs`, and `capture.rs` codegen and `--check` drift gate.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::LintError;
use crate::capture_toml::{CaptureConfig, ReclassificationEntry};
pub use crate::codegen_capture::generate_capture_rs;
use crate::descriptor_env::ResolvedSchemaContext;
use crate::io_safe::sync_selected_targets;
use crate::schema_compare::{FieldSnapshot, MapEntrySnapshot};

// Split so licence scanners do not read the generated header as this file's own.
const SPDX_LICENCE: &str = concat!("SPDX-", "License-Identifier");
const SPDX_COPYRIGHT: &str = concat!("SPDX-", "FileCopyrightText");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedRegistryDoc {
    pub schema_version: String,
    pub namespace: String,
    pub options_package: String,
    pub fields: Vec<GeneratedFieldRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub empty_messages: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedMapSpec {
    pub key_type: String,
    pub value_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedFieldRow {
    pub path: String,
    pub package: String,
    pub message: String,
    pub field: String,
    pub number: i32,
    pub data_class: String,
    pub content_kind: Option<String>,
    pub commitment_class: String,
    pub policy_readable: bool,
    pub sealable: bool,
    pub type_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scalar_type: Option<String>,
    pub repeated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub map_entry: Option<GeneratedMapSpec>,
}

pub(crate) fn check_safe_ident(val: &str, label: &str) -> Result<(), LintError> {
    let valid = !val.is_empty()
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'));
    if valid {
        Ok(())
    } else {
        Err(LintError::CaptureOrCodegenViolation {
            target: label.into(),
            detail: format!("unsafe character in codegen identifier `{val}`"),
        })
    }
}

pub fn generate_fields_json(ctx: &ResolvedSchemaContext) -> Result<String, LintError> {
    let mut rows: Vec<GeneratedFieldRow> = ctx.fields.iter().map(snapshot_to_row).collect();
    rows.sort_by(|a, b| a.path.cmp(&b.path));
    let mut seen_paths = BTreeSet::new();
    for r in &rows {
        if !seen_paths.insert(r.path.as_str()) {
            return Err(LintError::CaptureOrCodegenViolation {
                target: r.path.clone(),
                detail: format!("duplicate field path `{}` in schema registry", r.path),
            });
        }
    }
    let mut empty_messages = ctx.empty_messages.clone();
    empty_messages.sort();
    let mut seen_empty = BTreeSet::new();
    for msg in &empty_messages {
        check_safe_ident(msg, "empty_message")?;
        if !seen_empty.insert(msg.as_str()) {
            return Err(LintError::CaptureOrCodegenViolation {
                target: msg.clone(),
                detail: format!("duplicate empty message `{msg}` in schema registry"),
            });
        }
    }
    let doc = GeneratedRegistryDoc {
        schema_version: "grdr.fields.v1alpha1".into(),
        namespace: ctx.namespace.clone(),
        options_package: ctx.options_package.clone(),
        fields: rows,
        empty_messages,
    };
    let mut out =
        serde_json::to_string_pretty(&doc).map_err(|e| LintError::CaptureOrCodegenViolation {
            target: "crates/grdr-schema/registry/fields.json".into(),
            detail: e.to_string(),
        })?;
    out.push('\n');
    Ok(out)
}

pub fn generate_registry_rs(ctx: &ResolvedSchemaContext) -> Result<String, LintError> {
    check_safe_ident(&ctx.options_package, "OPTIONS_PACKAGE")?;
    let mut fields: Vec<&FieldSnapshot> = ctx.fields.iter().collect();
    fields.sort_by(|a, b| a.path.cmp(&b.path));

    let mut seen_paths = BTreeSet::new();
    let mut out = String::new();
    write_generated_header(&mut out)?;
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "use crate::{{CommitmentClass, ContentKind, DataClass}};"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "pub const OPTIONS_PACKAGE: &str = {:?};",
        ctx.options_package
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "#[derive(Clone, Copy, Debug, PartialEq, Eq)]");
    let _ = writeln!(out, "pub struct RegistryMapSpec {{");
    let _ = writeln!(out, "    pub key_type: &'static str,");
    let _ = writeln!(out, "    pub value_type: &'static str,");
    let _ = writeln!(out, "    pub value_type_name: Option<&'static str>,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "#[derive(Clone, Copy, Debug, PartialEq, Eq)]");
    let _ = writeln!(out, "pub struct RegistryFieldSpec {{");
    let _ = writeln!(out, "    pub path: &'static str,");
    let _ = writeln!(out, "    pub package: &'static str,");
    let _ = writeln!(out, "    pub message: &'static str,");
    let _ = writeln!(out, "    pub field: &'static str,");
    let _ = writeln!(out, "    pub number: i32,");
    let _ = writeln!(out, "    pub data_class: DataClass,");
    let _ = writeln!(out, "    pub content_kind: Option<ContentKind>,");
    let _ = writeln!(out, "    pub commitment_class: CommitmentClass,");
    let _ = writeln!(out, "    pub policy_readable: bool,");
    let _ = writeln!(out, "    pub sealable: bool,");
    let _ = writeln!(out, "    pub type_name: Option<&'static str>,");
    let _ = writeln!(out, "    pub scalar_type: Option<&'static str>,");
    let _ = writeln!(out, "    pub repeated: bool,");
    let _ = writeln!(out, "    pub map_entry: Option<RegistryMapSpec>,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "pub const REGISTERED_FIELDS: &[RegistryFieldSpec] = &["
    );
    for f in fields {
        let row = snapshot_to_row(f);
        if !seen_paths.insert(row.path.clone()) {
            return Err(LintError::CaptureOrCodegenViolation {
                target: row.path,
                detail: "duplicate field path in registry codegen".into(),
            });
        }
        check_safe_ident(&row.path, "field.path")?;
        check_safe_ident(&row.package, "field.package")?;
        check_safe_ident(&row.message, "field.message")?;
        check_safe_ident(&row.field, "field.field")?;
        if let Some(ref tn) = row.type_name {
            check_safe_ident(tn, "field.type_name")?;
        }
        if let Some(ref st) = row.scalar_type {
            check_safe_ident(st, "field.scalar_type")?;
        } else if row.type_name.is_none() && row.map_entry.is_none() {
            return Err(LintError::CaptureOrCodegenViolation {
                target: row.path,
                detail: "non-message field is missing scalar_type in registry codegen".into(),
            });
        }
        if let Some(ref map_spec) = row.map_entry {
            check_safe_ident(&map_spec.key_type, "field.map_entry.key_type")?;
            check_safe_ident(&map_spec.value_type, "field.map_entry.value_type")?;
            if let Some(ref vtn) = map_spec.value_type_name {
                check_safe_ident(vtn, "field.map_entry.value_type_name")?;
            }
        }
        let dc_expr = match row.data_class.as_str() {
            "identifier" => "DataClass::Identifier",
            "structural" => "DataClass::Structural",
            "derived" => "DataClass::Derived",
            "content" => "DataClass::Content",
            other => {
                return Err(LintError::CaptureOrCodegenViolation {
                    target: row.path,
                    detail: format!("unknown data_class `{other}` in registry codegen"),
                });
            }
        };
        let ck_expr = match row.content_kind.as_deref() {
            Some("argument") => "Some(ContentKind::Argument)",
            Some("body") => "Some(ContentKind::Body)",
            None => "None",
            Some(other) => {
                return Err(LintError::CaptureOrCodegenViolation {
                    target: row.path,
                    detail: format!("unknown content_kind `{other}` in registry codegen"),
                });
            }
        };
        let cc_expr = match row.commitment_class.as_str() {
            "structural" => "CommitmentClass::Structural",
            "derived" => "CommitmentClass::Derived",
            "identifier" => "CommitmentClass::Identifier",
            "content.argument" => "CommitmentClass::ContentArgument",
            "content.body" => "CommitmentClass::ContentBody",
            other => {
                return Err(LintError::CaptureOrCodegenViolation {
                    target: row.path,
                    detail: format!("unknown commitment_class `{other}` in registry codegen"),
                });
            }
        };
        let tn_expr = match row.type_name.as_deref() {
            Some(tn) => format!("Some({tn:?})"),
            None => "None".to_owned(),
        };
        let st_expr = match row.scalar_type.as_deref() {
            Some(st) => format!("Some({st:?})"),
            None => "None".to_owned(),
        };
        let map_expr = match row.map_entry.as_ref() {
            Some(m) => {
                let vtn_expr = match m.value_type_name.as_deref() {
                    Some(vtn) => format!("Some({vtn:?})"),
                    None => "None".to_owned(),
                };
                format!(
                    "Some(RegistryMapSpec {{\n            key_type: {:?},\n            value_type: {:?},\n            value_type_name: {vtn_expr},\n        }})",
                    m.key_type, m.value_type
                )
            }
            None => "None".to_owned(),
        };
        let _ = writeln!(out, "    RegistryFieldSpec {{");
        let _ = writeln!(out, "        path: {:?},", row.path);
        let _ = writeln!(out, "        package: {:?},", row.package);
        let _ = writeln!(out, "        message: {:?},", row.message);
        let _ = writeln!(out, "        field: {:?},", row.field);
        let _ = writeln!(out, "        number: {},", row.number);
        let _ = writeln!(out, "        data_class: {dc_expr},");
        let _ = writeln!(out, "        content_kind: {ck_expr},");
        let _ = writeln!(out, "        commitment_class: {cc_expr},");
        let _ = writeln!(out, "        policy_readable: {},", row.policy_readable);
        let _ = writeln!(out, "        sealable: {},", row.sealable);
        let _ = writeln!(out, "        type_name: {tn_expr},");
        let _ = writeln!(out, "        scalar_type: {st_expr},");
        let _ = writeln!(out, "        repeated: {},", row.repeated);
        let _ = writeln!(out, "        map_entry: {map_expr},");
        let _ = writeln!(out, "    }},");
    }
    let _ = writeln!(out, "];");
    let _ = writeln!(out);
    let mut empty_messages = ctx.empty_messages.clone();
    empty_messages.sort();
    let mut seen_empty = BTreeSet::new();
    let _ = writeln!(out, "pub const REGISTERED_EMPTY_MESSAGES: &[&str] = &[");
    for msg in empty_messages {
        check_safe_ident(&msg, "empty_message")?;
        if !seen_empty.insert(msg.clone()) {
            return Err(LintError::CaptureOrCodegenViolation {
                target: msg,
                detail: "duplicate empty message in registry codegen".into(),
            });
        }
        let _ = writeln!(out, "    {msg:?},");
    }
    let _ = writeln!(out, "];");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "pub fn find_field(path: &str) -> Option<&'static RegistryFieldSpec> {{"
    );
    let _ = writeln!(
        out,
        "    REGISTERED_FIELDS.iter().find(|entry| entry.path == path)"
    );
    let _ = writeln!(out, "}}");
    Ok(out)
}

pub fn sync_or_check_generated_artifacts(
    root: &Path,
    ctx: &ResolvedSchemaContext,
    capture: &CaptureConfig,
    reclass: &[ReclassificationEntry],
    check_only: bool,
) -> Result<(), LintError> {
    let fields_json = generate_fields_json(ctx)?;
    let registry_rs = generate_registry_rs(ctx)?;
    let capture_rs = generate_capture_rs(capture, reclass)?;

    let targets = [
        ("crates/grdr-schema/registry/fields.json", fields_json),
        ("crates/grdr-schema/src/registry.rs", registry_rs),
        ("crates/grdr-schema/src/capture.rs", capture_rs),
    ];
    sync_selected_targets(root, &targets, check_only)
}

pub(crate) fn check_registry_artifacts(
    root: &Path,
    ctx: &ResolvedSchemaContext,
) -> Result<(), LintError> {
    let targets = [
        (
            "crates/grdr-schema/registry/fields.json",
            generate_fields_json(ctx)?,
        ),
        (
            "crates/grdr-schema/src/registry.rs",
            generate_registry_rs(ctx)?,
        ),
    ];
    sync_selected_targets(root, &targets, true)
}

pub(crate) fn check_capture_artifact(
    root: &Path,
    capture: &CaptureConfig,
    reclass: &[ReclassificationEntry],
) -> Result<(), LintError> {
    let targets = [(
        "crates/grdr-schema/src/capture.rs",
        generate_capture_rs(capture, reclass)?,
    )];
    sync_selected_targets(root, &targets, true)
}

/// The licence and copyright lines (the holder from the brand manifest) and the do-not-edit marker.
pub(crate) fn write_generated_header(out: &mut String) -> Result<(), LintError> {
    let brand =
        grdr_schema::brand::embedded().map_err(|err| LintError::ForeignDescriptorViolation {
            file: grdr_schema::brand::MANIFEST_PATH.into(),
            detail: err.to_string(),
        })?;
    let holder = &brand.legal.copyright_holder;
    let _ = write!(
        out,
        "// {SPDX_LICENCE}: Apache-2.0\n// {SPDX_COPYRIGHT}: {holder}\n// @generated by grdr-schema-lint; do not edit.\n",
    );
    Ok(())
}

fn map_snapshot_to_row(m: &MapEntrySnapshot) -> GeneratedMapSpec {
    GeneratedMapSpec {
        key_type: m.key_type.clone(),
        value_type: m.value_type.clone(),
        value_type_name: m.value_type_name.clone(),
    }
}

fn snapshot_to_row(f: &FieldSnapshot) -> GeneratedFieldRow {
    let type_name = if f.wire_type == 11 {
        let trimmed = f.type_name.trim_start_matches('.');
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    } else {
        None
    };
    let scalar_type = if f.wire_type != 11 && f.map_entry.is_none() {
        crate::descriptor_rules::wire_type_scalar_slug(f.wire_type).map(str::to_owned)
    } else {
        None
    };
    GeneratedFieldRow {
        path: f.path.clone(),
        package: f.package.clone(),
        message: f.message.clone(),
        field: f.field.clone(),
        number: f.number,
        data_class: f.data_class.clone(),
        content_kind: f.content_kind.clone(),
        commitment_class: f.commitment_class.clone(),
        policy_readable: f.policy_readable,
        sealable: f.sealable,
        type_name,
        scalar_type,
        repeated: f.label == "repeated",
        map_entry: f.map_entry.as_ref().map(map_snapshot_to_row),
    }
}
