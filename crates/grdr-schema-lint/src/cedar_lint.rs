// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Cedar 4.x schema and policy-mode linter (`docs/design/12`, `D-08`, `D-51`).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use cedar_policy::{Effect, PolicySet, Schema, ValidationMode, Validator};
use grdr_model::IdentityMode;
use grdr_schema::cedar::{CANONICAL_ACTIONS, CedarPlane, parse_schema};

use crate::{
    LintDomain, LintError, LintFinding, LintSeverity, MAX_LINT_FILE_BYTES, canonicalize_real_dir,
    is_symlink_or_reparse, read_bounded_regular_file, reject_symlinks_under,
};

const RUNTIME_SCHEMA_FILE: &str = "v1alpha2.cedarschema";

const REQUIRED_SCHEDULE_FIELDS: &[&str] = &[
    "window_tags: Set<String>",
    "utc_hour: Long",
    "utc_weekday: Long",
    "in_maintenance: Bool",
];

const REQUIRED_RUNTIME_ENTITIES: &[&str] = &[
    "Organisation",
    "Group",
    "User",
    "Device",
    "Agent",
    "AgentInstance",
    "Session",
    "Process",
    "Executable",
    "Path",
    "Endpoint",
    "ModelEndpoint",
    "McpServer",
    "McpTool",
    "Credential",
    "ConfigTarget",
    "ElevationRoute",
    "UiTarget",
    "Sink",
];

pub fn lint_cedar_dir(dir: &Path, findings: &mut Vec<LintFinding>) -> Result<usize, LintError> {
    let canon_dir = canonicalize_real_dir(dir, "contracts/cedar")?;
    lint_cedar_dir_under(&canon_dir, &canon_dir, findings)
}

pub(crate) fn lint_cedar_dir_under(
    canon_root: &Path,
    dir: &Path,
    findings: &mut Vec<LintFinding>,
) -> Result<usize, LintError> {
    let checked = reject_symlinks_under(canon_root, dir, true)?;
    let dir_meta = fs::symlink_metadata(&checked).map_err(|e| LintError::Io {
        path: dir.display().to_string(),
        detail: e.to_string(),
    })?;
    if is_symlink_or_reparse(&dir_meta) || !dir_meta.is_dir() {
        return Err(LintError::Io {
            path: dir.display().to_string(),
            detail: "contracts/cedar root must be a real non-symlink directory".into(),
        });
    }
    let canon_dir = fs::canonicalize(&checked).map_err(|e| LintError::Io {
        path: dir.display().to_string(),
        detail: e.to_string(),
    })?;
    if !canon_dir.starts_with(canon_root) {
        return Err(LintError::Io {
            path: dir.display().to_string(),
            detail: "cedar directory escapes repository root".into(),
        });
    }

    let mut count: usize = 0;
    let entries = fs::read_dir(&canon_dir).map_err(|e| LintError::Io {
        path: dir.display().to_string(),
        detail: e.to_string(),
    })?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| LintError::Io {
            path: dir.display().to_string(),
            detail: e.to_string(),
        })?;
        let ft = entry.file_type().map_err(|e| LintError::Io {
            path: entry.path().display().to_string(),
            detail: e.to_string(),
        })?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| LintError::Io {
            path: p.display().to_string(),
            detail: e.to_string(),
        })?;
        if ft.is_symlink() || is_symlink_or_reparse(&meta) {
            return Err(LintError::Io {
                path: p.display().to_string(),
                detail: "symlinks are forbidden inside contracts/cedar directory".into(),
            });
        }
        if meta.is_file() && p.extension().and_then(|s| s.to_str()) == Some("cedarschema") {
            paths.push(p);
        }
    }
    paths.sort();

    for path in &paths {
        count = count.saturating_add(1);
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown.cedarschema");
        let content = read_bounded_regular_file(canon_root, path, MAX_LINT_FILE_BYTES)?;
        lint_cedar_schema_file(file_name, &content, findings);
    }
    Ok(count)
}

pub fn lint_cedar_schema_file(file_label: &str, source: &str, findings: &mut Vec<LintFinding>) {
    let schema = match Schema::from_cedarschema_str(source) {
        Ok((schema, _warnings)) => schema,
        Err(err) => {
            findings.push(LintFinding {
                code: "GRDR-LINT-0003".into(),
                domain: LintDomain::Cedar,
                severity: LintSeverity::Error,
                target: file_label.into(),
                message: format!("failed to parse Cedar schema: {err}"),
            });
            return;
        }
    };

    if file_label == RUNTIME_SCHEMA_FILE {
        let action_names: BTreeSet<String> = schema
            .actions()
            .map(|a| a.id().escaped().to_string())
            .collect();
        for canonical in CANONICAL_ACTIONS {
            if !action_names.contains(*canonical) {
                findings.push(LintFinding {
                    code: "GRDR-LINT-0003".into(),
                    domain: LintDomain::Cedar,
                    severity: LintSeverity::Error,
                    target: file_label.into(),
                    message: format!("runtime schema missing canonical action `{canonical}`"),
                });
            }
        }
        for group in ["any", "file", "net", "mcp"] {
            if !action_names.contains(group) {
                findings.push(LintFinding {
                    code: "GRDR-LINT-0003".into(),
                    domain: LintDomain::Cedar,
                    severity: LintSeverity::Error,
                    target: file_label.into(),
                    message: format!("runtime schema missing action group `{group}`"),
                });
            }
        }
        let entities: BTreeSet<String> = schema
            .entity_types()
            .map(|e| e.basename().to_string())
            .collect();
        for req_entity in REQUIRED_RUNTIME_ENTITIES {
            if !entities.contains(*req_entity) {
                findings.push(LintFinding {
                    code: "GRDR-LINT-0003".into(),
                    domain: LintDomain::Cedar,
                    severity: LintSeverity::Error,
                    target: file_label.into(),
                    message: format!("runtime schema missing required entity `{req_entity}`"),
                });
            }
        }
        for field in missing_schedule_fields(source) {
            findings.push(LintFinding {
                code: "GRDR-LINT-0003".into(),
                domain: LintDomain::Cedar,
                severity: LintSeverity::Error,
                target: file_label.into(),
                message: format!("runtime schema `ScheduleContext` must declare `{field}`"),
            });
        }
    }
}

fn missing_schedule_fields(source: &str) -> Vec<&'static str> {
    let block: String = source
        .split_once("type ScheduleContext = {")
        .and_then(|(_, rest)| rest.split_once('}'))
        .map(|(body, _)| body.chars().filter(|c| !c.is_whitespace()).collect())
        .unwrap_or_default();
    REQUIRED_SCHEDULE_FIELDS
        .iter()
        .copied()
        .filter(|field| {
            let compact: String = field.chars().filter(|c| !c.is_whitespace()).collect();
            !block.split(',').any(|declared| declared == compact)
        })
        .collect()
}

pub fn lint_cedar_policy_in_mode(
    pack_id: &str,
    cedar_source: &str,
    identity_mode: IdentityMode,
) -> Result<(), LintError> {
    let schema = parse_schema(CedarPlane::Runtime).map_err(|e| LintError::CedarViolation {
        file: pack_id.into(),
        detail: e.to_string(),
    })?;
    let policy_set = cedar_source
        .parse::<PolicySet>()
        .map_err(|e| LintError::CedarViolation {
            file: pack_id.into(),
            detail: e.to_string(),
        })?;

    if pack_id != "grdr.base" && policy_set.policies().any(|p| p.effect() == Effect::Permit) {
        return Err(LintError::CedarViolation {
            file: pack_id.into(),
            detail: "permit policies are forbidden outside `grdr.base`".into(),
        });
    }

    if identity_mode == IdentityMode::Pseudonymous
        && policy_set.policies().any(policy_references_user_entity)
    {
        return Err(LintError::CedarViolation {
            file: pack_id.into(),
            detail: "policies targeting `Grdr::User` are rejected under `works-council` pseudonymous mode".into(),
        });
    }

    let validator = Validator::new(schema);
    let result = validator.validate(&policy_set, ValidationMode::Strict);
    if !result.validation_passed() {
        let detail = result
            .validation_errors()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(LintError::CedarViolation {
            file: pack_id.into(),
            detail,
        });
    }
    Ok(())
}

fn policy_references_user_entity(policy: &cedar_policy::Policy) -> bool {
    let canonical = policy.to_string();
    let stripped: String = canonical.chars().filter(|c| !c.is_whitespace()).collect();
    stripped.contains("Grdr::User")
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUNTIME_SCHEMA: &str = include_str!("../../../contracts/cedar/v1alpha2.cedarschema");

    fn findings_for(file: &str, source: &str) -> Vec<LintFinding> {
        let mut findings = Vec::new();
        lint_cedar_schema_file(file, source, &mut findings);
        findings
    }

    #[test]
    fn the_shipped_runtime_schema_declares_every_schedule_field() {
        assert!(missing_schedule_fields(RUNTIME_SCHEMA).is_empty());
        assert!(findings_for(RUNTIME_SCHEMA_FILE, RUNTIME_SCHEMA).is_empty());
    }

    #[test]
    fn an_empty_schedule_context_is_reported_field_by_field() {
        let reserved = RUNTIME_SCHEMA.replacen(
            "type ScheduleContext = {\n    window_tags: Set<String>,\n    utc_hour: Long,\n    utc_weekday: Long,\n    in_maintenance: Bool,\n  };",
            "type ScheduleContext = {};",
            1,
        );
        assert_ne!(reserved, RUNTIME_SCHEMA);
        assert_eq!(missing_schedule_fields(&reserved), REQUIRED_SCHEDULE_FIELDS);
        assert_eq!(
            findings_for(RUNTIME_SCHEMA_FILE, &reserved).len(),
            REQUIRED_SCHEDULE_FIELDS.len()
        );
    }

    #[test]
    fn a_schedule_field_with_the_wrong_type_is_reported() {
        let wrong = RUNTIME_SCHEMA.replacen("utc_hour: Long", "utc_hour: String", 1);
        assert_eq!(missing_schedule_fields(&wrong), ["utc_hour: Long"]);
    }
}
