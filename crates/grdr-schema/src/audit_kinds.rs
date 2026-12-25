// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Every audit entry kind the server records: how long it is kept, what it links to in the
//! console and whether repeats are merged. One manifest declares them; the server keeps and
//! limits entries by these rows and never compares kind names in code.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use serde::Deserialize;

pub const EMBEDDED_AUDIT_KINDS_JSON: &str = include_str!("../../../contracts/audit_kinds.json");

/// How an entry is kept. Only routine entries count against an organisation's routine bound;
/// a security entry leaves the history by age alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditRetentionClass {
    Security,
    Routine,
}

/// What repeats of a kind are counted against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditLimitSubject {
    /// The device the entry is about.
    Device,
    /// The enrolment credential the device enrolled with.
    Credential,
    /// The principal that acted.
    Actor,
    /// The same actor reporting the same event about the same target.
    Source,
}

/// One manifest row, naming either one `kind` or a family by `prefix`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditKindSpec {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    pub class: AuditRetentionClass,
    /// Console object kind the entry's target opens.
    #[serde(default)]
    pub target: Option<String>,
    /// Repeats of this kind per subject beyond the budget are counted on one entry, whatever
    /// its class: a count displaces nothing.
    #[serde(default)]
    pub limit_by: Option<AuditLimitSubject>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditKindManifest {
    pub kinds: Vec<AuditKindSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("GRDR-SCHEMA-0102: audit kinds manifest is invalid: {0}")]
pub struct AuditKindsError(String);

/// The row for a kind the manifest does not declare: kept as security, never limited.
const UNDECLARED: AuditKindSpec = AuditKindSpec {
    kind: None,
    prefix: None,
    class: AuditRetentionClass::Security,
    target: None,
    limit_by: None,
};

static EMBEDDED: LazyLock<Result<AuditKindManifest, AuditKindsError>> =
    LazyLock::new(|| parse_audit_kinds(EMBEDDED_AUDIT_KINDS_JSON));

/// Fails on an unknown field, a row naming both or neither of `kind` and `prefix`, or a name
/// declared twice.
pub fn parse_audit_kinds(json: &str) -> Result<AuditKindManifest, AuditKindsError> {
    let manifest: AuditKindManifest =
        serde_json::from_str(json).map_err(|e| AuditKindsError(e.to_string()))?;
    let mut seen = BTreeSet::new();
    for row in &manifest.kinds {
        let name = match (&row.kind, &row.prefix) {
            (Some(name), None) | (None, Some(name)) if !name.is_empty() => name,
            _ => {
                return Err(AuditKindsError(
                    "each row names exactly one of kind or prefix".into(),
                ));
            }
        };
        if !seen.insert(name.clone()) {
            return Err(AuditKindsError(format!("{name} is declared twice")));
        }
    }
    Ok(manifest)
}

/// The embedded manifest, or the reason it cannot be read.
pub fn audit_kinds_manifest() -> Result<&'static AuditKindManifest, AuditKindsError> {
    EMBEDDED.as_ref().map_err(Clone::clone)
}

impl AuditKindManifest {
    /// The row for `kind`: its exact row, else the longest matching prefix, else the
    /// undeclared default.
    pub fn spec_for(&self, kind: &str) -> &AuditKindSpec {
        self.row_for(kind).unwrap_or(&UNDECLARED)
    }

    /// Whether a row names `kind`, exactly or by prefix.
    pub fn declares(&self, kind: &str) -> bool {
        self.row_for(kind).is_some()
    }

    fn row_for(&self, kind: &str) -> Option<&AuditKindSpec> {
        self.kinds
            .iter()
            .find(|row| row.kind.as_deref() == Some(kind))
            .or_else(|| {
                self.kinds
                    .iter()
                    .filter(|row| row.prefix.as_deref().is_some_and(|p| kind.starts_with(p)))
                    .max_by_key(|row| row.prefix.as_deref().map_or(0, str::len))
            })
    }
}

/// The row for `kind` in the embedded manifest; the undeclared default when it cannot be read.
pub fn audit_kind_spec(kind: &str) -> &'static AuditKindSpec {
    match audit_kinds_manifest() {
        Ok(manifest) => manifest.spec_for(kind),
        Err(_) => &UNDECLARED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_rows_beat_prefix_rows_and_undeclared_kinds_are_security() {
        let manifest = audit_kinds_manifest().expect("embedded manifest parses");
        assert_eq!(
            manifest.spec_for("device.token_denied").class,
            AuditRetentionClass::Routine
        );
        assert_eq!(
            manifest.spec_for("policy.rule.updated").class,
            AuditRetentionClass::Security
        );
        assert_eq!(
            manifest.spec_for("device.admitted").class,
            AuditRetentionClass::Security
        );
        assert_eq!(manifest.spec_for("device.admitted").limit_by, None);
        assert_eq!(manifest.spec_for("not.declared"), &UNDECLARED);
    }

    #[test]
    fn rows_must_name_one_kind_once() {
        for bad in [
            r#"{"kinds":[{"class":"security"}]}"#,
            r#"{"kinds":[{"kind":"a","prefix":"b","class":"security"}]}"#,
            r#"{"kinds":[{"kind":"a","class":"security"},{"kind":"a","class":"routine"}]}"#,
            r#"{"kinds":[{"kind":"a","class":"security","extra":1}]}"#,
        ] {
            assert!(parse_audit_kinds(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_security_kind_may_count_its_repeats() {
        let manifest =
            parse_audit_kinds(r#"{"kinds":[{"kind":"a","class":"security","limit_by":"device"}]}"#)
                .expect("parses");
        assert_eq!(
            manifest.spec_for("a").limit_by,
            Some(AuditLimitSubject::Device)
        );
    }

    #[test]
    fn an_enrolment_counts_repeats_by_credential() {
        let spec = audit_kind_spec("device.enrolled");
        assert_eq!(spec.class, AuditRetentionClass::Security);
        assert_eq!(spec.limit_by, Some(AuditLimitSubject::Credential));
    }
}
