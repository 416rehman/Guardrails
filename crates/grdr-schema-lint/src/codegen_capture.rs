// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Deterministic `capture.rs` codegen helpers (`SL13`, RFC 0006).

use std::fmt::Write as _;

use crate::LintError;
use crate::capture_toml::{CaptureConfig, CaptureLevelRow, ReclassKind, ReclassificationEntry};
use crate::codegen::{check_safe_ident, write_generated_header};

pub fn generate_capture_rs(
    capture: &CaptureConfig,
    reclass: &[ReclassificationEntry],
) -> Result<String, LintError> {
    if capture.levels.is_empty() {
        return Err(LintError::CaptureOrCodegenViolation {
            target: "crates/grdr-schema/capture.toml".into(),
            detail: "cannot generate capture.rs from empty capture levels".into(),
        });
    }
    check_safe_ident(&capture.schema, "CAPTURE_SCHEMA_VERSION")?;
    check_safe_ident(&capture.default_level, "DEFAULT_CAPTURE_LEVEL")?;
    for lvl in &capture.levels {
        check_safe_ident(&lvl.name, "capture.level.name")?;
    }
    for entry in reclass {
        check_safe_ident(&entry.rfc, "reclass.rfc")?;
        check_safe_ident(&entry.target, "reclass.target")?;
        check_safe_ident(&entry.from, "reclass.from")?;
        check_safe_ident(&entry.to, "reclass.to")?;
        if let Some(ref succ) = entry.successor {
            check_safe_ident(succ, "reclass.successor")?;
        }
    }
    let default_spec = capture
        .levels
        .iter()
        .find(|lvl| lvl.name == capture.default_level)
        .ok_or_else(|| LintError::CaptureOrCodegenViolation {
            target: "crates/grdr-schema/capture.toml".into(),
            detail: format!(
                "default capture level `{}` not found",
                capture.default_level
            ),
        })?;

    let mut out = String::new();
    write_generated_header(&mut out)?;
    let _ = writeln!(out);
    let _ = writeln!(out, "use crate::CommitmentClass;");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "pub const CAPTURE_SCHEMA_VERSION: &str = {:?};",
        capture.schema
    );
    let _ = writeln!(
        out,
        "pub const DEFAULT_CAPTURE_LEVEL: &str = {:?};",
        capture.default_level
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "#[derive(Clone, Copy, Debug, PartialEq, Eq)]");
    let _ = writeln!(out, "pub enum CaptureDisposition {{");
    let _ = writeln!(out, "    Withheld,");
    let _ = writeln!(out, "    Redacted,");
    let _ = writeln!(out, "    DigestOnly,");
    let _ = writeln!(out, "    Pseudonymous,");
    let _ = writeln!(out, "    Full,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "#[derive(Clone, Copy, Debug, PartialEq, Eq)]");
    let _ = writeln!(out, "pub enum ReclassHoldKind {{");
    let _ = writeln!(out, "    Field,");
    let _ = writeln!(out, "    Level,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "#[derive(Clone, Copy, Debug, PartialEq, Eq)]");
    let _ = writeln!(out, "pub struct CaptureLevelSpec {{");
    let _ = writeln!(out, "    pub name: &'static str,");
    let _ = writeln!(out, "    pub rank: u8,");
    let _ = writeln!(out, "    pub structural: CaptureDisposition,");
    let _ = writeln!(out, "    pub derived: CaptureDisposition,");
    let _ = writeln!(out, "    pub identifier: CaptureDisposition,");
    let _ = writeln!(out, "    pub content_argument: CaptureDisposition,");
    let _ = writeln!(out, "    pub content_body: CaptureDisposition,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "#[derive(Clone, Copy, Debug, PartialEq, Eq)]");
    let _ = writeln!(out, "pub struct PendingReclassificationHold {{");
    let _ = writeln!(out, "    pub kind: ReclassHoldKind,");
    let _ = writeln!(out, "    pub rfc: &'static str,");
    let _ = writeln!(out, "    pub target: &'static str,");
    let _ = writeln!(out, "    pub successor: Option<&'static str>,");
    let _ = writeln!(out, "    pub from_disposition: &'static str,");
    let _ = writeln!(out, "    pub to_disposition: &'static str,");
    let _ = writeln!(out, "    pub from_sealable: Option<bool>,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "pub const CAPTURE_LEVELS: &[CaptureLevelSpec] = &[");
    for lvl in &capture.levels {
        write_capture_level_spec(&mut out, lvl, "    ")?;
        let _ = writeln!(out, ",");
    }
    let _ = writeln!(out, "];");
    let _ = writeln!(out);
    let holds: Vec<&ReclassificationEntry> = reclass
        .iter()
        .filter(|r| matches!(r.kind, ReclassKind::Field | ReclassKind::Level))
        .collect();
    if holds.is_empty() {
        let _ = writeln!(
            out,
            "pub const RECLASSIFICATION_HOLDS: &[PendingReclassificationHold] = &[];"
        );
    } else {
        let _ = writeln!(
            out,
            "pub const RECLASSIFICATION_HOLDS: &[PendingReclassificationHold] = &["
        );
        for entry in holds {
            let kind_expr = match entry.kind {
                ReclassKind::Field => "ReclassHoldKind::Field",
                _ => "ReclassHoldKind::Level",
            };
            let _ = writeln!(out, "    PendingReclassificationHold {{");
            let _ = writeln!(out, "        kind: {kind_expr},");
            let _ = writeln!(out, "        rfc: {:?},", entry.rfc);
            let _ = writeln!(out, "        target: {:?},", entry.target);
            match entry.successor {
                Some(ref s) => {
                    let _ = writeln!(out, "        successor: Some({:?}),", s);
                }
                None => {
                    let _ = writeln!(out, "        successor: None,");
                }
            }
            let _ = writeln!(out, "        from_disposition: {:?},", entry.from);
            let _ = writeln!(out, "        to_disposition: {:?},", entry.to);
            let _ = writeln!(out, "        from_sealable: {:?},", entry.from_sealable);
            let _ = writeln!(out, "    }},");
        }
        let _ = writeln!(out, "];");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "impl CaptureDisposition {{");
    let _ = writeln!(
        out,
        "    /// Returns the strictest lattice meet of two dispositions, converging incomparable protections to `Withheld`."
    );
    let _ = writeln!(
        out,
        "    pub const fn meet_strictest(self, other: Self) -> Self {{"
    );
    let _ = writeln!(out, "        match (self, other) {{");
    let _ = writeln!(
        out,
        "            (Self::Withheld, _) | (_, Self::Withheld) => Self::Withheld,"
    );
    let _ = writeln!(out, "            (Self::Full, x) | (x, Self::Full) => x,");
    let _ = writeln!(
        out,
        "            (Self::Redacted, Self::Redacted) => Self::Redacted,"
    );
    let _ = writeln!(
        out,
        "            (Self::DigestOnly, Self::DigestOnly) => Self::DigestOnly,"
    );
    let _ = writeln!(
        out,
        "            (Self::Pseudonymous, Self::Pseudonymous) => Self::Pseudonymous,"
    );
    let _ = writeln!(
        out,
        "            (Self::Redacted, Self::DigestOnly | Self::Pseudonymous)"
    );
    let _ = writeln!(
        out,
        "            | (Self::DigestOnly | Self::Pseudonymous, Self::Redacted)"
    );
    let _ = writeln!(out, "            | (Self::DigestOnly, Self::Pseudonymous)");
    let _ = writeln!(
        out,
        "            | (Self::Pseudonymous, Self::DigestOnly) => Self::Withheld,"
    );
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "impl CaptureLevelSpec {{");
    let _ = writeln!(
        out,
        "    pub const fn for_class(&self, class: CommitmentClass) -> CaptureDisposition {{"
    );
    let _ = writeln!(out, "        match class {{");
    let _ = writeln!(
        out,
        "            CommitmentClass::Structural => self.structural,"
    );
    let _ = writeln!(out, "            CommitmentClass::Derived => self.derived,");
    let _ = writeln!(
        out,
        "            CommitmentClass::Identifier => self.identifier,"
    );
    let _ = writeln!(
        out,
        "            CommitmentClass::ContentArgument => self.content_argument,"
    );
    let _ = writeln!(
        out,
        "            CommitmentClass::ContentBody => self.content_body,"
    );
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "pub fn find_capture_level(name: &str) -> Option<&'static CaptureLevelSpec> {{"
    );
    let _ = writeln!(
        out,
        "    CAPTURE_LEVELS.iter().find(|lvl| lvl.name == name)"
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "pub fn has_reclassification_hold(target: &str) -> bool {{"
    );
    let _ = writeln!(out, "    RECLASSIFICATION_HOLDS");
    let _ = writeln!(out, "        .iter()");
    let _ = writeln!(
        out,
        "        .any(|hold| hold.target == target || hold.successor == Some(target))"
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = write!(
        out,
        "pub const DEFAULT_CAPTURE_LEVEL_SPEC: CaptureLevelSpec = "
    );
    write_capture_level_spec(&mut out, default_spec, "")?;
    let _ = writeln!(out, ";");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "pub fn default_capture_level() -> &'static CaptureLevelSpec {{"
    );
    let _ = writeln!(
        out,
        "    match find_capture_level(DEFAULT_CAPTURE_LEVEL) {{"
    );
    let _ = writeln!(out, "        Some(spec) => spec,");
    let _ = writeln!(out, "        None => &DEFAULT_CAPTURE_LEVEL_SPEC,");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    Ok(out)
}

fn write_capture_level_spec(
    out: &mut String,
    lvl: &CaptureLevelRow,
    indent: &str,
) -> Result<(), LintError> {
    let disp = |cls: &str| -> Result<&'static str, LintError> {
        match lvl.dispositions.get(cls).map(String::as_str) {
            Some("full") => Ok("CaptureDisposition::Full"),
            Some("pseudonymous") => Ok("CaptureDisposition::Pseudonymous"),
            Some("digest_only") => Ok("CaptureDisposition::DigestOnly"),
            Some("redacted") => Ok("CaptureDisposition::Redacted"),
            Some("withheld") => Ok("CaptureDisposition::Withheld"),
            other => Err(LintError::CaptureOrCodegenViolation {
                target: "crates/grdr-schema/capture.toml".into(),
                detail: format!(
                    "level `{}` class `{cls}` has invalid disposition `{other:?}`",
                    lvl.name
                ),
            }),
        }
    };
    let structural = disp("structural")?;
    let derived = disp("derived")?;
    let identifier = disp("identifier")?;
    let content_argument = disp("content.argument")?;
    let content_body = disp("content.body")?;
    let _ = writeln!(out, "{indent}CaptureLevelSpec {{");
    let _ = writeln!(out, "{indent}    name: {:?},", lvl.name);
    let _ = writeln!(out, "{indent}    rank: {},", lvl.rank);
    let _ = writeln!(out, "{indent}    structural: {structural},");
    let _ = writeln!(out, "{indent}    derived: {derived},");
    let _ = writeln!(out, "{indent}    identifier: {identifier},");
    let _ = writeln!(out, "{indent}    content_argument: {content_argument},");
    let _ = writeln!(out, "{indent}    content_body: {content_body},");
    let _ = write!(out, "{indent}}}");
    Ok(())
}
