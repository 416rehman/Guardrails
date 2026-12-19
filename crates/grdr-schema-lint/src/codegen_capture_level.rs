// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Generates the one `CaptureLevel` type and its per-level specs from `capture.toml` (`FR1`, #254).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::LintError;
use crate::capture_toml::CaptureConfig;
use crate::codegen_capture::write_capture_level_spec;

const CAPTURE_TOML: &str = "crates/grdr-schema/capture.toml";
const TYPE_NAME: &str = "CaptureLevel";
const DERIVES: &[&str] = &[
    "Clone",
    "Copy",
    "Debug",
    "Default",
    "PartialEq",
    "Eq",
    "Hash",
    "PartialOrd",
    "Ord",
    "serde::Serialize",
    "serde::Deserialize",
];

fn violation(detail: String) -> LintError {
    LintError::CaptureOrCodegenViolation {
        target: CAPTURE_TOML.into(),
        detail,
    }
}

fn variant_name(level: &str) -> String {
    level
        .split('_')
        .filter_map(|word| {
            let mut chars = word.chars();
            chars
                .next()
                .map(|first| format!("{}{}", first.to_ascii_uppercase(), chars.as_str()))
        })
        .collect()
}

fn spec_const_name(level: &str) -> String {
    format!("SPEC_{}", level.to_ascii_uppercase())
}

struct Variant {
    level: String,
    name: String,
    rank: u8,
}

fn variants(capture: &CaptureConfig) -> Result<Vec<Variant>, LintError> {
    let mut seen = BTreeSet::new();
    let mut ranks = BTreeSet::new();
    let mut out = Vec::with_capacity(capture.levels.len());
    for level in &capture.levels {
        let name = variant_name(&level.name);
        let valid = name.starts_with(|c: char| c.is_ascii_uppercase())
            && name != "Self"
            && name.chars().all(|c| c.is_ascii_alphanumeric());
        if !valid || !seen.insert(name.clone()) || !ranks.insert(level.rank) {
            return Err(violation(format!(
                "capture level `{}` has no unique Rust variant or rank",
                level.name
            )));
        }
        out.push(Variant {
            level: level.name.clone(),
            name,
            rank: level.rank,
        });
    }
    if !out.iter().any(|v| v.level == capture.default_level) {
        return Err(violation(format!(
            "default capture level `{}` not found",
            capture.default_level
        )));
    }
    Ok(out)
}

pub(crate) fn write_levels_and_type(
    out: &mut String,
    capture: &CaptureConfig,
) -> Result<(), LintError> {
    let variants = variants(capture)?;
    for (level, variant) in capture.levels.iter().zip(&variants) {
        let _ = write!(
            out,
            "const {}: CaptureLevelSpec = ",
            spec_const_name(&variant.level)
        );
        write_capture_level_spec(out, level, "")?;
        let _ = writeln!(out, ";\n");
    }
    let _ = writeln!(out, "pub const CAPTURE_LEVELS: &[CaptureLevelSpec] = &[");
    for variant in &variants {
        let _ = writeln!(out, "    {},", spec_const_name(&variant.level));
    }
    let _ = writeln!(out, "];\n");
    write_enum(out, capture, &variants);
    write_impl(out, &variants);
    Ok(())
}

fn write_enum(out: &mut String, capture: &CaptureConfig, variants: &[Variant]) {
    let _ = writeln!(out, "#[derive(");
    for derive in DERIVES {
        let _ = writeln!(out, "    {derive},");
    }
    let _ = writeln!(out, ")]");
    let _ = writeln!(out, "#[repr(u8)]\npub enum {TYPE_NAME} {{");
    for variant in variants {
        if variant.level == capture.default_level {
            let _ = writeln!(out, "    #[default]");
        }
        let _ = writeln!(out, "    #[serde(rename = {:?})]", variant.level);
        let _ = writeln!(out, "    {} = {},", variant.name, variant.rank);
    }
    let _ = writeln!(out, "}}\n");
}

fn write_impl(out: &mut String, variants: &[Variant]) {
    let _ = writeln!(out, "impl {TYPE_NAME} {{");
    let _ = writeln!(
        out,
        "    /// Every level from the most private to the most permissive."
    );
    let _ = writeln!(out, "    pub const ALL: [Self; {}] = [", variants.len());
    for variant in variants {
        let _ = writeln!(out, "        Self::{},", variant.name);
    }
    let _ = writeln!(out, "    ];\n");
    let _ = writeln!(
        out,
        "    pub const fn spec(self) -> &'static CaptureLevelSpec {{\n        match self {{"
    );
    for variant in variants {
        let _ = writeln!(
            out,
            "            Self::{} => &{},",
            variant.name,
            spec_const_name(&variant.level)
        );
    }
    let _ = writeln!(out, "        }}\n    }}\n");
    let _ = writeln!(
        out,
        "    pub const fn as_str(self) -> &'static str {{\n        self.spec().name\n    }}\n"
    );
    let _ = writeln!(
        out,
        "    pub const fn rank(self) -> u8 {{\n        self as u8\n    }}\n"
    );
    let _ = writeln!(
        out,
        "    pub fn from_name(name: &str) -> Option<Self> {{\n        match name {{"
    );
    for variant in variants {
        let _ = writeln!(
            out,
            "            {:?} => Some(Self::{}),",
            variant.level, variant.name
        );
    }
    let _ = writeln!(out, "            _ => None,\n        }}\n    }}\n");
    let _ = writeln!(
        out,
        "    pub const fn from_rank(rank: u8) -> Option<Self> {{\n        match rank {{"
    );
    for variant in variants {
        let _ = writeln!(
            out,
            "            {} => Some(Self::{}),",
            variant.rank, variant.name
        );
    }
    let _ = writeln!(out, "            _ => None,\n        }}\n    }}\n}}\n");
}
