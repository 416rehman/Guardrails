// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Colours and spacing for the native dialog, read from the design tokens so the dialog matches
//! every other surface (`contracts/interface/tokens.json`).

use serde::Serialize;
use serde_json::Value;

use crate::error::ApproveError;

const TOKENS_JSON: &str = include_str!("../../../contracts/interface/tokens.json");

/// Index into `meta.spacingScale`.
const SCALE_UNIT: usize = 0;
const SCALE_GAP: usize = 1;
const SCALE_PAD: usize = 2;
const SCALE_LABEL: usize = 3;
const SCALE_WIDE: usize = 4;

#[derive(Clone, Debug, Serialize)]
pub struct DialogTheme {
    pub canvas: String,
    pub recessed: String,
    pub ink_primary: String,
    pub ink_muted: String,
    pub gap: u64,
    pub pad: u64,
    pub content_width: u64,
    pub label_width: u64,
    pub heading_extra_pt: u64,
}

fn invalid(what: &str) -> ApproveError {
    ApproveError::DeniedOrInvalid(format!("design tokens are missing `{what}`"))
}

fn colour(light: &Value, key: &str) -> Result<String, ApproveError> {
    light
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid(key))
}

fn scale(values: &[u64], index: usize) -> Result<u64, ApproveError> {
    values
        .get(index)
        .copied()
        .ok_or_else(|| invalid("spacingScale"))
}

impl DialogTheme {
    pub fn load() -> Result<Self, ApproveError> {
        let doc: Value = serde_json::from_str(TOKENS_JSON)
            .map_err(|e| ApproveError::DeniedOrInvalid(format!("design tokens unreadable: {e}")))?;
        let light = doc.get("light").ok_or_else(|| invalid("light"))?;
        let steps: Vec<u64> = doc
            .get("meta")
            .and_then(|m| m.get("spacingScale"))
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("spacingScale"))?
            .iter()
            .filter_map(Value::as_u64)
            .collect();
        Ok(Self {
            canvas: colour(light, "bgCanvas")?,
            recessed: colour(light, "bgRecessed")?,
            ink_primary: colour(light, "inkPrimary")?,
            ink_muted: colour(light, "inkMuted")?,
            gap: scale(&steps, SCALE_GAP)?,
            pad: scale(&steps, SCALE_PAD)?,
            content_width: scale(&steps, SCALE_WIDE)?.saturating_mul(scale(&steps, SCALE_GAP)?),
            label_width: scale(&steps, SCALE_LABEL)?.saturating_add(scale(&steps, SCALE_WIDE)?),
            heading_extra_pt: scale(&steps, SCALE_UNIT)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_loads_from_the_design_tokens() {
        let theme = DialogTheme::load().expect("theme");
        assert!(theme.canvas.starts_with('#'));
        assert!(theme.content_width > theme.label_width);
    }
}
