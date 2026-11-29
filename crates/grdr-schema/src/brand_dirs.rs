// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The names the brand manifest gives the endpoint daemon's data and state directories, read once
//! here so every program resolves the same paths.

use crate::brand::{BRAND_MANIFEST_RAW, strip_toml_comment_quote_aware, unquote_toml_scalar};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrandDataDirs {
    pub namespace: String,
    pub windows_data_dir: String,
}

pub fn parse_brand_data_dirs_toml(raw: &str) -> Option<BrandDataDirs> {
    let mut section = "";
    let (mut namespace, mut windows_data_dir) = (None, None);
    for raw_line in raw.lines() {
        let trimmed = strip_toml_comment_quote_aware(raw_line).trim();
        if let Some(name) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = name.trim();
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        match (section, key.trim()) {
            ("identity", "namespace") => namespace = Some(unquote_toml_scalar(value)),
            ("os_identity", "windows_data_dir") => {
                windows_data_dir = Some(unquote_toml_scalar(value));
            }
            _ => {}
        }
    }
    Some(BrandDataDirs {
        namespace: namespace.filter(|s| !s.is_empty())?,
        windows_data_dir: windows_data_dir.filter(|s| !s.is_empty())?,
    })
}

pub fn brand_data_dirs() -> Option<BrandDataDirs> {
    parse_brand_data_dirs_toml(BRAND_MANIFEST_RAW)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_manifest_names_the_data_directories() {
        let names = brand_data_dirs().expect("embedded brand names");
        assert_eq!(names.namespace, "grdr");
        assert_eq!(names.windows_data_dir, "grdr");
    }

    #[test]
    fn a_manifest_without_the_names_gives_none() {
        assert_eq!(
            parse_brand_data_dirs_toml("[identity]\nnamespace = \"x\"\n"),
            None
        );
    }
}
