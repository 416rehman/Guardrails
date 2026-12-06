// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Compiles the brand identity into constants, so the sensor parses no TOML at run time. The
//! catalogue table is `src/catalogue_generated.rs`, written by `grdr-interface-gen`.

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("cannot locate workspace root from CARGO_MANIFEST_DIR")?;
    let brand_path = repo_root.join("contracts/interface/brand/brand.toml");
    println!("cargo:rerun-if-changed={}", brand_path.display());
    let brand_raw = fs::read_to_string(&brand_path)?;

    fs::write(
        out_dir.join("generated_brand.rs"),
        render_brand_rs(&brand_raw)?,
    )?;
    Ok(())
}

fn render_brand_rs(raw: &str) -> Result<String, Box<dyn Error>> {
    let mut section = String::new();
    let mut vals: BTreeMap<(String, String), String> = BTreeMap::new();
    for raw_line in raw.lines() {
        let stripped = strip_comment_quote_aware(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }
        if let Some(sec) = stripped.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = sec.trim().to_string();
            continue;
        }
        if let Some((k, v)) = stripped.split_once('=') {
            vals.insert(
                (section.clone(), k.trim().to_string()),
                unquote_scalar(v.trim()),
            );
        }
    }

    let req = |sec: &str, key: &str| -> Result<String, Box<dyn Error>> {
        vals.get(&(sec.to_string(), key.to_string()))
            .filter(|v| !v.is_empty())
            .cloned()
            .ok_or_else(|| format!("brand.toml missing required {sec}.{key}").into())
    };

    let app_bundle_name = req("os_identity", "app_bundle_name")?;
    let macos_bundle_id = req("os_identity", "macos_bundle_id")?;
    let macos_daemon_label = req("os_identity", "macos_daemon_label")?;
    let macos_netext_bundle_id = req("os_identity", "macos_netext_bundle_id")?;
    let macos_esext_bundle_id = req("os_identity", "macos_esext_bundle_id")?;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "pub(crate) const BRAND_APP_BUNDLE_NAME: &str = {app_bundle_name:?};"
    );
    let _ = writeln!(
        out,
        "pub(crate) const BRAND_MACOS_BUNDLE_ID: &str = {macos_bundle_id:?};"
    );
    let _ = writeln!(
        out,
        "pub(crate) const BRAND_MACOS_DAEMON_LABEL: &str = {macos_daemon_label:?};"
    );
    let _ = writeln!(
        out,
        "pub(crate) const BRAND_MACOS_NETEXT_BUNDLE_ID: &str = {macos_netext_bundle_id:?};"
    );
    let _ = writeln!(
        out,
        "pub(crate) const BRAND_MACOS_ESEXT_BUNDLE_ID: &str = {macos_esext_bundle_id:?};"
    );
    Ok(out)
}

fn strip_comment_quote_aware(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return line.get(..idx).unwrap_or(line),
            _ => {}
        }
    }
    line
}

fn unquote_scalar(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.to_string();
    }
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.replace("\\\"", "\"").replace("\\\\", "\\");
    }
    raw.to_string()
}
