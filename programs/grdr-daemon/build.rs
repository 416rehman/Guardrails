// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Build-time dynamic discovery of P14 agent catalogue manifests and brand config.

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

fn escape_rust_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn collect_sorted_yamls(dir: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut paths = Vec::new();
    if !dir.is_dir() {
        return Ok(paths);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("yaml") {
            paths.push(fs::canonicalize(&path).unwrap_or(path));
        }
    }
    paths.sort();
    Ok(paths)
}

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let repo_root = manifest_dir.join("..").join("..");
    let cat_dir = repo_root.join("packs").join("catalogue").join("agents");
    let brand_path = repo_root
        .join("contracts")
        .join("interface")
        .join("brand")
        .join("brand.toml");

    println!("cargo:rerun-if-changed={}", cat_dir.display());
    println!("cargo:rerun-if-changed={}", brand_path.display());

    let yamls = collect_sorted_yamls(&cat_dir)?;
    let mut out =
        String::from("pub(crate) const EMBEDDED_AGENT_CATALOGUE_YAMLS: &[(&str, &str)] = &[\n");
    for path in &yamls {
        println!("cargo:rerun-if-changed={}", path.display());
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("non-UTF8 catalogue file name")?;
        let escaped = escape_rust_path(path);
        out.push_str(&format!("    (\"{name}\", include_str!(\"{escaped}\")),\n"));
    }
    out.push_str("];\n");

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(out_dir.join("embedded_catalogue.rs"), out)?;
    Ok(())
}
