// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Build-time dynamic discovery of signed detection and intel packs (`P14`).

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

fn escape_rust_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn parse_toml_string_field(raw: &str, field: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        if let Some((key, rest)) = trimmed.split_once('=')
            && key.trim() == field
        {
            let val = rest.trim().trim_matches('"').trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn collect_sorted_files(dir: &Path, extension: &str) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut paths = Vec::new();
    if !dir.is_dir() {
        return Ok(paths);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some(extension) {
            paths.push(fs::canonicalize(&path).unwrap_or(path));
        }
    }
    paths.sort();
    Ok(paths)
}

fn emit_table(buf: &mut String, const_name: &str, files: &[PathBuf]) -> Result<(), Box<dyn Error>> {
    buf.push_str(&format!("pub const {const_name}: &[(&str, &str)] = &[\n"));
    for path in files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("non-UTF8 embedded pack file name")?;
        let escaped_path = escape_rust_path(path);
        buf.push_str(&format!(
            "    (\"{name}\", include_str!(\"{escaped_path}\")),\n"
        ));
    }
    buf.push_str("];\n");
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let repo_root = manifest_dir.join("..").join("..");
    let det_manifest = repo_root.join("packs").join("detections").join("pack.toml");
    let det_dir = repo_root.join("packs").join("detections").join("rules");
    let intel_dir = repo_root.join("packs").join("intel");

    println!("cargo:rerun-if-changed={}", det_manifest.display());
    println!("cargo:rerun-if-changed={}", det_dir.display());
    println!("cargo:rerun-if-changed={}", intel_dir.display());

    let manifest_raw = fs::read_to_string(&det_manifest)?;
    let det_pack_id = parse_toml_string_field(&manifest_raw, "id")
        .ok_or("missing `id` in packs/detections/pack.toml")?;
    let det_pack_version = parse_toml_string_field(&manifest_raw, "version")
        .ok_or("missing `version` in packs/detections/pack.toml")?;

    let det_files = collect_sorted_files(&det_dir, "yaml")?;
    let intel_files = collect_sorted_files(&intel_dir, "json")?;
    for path in det_files.iter().chain(intel_files.iter()) {
        println!("cargo:rerun-if-changed={}", path.display());
    }

    let mut out = String::new();
    out.push_str(&format!(
        "pub const EMBEDDED_DETECTION_PACK_ID: &str = \"{}\";\n",
        escape_rust_str(&det_pack_id)
    ));
    out.push_str(&format!(
        "pub const EMBEDDED_DETECTION_PACK_VERSION: &str = \"{}\";\n",
        escape_rust_str(&det_pack_version)
    ));
    emit_table(&mut out, "EMBEDDED_DETECTION_RULES", &det_files)?;
    emit_table(&mut out, "EMBEDDED_INTEL_PACKS", &intel_files)?;

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(out_dir.join("embedded_packs.rs"), out)?;
    Ok(())
}
