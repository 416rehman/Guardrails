// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Embeds the shipped detection pack, so a server container needs no `packs/` directory.

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

const PACK_REL: &str = "../../packs/detections";

fn rust_string_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(2));
    out.push('"');
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn include_str_of(path: &Path) -> String {
    let absolute = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    format!(
        "include_str!({})",
        rust_string_literal(&absolute.to_string_lossy())
    )
}

fn sorted_rule_files(rules_dir: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(rules_dir)? {
        let path = entry?.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("yaml") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn main() -> Result<(), Box<dyn Error>> {
    let pack_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?).join(PACK_REL);
    let signature = pack_dir.join("signature.json");
    let rules_dir = pack_dir.join("rules");
    println!("cargo:rerun-if-changed={}", signature.display());
    println!("cargo:rerun-if-changed={}", rules_dir.display());

    let mut out = format!(
        "pub const DETECTION_PACK_SIGNATURE: &str = {};\n",
        include_str_of(&signature)
    );
    out.push_str("pub const DETECTION_PACK_RULES: &[(&str, &str)] = &[\n");
    for path in sorted_rule_files(&rules_dir)? {
        println!("cargo:rerun-if-changed={}", path.display());
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("non-UTF8 detection rule file name")?;
        out.push_str(&format!(
            "    ({}, {}),\n",
            rust_string_literal(&format!("rules/{name}")),
            include_str_of(&path)
        ));
    }
    out.push_str("];\n");

    fs::write(
        PathBuf::from(env::var("OUT_DIR")?).join("detection_pack.rs"),
        out,
    )?;
    Ok(())
}
