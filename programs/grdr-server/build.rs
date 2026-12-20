// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Embeds every file of the shipped detection pack, so a server container needs no `packs/` directory.

use std::collections::BTreeSet;
use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

const PACK_REL: &str = "../../packs/detections";
const SIGNATURE_NAME: &str = "signature.json";

fn rust_string_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(2));
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn ensure_not_symlink(path: &Path) -> Result<fs::Metadata, Box<dyn Error>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink in detection pack: {}", path.display()).into());
    }
    Ok(meta)
}

fn include_bytes_of(path: &Path) -> String {
    let absolute = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    format!(
        "include_bytes!({})",
        rust_string_literal(&absolute.to_string_lossy())
    )
}

fn include_str_of(path: &Path) -> String {
    let absolute = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    format!(
        "include_str!({})",
        rust_string_literal(&absolute.to_string_lossy())
    )
}

fn collect_pack_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
    seen: &mut BTreeSet<String>,
) -> Result<(), Box<dyn Error>> {
    let dir_meta = ensure_not_symlink(dir)?;
    if !dir_meta.is_dir() {
        return Err(format!("expected directory in detection pack: {}", dir.display()).into());
    }
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        entries.push(entry?.path());
    }
    entries.sort();
    for path in entries {
        let meta = ensure_not_symlink(&path)?;
        if meta.is_dir() {
            collect_pack_files(root, &path, out, seen)?;
            continue;
        }
        if !meta.is_file() {
            return Err(format!(
                "refusing non-regular file in detection pack: {}",
                path.display()
            )
            .into());
        }
        let rel = path
            .strip_prefix(root)?
            .components()
            .map(|c| c.as_os_str().to_str().ok_or("non-UTF8 pack path"))
            .collect::<Result<Vec<_>, _>>()?
            .join("/");
        if rel == SIGNATURE_NAME {
            continue;
        }
        if !seen.insert(rel.clone()) {
            return Err(format!("duplicate detection pack path: {rel}").into());
        }
        println!("cargo:rerun-if-changed={}", path.display());
        out.push((rel, path));
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let pack_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?).join(PACK_REL);
    let signature = pack_dir.join(SIGNATURE_NAME);
    if !ensure_not_symlink(&signature)?.is_file() {
        return Err("detection pack signature.json is not a regular file".into());
    }
    println!("cargo:rerun-if-changed={}", signature.display());

    let mut files = Vec::new();
    let mut seen = BTreeSet::new();
    collect_pack_files(&pack_dir, &pack_dir, &mut files, &mut seen)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = format!(
        "pub const DETECTION_PACK_SIGNATURE: &str = {};\n",
        include_str_of(&signature)
    );
    out.push_str("pub const DETECTION_PACK_FILES: &[(&str, &[u8])] = &[\n");
    for (rel, path) in files {
        out.push_str(&format!(
            "    ({}, {}),\n",
            rust_string_literal(&rel),
            include_bytes_of(&path)
        ));
    }
    out.push_str("];\n");

    fs::write(
        PathBuf::from(env::var("OUT_DIR")?).join("detection_pack.rs"),
        out,
    )?;
    Ok(())
}
