// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Embeds every `packs/catalogue/agents/*.yaml` entry, so adding an agent is one new file, and
//! every `packs/catalogue/hook-scripts/*` file an entry's `hook.script` can name.

use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const AGENTS_REL: &str = "../../packs/catalogue/agents";
const SCRIPTS_REL: &str = "../../packs/catalogue/hook-scripts";

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let agents_dir = fs::canonicalize(manifest_dir.join(AGENTS_REL))?;
    let scripts_dir = fs::canonicalize(manifest_dir.join(SCRIPTS_REL))?;
    println!("cargo:rerun-if-changed={}", agents_dir.display());
    println!("cargo:rerun-if-changed={}", scripts_dir.display());
    let mut paths = Vec::new();
    for entry in fs::read_dir(&agents_dir)? {
        let path = entry?.path();
        match path.extension().and_then(|e| e.to_str()) {
            Some("yaml") => {
                println!("cargo:rerun-if-changed={}", path.display());
                paths.push(path);
            }
            Some(ext) if ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml") => {
                return Err(format!("{} must use the `.yaml` extension", path.display()).into());
            }
            _ => {}
        }
    }
    paths.sort();
    if paths.is_empty() {
        return Err(format!("no agent entries in {}", agents_dir.display()).into());
    }
    let mut code = String::from("const EMBEDDED_AGENT_YAMLS: &[&str] = &[\n");
    for path in &paths {
        writeln!(code, "    include_str!({:?}),", utf8(path)?)?;
    }
    code.push_str("];\n");
    code.push_str("const EMBEDDED_HOOK_SCRIPTS: &[(&str, &str)] = &[\n");
    for path in script_paths(&scripts_dir)? {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("hook script name is not UTF-8")?;
        writeln!(code, "    ({name:?}, include_str!({:?})),", utf8(&path)?)?;
    }
    code.push_str("];\n");
    fs::write(
        PathBuf::from(env::var("OUT_DIR")?).join("embedded_agent_catalogue.rs"),
        code,
    )?;
    Ok(())
}

fn script_paths(dir: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if !path.is_file() {
            continue;
        }
        println!("cargo:rerun-if-changed={}", path.display());
        paths.push(path);
    }
    paths.sort();
    Ok(paths)
}

fn utf8(path: &Path) -> Result<&str, Box<dyn Error>> {
    path.to_str()
        .ok_or_else(|| format!("{} is not UTF-8", path.display()).into())
}
