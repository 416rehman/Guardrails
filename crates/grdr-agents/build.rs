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
    println!("cargo:rerun-if-env-changed=CARGO_MANIFEST_DIR");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={AGENTS_REL}");
    println!("cargo:rerun-if-changed={SCRIPTS_REL}");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let agents_dir = fs::canonicalize(manifest_dir.join(AGENTS_REL))?;
    let scripts_dir = fs::canonicalize(manifest_dir.join(SCRIPTS_REL))?;
    let mut file_names = Vec::new();
    for entry in fs::read_dir(&agents_dir)? {
        let path = entry?.path();
        match path.extension().and_then(|e| e.to_str()) {
            Some("yaml") => {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or("agent entry file name is not UTF-8")?
                    .to_owned();
                println!("cargo:rerun-if-changed={AGENTS_REL}/{name}");
                file_names.push(name);
            }
            Some(ext) if ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml") => {
                return Err(format!("{} must use the `.yaml` extension", path.display()).into());
            }
            _ => {}
        }
    }
    file_names.sort();
    if file_names.is_empty() {
        return Err(format!("no agent entries in {}", agents_dir.display()).into());
    }
    let script_names = script_names(&scripts_dir)?;
    let mut code = String::from("const EMBEDDED_AGENT_YAMLS: &[&str] = &[\n");
    for name in &file_names {
        let rel = format!("/{AGENTS_REL}/{name}");
        writeln!(
            code,
            "    include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {rel:?})),"
        )?;
    }
    code.push_str("];\n");
    code.push_str("const EMBEDDED_HOOK_SCRIPTS: &[(&str, &str)] = &[\n");
    for name in &script_names {
        let rel = format!("/{SCRIPTS_REL}/{name}");
        writeln!(
            code,
            "    ({name:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {rel:?}))),"
        )?;
    }
    code.push_str("];\n");
    fs::write(
        PathBuf::from(env::var("OUT_DIR")?).join("embedded_agent_catalogue.rs"),
        code,
    )?;
    Ok(())
}

fn script_names(dir: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if !path.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("hook script name is not UTF-8")?
            .to_owned();
        println!("cargo:rerun-if-changed={SCRIPTS_REL}/{name}");
        names.push(name);
    }
    names.sort();
    Ok(names)
}
