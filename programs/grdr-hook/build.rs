// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Compiles `packs/catalogue/hook-dialects.yaml` into a static table, so the shim parses no YAML
//! at run time (`docs/design/07` field scanner, `docs/design/03` ARCH-004).

use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use grdr_agents::{AUTO_DETECT_NAME, CLASSIFICATION_KEYS, HookDialectTable, HookResponseFormat};

const TABLE_REL: &str = "../../packs/catalogue/hook-dialects.yaml";

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let table_path = manifest_dir.join(TABLE_REL);
    println!("cargo:rerun-if-changed={}", table_path.display());
    let raw = fs::read_to_string(&table_path)?;
    let table = HookDialectTable::from_yaml(&raw)
        .map_err(|e| format!("{}: {} ({})", e.code, e.message, e.next_step))?;
    let out = PathBuf::from(env::var("OUT_DIR")?).join("hook_dialects.rs");
    fs::write(out, render(&table)?)?;
    Ok(())
}

fn render(table: &HookDialectTable) -> Result<String, std::fmt::Error> {
    let mut code = String::new();
    writeln!(code, "pub const AUTO_AGENT: &str = {AUTO_DETECT_NAME:?};")?;
    writeln!(
        code,
        "pub(crate) static CLASSIFICATION: ActionClassificationSpec = ActionClassificationSpec {{"
    )?;
    for key in CLASSIFICATION_KEYS {
        let items = table
            .classification
            .get(key)
            .map(Vec::as_slice)
            .unwrap_or_default();
        writeln!(code, "    {key}: {},", str_slice(items))?;
    }
    writeln!(code, "}};")?;
    writeln!(code, "pub(crate) static DIALECTS: &[DialectSpec] = &[")?;
    for d in &table.dialects {
        writeln!(code, "    DialectSpec {{")?;
        writeln!(code, "        id: {:?},", d.id)?;
        writeln!(code, "        agent_id: {:?},", d.agent_id)?;
        writeln!(code, "        aliases: {},", str_slice(&d.aliases))?;
        writeln!(
            code,
            "        session_keys: {},",
            str_slice(&d.session_keys)
        )?;
        writeln!(code, "        event_hints: {},", str_slice(&d.event_hints))?;
        writeln!(code, "        tool_hints: {},", str_slice(&d.tool_hints))?;
        writeln!(
            code,
            "        response_format: ResponseEnvelope::{},",
            envelope_variant(d.response_format)
        )?;
        writeln!(code, "        modify_field: {:?},", d.modify_field)?;
        writeln!(code, "        default_event: {:?},", d.default_event)?;
        writeln!(code, "    }},")?;
    }
    writeln!(code, "];")?;
    Ok(code)
}

fn envelope_variant(format: HookResponseFormat) -> &'static str {
    match format {
        HookResponseFormat::HookSpecificOutput => "HookSpecificOutput",
        HookResponseFormat::ContinuePermission => "ContinuePermission",
        HookResponseFormat::DecisionReason => "DecisionReason",
        HookResponseFormat::PermissionDecision => "PermissionDecision",
    }
}

fn str_slice(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|s| format!("{s:?}")).collect();
    format!("&[{}]", quoted.join(", "))
}
