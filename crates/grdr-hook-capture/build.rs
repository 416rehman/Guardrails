// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Compiles the hook formats of `packs/catalogue/agents/*.yaml` and the action classification of
//! `packs/catalogue/hook-classification.yaml` into a static table, so the shim parses no YAML at
//! run time (`docs/design/07` field scanner, `docs/design/03` ARCH-004).

use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use grdr_agents::{
    AUTO_DETECT_NAME, CLASSIFICATION_KEYS, FIELD_SLOTS, FORBIDDEN_OBSERVE_TOKENS, HookDialectTable,
    HookResponseFormat,
};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed=CARGO_MANIFEST_DIR");
    println!("cargo:rerun-if-changed=build.rs");
    let table = HookDialectTable::embedded()
        .map_err(|e| format!("{}: {} ({})", e.code, e.message, e.next_step))?;
    let out = PathBuf::from(env::var("OUT_DIR")?).join("hook_dialects.rs");
    fs::write(out, render(table)?)?;
    Ok(())
}

fn render(table: &HookDialectTable) -> Result<String, std::fmt::Error> {
    let mut code = String::new();
    writeln!(code, "pub const AUTO_AGENT: &str = {AUTO_DETECT_NAME:?};")?;
    writeln!(
        code,
        "pub const FORBIDDEN_OBSERVE_TOKENS: &[&str] = {};",
        str_slice(&FORBIDDEN_OBSERVE_TOKENS)
    )?;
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
    writeln!(code, "pub(crate) static FIELD_KEYS: &[FieldKeysSpec] = &[")?;
    for (slot, keys) in &table.fields {
        writeln!(code, "    FieldKeysSpec {{")?;
        writeln!(code, "        slot: FieldSlot::{},", slot_variant(slot))?;
        writeln!(code, "        root: {},", str_slice(&keys.root))?;
        writeln!(code, "        tool_input: {},", str_slice(&keys.tool_input))?;
        writeln!(code, "    }},")?;
    }
    writeln!(code, "];")?;
    writeln!(
        code,
        "pub(crate) static UNFORMATTED_SUPPORTED_EVENTS: &[&str] = {};",
        str_slice(&table.unformatted_supported_events)
    )?;
    writeln!(code, "pub(crate) static DIALECTS: &[DialectSpec] = &[")?;
    for d in &table.dialects {
        writeln!(code, "    DialectSpec {{")?;
        writeln!(code, "        id: {:?},", d.id)?;
        writeln!(code, "        aliases: {},", str_slice(&d.aliases))?;
        writeln!(
            code,
            "        session_keys: {},",
            str_slice(&d.session_keys)
        )?;
        writeln!(code, "        events: {},", str_slice(&d.events))?;
        writeln!(code, "        hook_events: {},", str_slice(&d.hook_events))?;
        writeln!(code, "        event_hints: {},", str_slice(&d.event_hints))?;
        writeln!(code, "        tool_hints: {},", str_slice(&d.tool_hints))?;
        writeln!(
            code,
            "        response_format: ResponseEnvelope::{},",
            envelope_variant(d.response_format)
        )?;
        writeln!(
            code,
            "        observe_response: NativeResponse {{ stdout: {:?}, exit_code: {} }},",
            d.observe_response.stdout, d.observe_response.exit_code
        )?;
        writeln!(code, "        modify_field: {:?},", d.modify_field)?;
        writeln!(code, "        default_event: {:?},", d.default_event)?;
        writeln!(code, "    }},")?;
    }
    writeln!(code, "];")?;
    Ok(code)
}

/// `FIELD_SLOTS` names in snake case; the shim's `FieldSlot` variants are the same in camel case.
fn slot_variant(slot: &str) -> String {
    debug_assert!(FIELD_SLOTS.contains(&slot));
    slot.split('_')
        .map(|part| {
            let mut chars = part.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_ascii_uppercase().to_string() + chars.as_str()
            })
        })
        .collect()
}

fn envelope_variant(format: HookResponseFormat) -> &'static str {
    match format {
        HookResponseFormat::HookSpecificOutput => "HookSpecificOutput",
        HookResponseFormat::ContinuePermission => "ContinuePermission",
        HookResponseFormat::DecisionReason => "DecisionReason",
        HookResponseFormat::PermissionDecision => "PermissionDecision",
    }
}

fn str_slice<S: AsRef<str>>(items: &[S]) -> String {
    let quoted: Vec<String> = items.iter().map(|s| format!("{:?}", s.as_ref())).collect();
    format!("&[{}]", quoted.join(", "))
}
