// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The checked-in `src/hook_dialects.generated.rs` must equal the table built from
//! `packs/catalogue/agents/*.yaml` and `packs/catalogue/hook-classification.yaml`. A build script
//! would link `grdr-agents` (and with it `grdr-crypto`) into this crate's build graph, which the
//! sanitizer fuzz build cannot link; the drift check keeps the table single-sourced instead.
//! After a catalogue change, run `GRDR_BLESS_HOOK_TABLE=1 cargo test -p grdr-hook-capture --test
//! table_drift_tests` to rewrite the file.

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use grdr_agents::{
    AUTO_DETECT_NAME, CLASSIFICATION_KEYS, FIELD_SLOTS, FORBIDDEN_OBSERVE_TOKENS, HookDialectTable,
    HookResponseFormat,
};

const GENERATED_REL: &str = "src/hook_dialects.generated.rs";

fn normalized(text: &str) -> String {
    text.replace("\r\n", "\n")
}

/// The repository's `cargo fmt --check` formats the generated file too, so the expected text is
/// the rendered table run through the repository's rustfmt.
fn rustfmt(code: &str) -> Result<String, Box<dyn Error>> {
    let mut child = Command::new("rustfmt")
        .args(["--edition", "2024"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("rustfmt stdin is not piped")?
        .write_all(code.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err("rustfmt failed on the rendered table".into());
    }
    Ok(normalized(&String::from_utf8(out.stdout)?))
}

#[test]
fn checked_in_table_matches_the_catalogue() -> Result<(), Box<dyn Error>> {
    let table = HookDialectTable::embedded().map_err(|e| format!("{}: {}", e.code, e.message))?;
    let expected = rustfmt(&render(table)?)?;
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(GENERATED_REL);
    if std::env::var_os("GRDR_BLESS_HOOK_TABLE").is_some() {
        fs::write(&path, &expected)?;
        return Ok(());
    }
    let actual = fs::read_to_string(&path)?;
    if normalized(&actual) != expected {
        return Err(format!(
            "{GENERATED_REL} is stale: run `GRDR_BLESS_HOOK_TABLE=1 cargo test -p grdr-hook-capture --test table_drift_tests`"
        )
        .into());
    }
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
