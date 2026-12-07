// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr import`: bring another product's settings in as a draft pack and an import report.

use std::fs::OpenOptions;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Subcommand, ValueEnum};
use grdr_integrations::{
    ImportExactness, ImportOutcome, MAX_IMPORT_BYTES, import_claude_code_settings,
    import_codex_requirements, import_copilot_settings, parse_numbat_ndjson, parse_openshell_yaml,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ImportFormat {
    ClaudeCode,
    Codex,
    Copilot,
    Openshell,
    Numbat,
}

#[derive(Debug, Subcommand)]
pub enum ImportCommand {
    /// Convert a settings file into a draft pack in Watch and report what converted exactly.
    Run {
        #[arg(long, value_enum)]
        format: ImportFormat,
        /// The settings file to read.
        file: PathBuf,
        /// Write the draft pack here; the file must not exist yet.
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

pub fn handle_import_command(command: ImportCommand) -> ExitCode {
    match command {
        ImportCommand::Run {
            format,
            file,
            out,
            json,
        } => match run_import(format, &file, out.as_deref(), json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        },
    }
}

fn run_import(
    format: ImportFormat,
    file: &std::path::Path,
    out: Option<&std::path::Path>,
    json: bool,
) -> Result<(), String> {
    let raw = read_bounded(file)?;
    if format == ImportFormat::Numbat {
        let sources = parse_numbat_ndjson(&raw).map_err(|e| e.to_string())?;
        return print_json_or(json, &sources, |sources| {
            println!("{} declared source(s) read", sources.len());
        });
    }
    let outcome = match format {
        ImportFormat::ClaudeCode => import_claude_code_settings(&raw),
        ImportFormat::Codex => import_codex_requirements(&raw),
        ImportFormat::Copilot => import_copilot_settings(&raw),
        ImportFormat::Openshell | ImportFormat::Numbat => parse_openshell_yaml(&raw),
    }
    .map_err(|e| e.to_string())?;
    if let Some(path) = out {
        write_new(path, &outcome.draft_pack)?;
    }
    print_json_or(json, &outcome, summarise)
}

/// Reads at most one byte past the import limit, so a huge file is refused without being loaded.
fn read_bounded(file: &std::path::Path) -> Result<String, String> {
    let unreadable =
        |e: std::io::Error| format!("GRDR-CLI-0001: cannot read `{}`: {e}", file.display());
    let limit = u64::try_from(MAX_IMPORT_BYTES).unwrap_or(u64::MAX);
    let mut raw = String::new();
    std::fs::File::open(file)
        .map_err(unreadable)?
        .take(limit.saturating_add(1))
        .read_to_string(&mut raw)
        .map_err(unreadable)?;
    if raw.len() > MAX_IMPORT_BYTES {
        return Err(format!(
            "GRDR-CLI-0004: `{}` is larger than the {MAX_IMPORT_BYTES} byte import limit",
            file.display()
        ));
    }
    Ok(raw)
}

fn write_new<T: serde::Serialize>(path: &std::path::Path, value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| format!("GRDR-CLI-0002: cannot encode the draft pack: {e}"))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("GRDR-CLI-0003: cannot create `{}`: {e}", path.display()))?;
    file.write_all(text.as_bytes())
        .map_err(|e| format!("GRDR-CLI-0003: cannot write `{}`: {e}", path.display()))
}

fn print_json_or<T: serde::Serialize>(
    json: bool,
    value: &T,
    human: impl FnOnce(&T),
) -> Result<(), String> {
    if json {
        let text = serde_json::to_string_pretty(value)
            .map_err(|e| format!("GRDR-CLI-0002: cannot encode the report: {e}"))?;
        println!("{text}");
    } else {
        human(value);
    }
    Ok(())
}

fn summarise(outcome: &ImportOutcome) {
    let (mut exact, mut approximate, mut unconverted) = (0_usize, 0_usize, 0_usize);
    for item in &outcome.report {
        match item.exactness {
            ImportExactness::Exact => exact = exact.saturating_add(1),
            ImportExactness::Approximate { .. } => approximate = approximate.saturating_add(1),
            ImportExactness::Unconverted { .. } => unconverted = unconverted.saturating_add(1),
        }
    }
    println!(
        "{} rule(s) in the draft pack: {exact} exact, {approximate} approximate, {unconverted} unconverted; {} foreign hook(s), {} declared source(s)",
        outcome.draft_pack.rules.len(),
        outcome.foreign_hooks.len(),
        outcome.declared_sources.len()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("grdr-import-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir.join(name)
    }

    #[test]
    fn a_claude_settings_file_becomes_a_draft_pack_that_is_never_overwritten() {
        let input = scratch("settings.json");
        std::fs::write(&input, r#"{"permissions":{"deny":["Read(./.env)"]}}"#).expect("write");
        let out = scratch("draft.json");
        run_import(ImportFormat::ClaudeCode, &input, Some(&out), true).expect("import");
        let pack: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).expect("read")).expect("json");
        assert!(
            pack["rules"].as_array().is_some_and(|r| !r.is_empty()),
            "{pack}"
        );
        assert!(run_import(ImportFormat::ClaudeCode, &input, Some(&out), true).is_err());
    }

    #[test]
    fn a_file_over_the_import_limit_is_refused_without_being_read_whole() {
        let big = scratch("big.json");
        std::fs::write(&big, vec![b' '; MAX_IMPORT_BYTES + 1]).expect("write");
        let err = run_import(ImportFormat::ClaudeCode, &big, None, true).expect_err("too big");
        assert!(err.contains("import limit"), "{err}");
    }

    #[test]
    fn a_missing_or_malformed_file_is_reported_not_ignored() {
        assert!(run_import(ImportFormat::Codex, &scratch("absent.toml"), None, true).is_err());
        let bad = scratch("bad.json");
        std::fs::write(&bad, "not json").expect("write");
        assert!(run_import(ImportFormat::ClaudeCode, &bad, None, true).is_err());
    }
}
