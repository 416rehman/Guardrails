// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Generator binary for `contracts/upgrade-path.json` backed by `lifecycle.toml`.

use std::path::PathBuf;
use std::process::ExitCode;

use grdr_compat::{generate_upgrade_path_doc, parse_lifecycle_toml};

fn run() -> Result<(), String> {
    let mut lifecycle_path = PathBuf::from("lifecycle.toml");
    let mut out_path = PathBuf::from("contracts/upgrade-path.json");
    let mut check_only = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--lifecycle" => {
                let next = args
                    .next()
                    .ok_or_else(|| "--lifecycle requires a path argument".to_owned())?;
                lifecycle_path = PathBuf::from(next);
            }
            "--out" => {
                let next = args
                    .next()
                    .ok_or_else(|| "--out requires a path argument".to_owned())?;
                out_path = PathBuf::from(next);
            }
            "--check" => {
                check_only = true;
            }
            other => {
                return Err(format!(
                    "unknown flag `{other}` (expected --lifecycle <PATH>, --out <PATH>, or --check)"
                ));
            }
        }
    }

    let lifecycle_raw = std::fs::read_to_string(&lifecycle_path)
        .map_err(|err| format!("failed reading {}: {err}", lifecycle_path.display()))?;
    let lifecycle = parse_lifecycle_toml(&lifecycle_raw)
        .map_err(|err| format!("failed parsing {}: {err}", lifecycle_path.display()))?;
    let doc = generate_upgrade_path_doc(&lifecycle)
        .map_err(|err| format!("failed generating upgrade path: {err}"))?;
    let mut rendered = serde_json::to_string_pretty(&doc)
        .map_err(|err| format!("failed serializing upgrade path JSON: {err}"))?;
    rendered.push('\n');

    if check_only {
        let existing = std::fs::read_to_string(&out_path)
            .map_err(|err| format!("failed reading {}: {err}", out_path.display()))?;
        let existing_norm = existing.replace("\r\n", "\n");
        if existing_norm != rendered {
            return Err(format!(
                "{} is stale relative to {}; run `cargo run --locked -p grdr-compat --bin upgrade-path-gen`",
                out_path.display(),
                lifecycle_path.display()
            ));
        }
        println!(
            "upgrade-path-gen PASS: {} matches {}",
            out_path.display(),
            lifecycle_path.display()
        );
        return Ok(());
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed creating {}: {err}", parent.display()))?;
    }
    std::fs::write(&out_path, rendered.as_bytes())
        .map_err(|err| format!("failed writing {}: {err}", out_path.display()))?;
    println!(
        "upgrade-path-gen WROTE: {} from {}",
        out_path.display(),
        lifecycle_path.display()
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("upgrade-path-gen ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}
