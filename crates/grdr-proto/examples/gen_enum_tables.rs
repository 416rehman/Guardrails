// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Regenerates the Rust and TypeScript enum value tables from the descriptor set built from `contracts/proto`.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use grdr_proto::descriptor::load_embedded_descriptor_set;
use grdr_proto::enum_codegen::{render_rust_enum_tables, render_ts_enum_tables};

fn run() -> Result<(), String> {
    let set = load_embedded_descriptor_set().map_err(|e| e.to_string())?;
    let brand = grdr_schema::brand::embedded().map_err(|e| e.to_string())?;
    let holder = &brand.legal.copyright_holder;
    let rust = render_rust_enum_tables(&set, holder).map_err(|e| e.to_string())?;
    let ts = render_ts_enum_tables(&set, holder).map_err(|e| e.to_string())?;

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rust_path = manifest_dir.join("src/common/enum_tables.rs");
    let ts_path = manifest_dir.join("../../web/packages/api/src/enum_tables.ts");

    fs::write(&rust_path, rust)
        .map_err(|e| format!("failed to write {}: {e}", rust_path.display()))?;
    fs::write(&ts_path, ts).map_err(|e| format!("failed to write {}: {e}", ts_path.display()))?;
    println!("wrote {} and {}", rust_path.display(), ts_path.display());
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("gen_enum_tables failed: {err}");
            ExitCode::FAILURE
        }
    }
}
