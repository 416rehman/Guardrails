// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Regenerates the launchd and systemd socket units from the endpoint resolver.
//!
//! `cargo run -p grdr-wire --example render_socket_units -- --write` rewrites the generated files;
//! `-- --check` fails when one is stale.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use grdr_wire::socket_units::{SOCKET_UNIT_TEMPLATES, render_socket_template};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(write: bool) -> Result<bool, String> {
    let root = repo_root();
    let mut stale = false;
    for unit in SOCKET_UNIT_TEMPLATES {
        let template = std::fs::read_to_string(root.join(unit.template))
            .map_err(|err| format!("read {}: {err}", unit.template))?;
        let rendered = render_socket_template(&template, unit.platform)
            .map_err(|err| format!("{}: {err}", unit.template))?;
        let target = root.join(unit.output);
        let current = std::fs::read_to_string(&target).unwrap_or_default();
        if current.replace("\r\n", "\n") == rendered {
            continue;
        }
        if write {
            std::fs::write(&target, rendered)
                .map_err(|err| format!("write {}: {err}", unit.output))?;
        } else {
            eprintln!("stale generated unit: {}", unit.output);
            stale = true;
        }
    }
    Ok(!stale)
}

fn main() -> ExitCode {
    let write = std::env::args().any(|arg| arg == "--write");
    match run(write) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}
