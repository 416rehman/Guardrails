// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Regenerates the launchd and systemd socket units from the endpoint resolver.
//!
//! `cargo run -p grdr-wire --example render_socket_units -- --write` rewrites the generated files;
//! `-- --check` fails when one is stale.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use grdr_wire::socket_units::{
    SOCKET_UNIT_TEMPLATES, USER_SERVICE_UNIT_TEMPLATE, UserServiceLayout, render_socket_template,
    render_user_service_template,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sync_unit(root: &Path, output: &str, rendered: String, write: bool) -> Result<bool, String> {
    let target = root.join(output);
    let current = std::fs::read_to_string(&target).unwrap_or_default();
    if current.replace("\r\n", "\n") == rendered {
        return Ok(true);
    }
    if write {
        std::fs::write(&target, rendered).map_err(|err| format!("write {output}: {err}"))?;
        return Ok(true);
    }
    eprintln!("stale generated unit: {output}");
    Ok(false)
}

fn run(write: bool) -> Result<bool, String> {
    let root = repo_root();
    let mut fresh = true;
    for unit in SOCKET_UNIT_TEMPLATES {
        let template = std::fs::read_to_string(root.join(unit.template))
            .map_err(|err| format!("read {}: {err}", unit.template))?;
        let rendered = render_socket_template(&template, unit.platform)
            .map_err(|err| format!("{}: {err}", unit.template))?;
        if !sync_unit(&root, unit.output, rendered, write)? {
            fresh = false;
        }
    }
    let user_template = std::fs::read_to_string(root.join(USER_SERVICE_UNIT_TEMPLATE.template))
        .map_err(|err| format!("read {}: {err}", USER_SERVICE_UNIT_TEMPLATE.template))?;
    let user_rendered =
        render_user_service_template(&user_template, UserServiceLayout::SystemPackage)
            .map_err(|err| format!("{}: {err}", USER_SERVICE_UNIT_TEMPLATE.template))?;
    if !sync_unit(
        &root,
        USER_SERVICE_UNIT_TEMPLATE.output,
        user_rendered,
        write,
    )? {
        fresh = false;
    }
    Ok(fresh)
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
