// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The Seatbelt profiles of the workers Guardrails starts itself (docs/design/11 section 2).
//!
//! - The engine: `deny default`, read on the system libraries and its install folders, exec only
//!   from its install folders, read-write on its data folder, and no network.
//! - A wrapped MCP server keeps its file and network access, but cannot read or write a credential
//!   store or rewrite an agent's control files.

use grdr_fastpath::manifest::visit_policy_list;

use crate::MacOsSensorError;
use crate::catalogue::HarnessCatalogue;
use crate::seatbelt::canonicalize_macos_path;
use crate::seatbelt_rules::{self, sbpl_string};

const MACOS_PATHS_YAML: &str = include_str!("../../../packs/lists/macos-runtime-read-paths.yaml");

/// The profile of `grdr-engine` writing only to `data_dir` and running programs from
/// `install_dirs`.
pub fn engine_worker_profile(
    data_dir: &str,
    install_dirs: &[&str],
) -> Result<String, MacOsSensorError> {
    let data = worker_path("engine data folder", data_dir)?;
    let mut lines: Vec<String> = [
        "(version 1)",
        "(deny default)",
        "(allow process-fork)",
        "(allow signal (target self))",
        "(allow sysctl-read)",
        "(allow file-read-metadata)",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let mut roots: Vec<String> = Vec::new();
    visit_policy_list(MACOS_PATHS_YAML, "worker_system_read_roots", &mut |item| {
        roots.push(item.trim_end_matches('/').to_string());
    });
    if roots.is_empty() {
        return Err(MacOsSensorError::Seatbelt(
            "the pack names no system folders for worker profiles".into(),
        ));
    }
    for root in roots {
        lines.push(format!(
            "(allow file-read* (subpath \"{}\"))",
            sbpl_string(&root)
        ));
    }
    let mut ancestors: Vec<String> = Vec::new();
    for dir in install_dirs {
        let dir = worker_path("engine install folder", dir)?;
        // The engine checks the owner and mode of every folder above a helper before it runs it.
        for ancestor in std::path::Path::new(&dir).ancestors().skip(1) {
            let ancestor = ancestor.to_string_lossy().into_owned();
            if !ancestors.contains(&ancestor) {
                ancestors.push(ancestor);
            }
        }
        let dir = sbpl_string(&dir);
        lines.push(format!("(allow file-read* (subpath \"{dir}\"))"));
        lines.push(format!("(allow process-exec (subpath \"{dir}\"))"));
    }
    for ancestor in ancestors {
        lines.push(format!(
            "(allow file-read-data (literal \"{}\"))",
            sbpl_string(&ancestor)
        ));
    }
    lines.push(format!(
        "(allow file-read* file-write* (subpath \"{}\"))",
        sbpl_string(&data)
    ));
    lines.push("(allow file-write-data (literal \"/dev/null\"))".into());
    lines.push("(deny network*)".into());
    Ok(lines.join("\n"))
}

/// The profile of an MCP server started from `workspace` by the account whose home folder is
/// `home`.
pub fn mcp_server_profile(home: &str, workspace: &str) -> Result<String, MacOsSensorError> {
    let home = worker_path("home folder", crate::account::checked_home(home)?)?;
    let workspace = worker_path("MCP server folder", workspace)?;
    let mut lines = vec!["(version 1)".to_string(), "(allow default)".to_string()];
    lines.extend(seatbelt_rules::protected_deny_rules(&home, &[])?);
    lines.extend(seatbelt_rules::control_file_deny_rules(
        HarnessCatalogue::embedded(),
        &home,
        &workspace,
    )?);
    Ok(lines.join("\n"))
}

fn worker_path(field: &str, raw: &str) -> Result<String, MacOsSensorError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !raw.trim().starts_with('/')
        || trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || trimmed
            .split('/')
            .skip(1)
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(MacOsSensorError::Seatbelt(format!(
            "{field} `{raw}` must be an absolute folder below `/`"
        )));
    }
    Ok(canonicalize_macos_path(trimmed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_engine_reads_its_install_folders_writes_its_data_and_has_no_network() {
        let sbpl = engine_worker_profile(
            "/var/lib/grdr/engine-work",
            &["/Library/Application Support/Guardrails/bin"],
        )
        .unwrap();
        let lines: Vec<&str> = sbpl.lines().collect();
        assert_eq!(lines.first(), Some(&"(version 1)"));
        assert!(lines.contains(&"(deny default)"));
        assert!(lines.contains(&"(deny network*)"));
        assert!(lines.contains(
            &"(allow file-read* file-write* (subpath \"/private/var/lib/grdr/engine-work\"))"
        ));
        let bin = "/Library/Application Support/Guardrails/bin";
        assert!(lines.contains(&format!("(allow process-exec (subpath \"{bin}\"))").as_str()));
        assert!(lines.contains(&"(allow file-read* (subpath \"/System/Library\"))"));
        assert!(!lines.iter().any(|line| line.contains("process-exec*")));
        for ancestor in ["/", "/Library", "/Library/Application Support/Guardrails"] {
            let rule = format!("(allow file-read-data (literal \"{ancestor}\"))");
            assert!(lines.contains(&rule.as_str()), "{rule}");
        }
        assert!(!lines.iter().any(|line| line.contains("(subpath \"/Users")));
        assert!(engine_worker_profile("relative", &[]).is_err());
        assert!(engine_worker_profile("/", &[]).is_err());
        assert!(engine_worker_profile("/data", &["/a/../b"]).is_err());
    }

    #[test]
    fn an_mcp_server_keeps_its_access_but_not_credentials_or_control_files() {
        let sbpl = mcp_server_profile("/Users/dev", "/Users/dev/src/app").unwrap();
        assert!(sbpl.starts_with("(version 1)\n(allow default)"));
        assert!(sbpl.contains("(deny file-read* file-write* (regex #\"^/[uU][sS][eE][rR][sS]/[dD][eE][vV]/\\.[sS][sS][hH]$\")"));
        assert!(sbpl.contains("\\.[cC][lL][aA][uU][dD][eE]\\.[jJ][sS][oO][nN]$"));
        assert!(mcp_server_profile("/", "/Users/dev").is_err());
    }
}
