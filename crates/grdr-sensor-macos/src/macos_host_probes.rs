// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Live host probes: which system extensions are installed (`systemextensionsctl`)
//! and which VPN or proxy network services already hold an exclusive Network
//! Extension slot (`scutil --nc list`).

use crate::macos_probes::{MacOsExtensionEntry, MacOsExtensionState};

#[cfg(target_os = "macos")]
const SYSTEMEXTENSIONSCTL: &str = "/usr/bin/systemextensionsctl";
#[cfg(target_os = "macos")]
const SCUTIL: &str = "/usr/sbin/scutil";
const MAX_PROBE_OUTPUT_LINES: usize = 512;
const MAX_PROBE_ENTRIES: usize = 128;

/// Parses `systemextensionsctl list`: tab-separated rows under a header, the
/// bundle column as `identifier (version/build)` and the state as `[...]`.
pub fn parse_systemextensionsctl_list(output: &str) -> Vec<MacOsExtensionEntry> {
    output
        .lines()
        .take(MAX_PROBE_OUTPUT_LINES)
        .filter_map(parse_extension_row)
        .take(MAX_PROBE_ENTRIES)
        .collect()
}

/// Parses `scutil --nc list` and returns the names of connected services, the
/// incumbents that hold the DNS proxy and transparent proxy slots.
pub fn parse_scutil_nc_list(output: &str) -> Vec<String> {
    output
        .lines()
        .take(MAX_PROBE_OUTPUT_LINES)
        .filter(|line| line.contains("(Connected)"))
        .filter_map(|line| {
            let (_, rest) = line.split_once('"')?;
            let (name, _) = rest.split_once('"')?;
            let name = name.trim();
            (!name.is_empty()).then(|| name.to_string())
        })
        .take(MAX_PROBE_ENTRIES)
        .collect()
}

fn parse_extension_row(line: &str) -> Option<MacOsExtensionEntry> {
    let columns: Vec<&str> = line.split('\t').map(str::trim).collect();
    let state_raw = columns.last()?.strip_prefix('[')?.strip_suffix(']')?;
    let team_id = columns.get(2)?;
    let bundle = columns.get(3)?;
    let (identifier, version) = match bundle.split_once(" (") {
        Some((id, rest)) => (id.trim(), rest.trim_end_matches(')').trim()),
        None => (bundle.trim(), ""),
    };
    if identifier.is_empty() || identifier == "bundleID" {
        return None;
    }
    Some(MacOsExtensionEntry {
        identifier: identifier.to_string(),
        team_id: (*team_id).to_string(),
        version: version.to_string(),
        extension_state: extension_state(state_raw),
    })
}

fn extension_state(raw: &str) -> MacOsExtensionState {
    let state = raw.to_ascii_lowercase();
    if state.contains("uninstall") || state.contains("terminated") {
        MacOsExtensionState::Uninstalled
    } else if state.contains("waiting for user") {
        MacOsExtensionState::AwaitingApproval
    } else if state.contains("activated enabled") {
        MacOsExtensionState::ActivatedEnabled
    } else {
        MacOsExtensionState::Disabled
    }
}

/// Runs both probes. A probe that cannot run reports nothing, so the slot
/// broker sees no incumbent rather than an invented one.
#[cfg(target_os = "macos")]
pub(crate) fn probe_host_extensions_and_services() -> (Vec<MacOsExtensionEntry>, Vec<String>) {
    let extensions = run_probe(SYSTEMEXTENSIONSCTL, &["list"])
        .map(|out| parse_systemextensionsctl_list(&out))
        .unwrap_or_default();
    let services = run_probe(SCUTIL, &["--nc", "list"])
        .map(|out| parse_scutil_nc_list(&out))
        .unwrap_or_default();
    (extensions, services)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn probe_host_extensions_and_services() -> (Vec<MacOsExtensionEntry>, Vec<String>) {
    (Vec::new(), Vec::new())
}

#[cfg(target_os = "macos")]
fn run_probe(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_systemextensionsctl_rows_and_states() {
        let out = "3 extension(s)\n\
--- com.apple.system_extension.network_extension\n\
enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n\
*\t*\tABCDE12345\tcom.loonaro.guardrails.netext (1.2.0/42)\tGuardrails Network\t[activated enabled]\n\
\t*\tFGHIJ67890\tcom.vendor.filter (3.1/7)\tVendor Filter\t[activated waiting for user]\n\
--- com.apple.system_extension.endpoint_security\n\
enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n\
\t\tABCDE12345\tcom.loonaro.guardrails.esext (1.1.0/40)\tGuardrails ES\t[terminated waiting to uninstall on reboot]\n";
        let entries = parse_systemextensionsctl_list(out);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].identifier, "com.loonaro.guardrails.netext");
        assert_eq!(entries[0].team_id, "ABCDE12345");
        assert_eq!(entries[0].version, "1.2.0/42");
        assert_eq!(
            entries[0].extension_state,
            MacOsExtensionState::ActivatedEnabled
        );
        assert_eq!(
            entries[1].extension_state,
            MacOsExtensionState::AwaitingApproval
        );
        assert_eq!(entries[2].extension_state, MacOsExtensionState::Uninstalled);
    }

    #[test]
    fn ignores_headers_and_garbage_in_systemextensionsctl_output() {
        assert!(parse_systemextensionsctl_list("0 extension(s)\n").is_empty());
        assert!(parse_systemextensionsctl_list("not\ta\ttable").is_empty());
        let header = "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]";
        assert!(parse_systemextensionsctl_list(header).is_empty());
    }

    #[test]
    fn reports_only_connected_scutil_services() {
        let out = "Available network connection services in the current set (*=enabled):\n\
* (Connected)      6B0C1E1A-0000-0000-0000-000000000001 VPN (com.tailscale.ipn.macsys) \"Tailscale\"   [VPN:com.tailscale.ipn.macsys]\n\
* (Disconnected)   6B0C1E1A-0000-0000-0000-000000000002 VPN (com.cisco.anyconnect)     \"Work VPN\"    [VPN:com.cisco.anyconnect]\n";
        assert_eq!(parse_scutil_nc_list(out), vec!["Tailscale".to_string()]);
        assert!(parse_scutil_nc_list("").is_empty());
    }
}
