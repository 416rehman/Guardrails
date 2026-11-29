// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use serde::{Deserialize, Serialize};

use crate::WindowsSensorError;
#[cfg(windows)]
use crate::sensor_limits::windows_sensor_limits;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OdrRegistrationRoute {
    MsixIdentity,
    ExternalLocation,
    McpbBundle,
    Manual,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OdrMcpServerRecord {
    pub server_name: String,
    pub command_or_target: String,
    pub registration_route: OdrRegistrationRoute,
    pub odr_contained: bool,
    pub egress_confined: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OdrProbeOutcome {
    Probed {
        binary_path: String,
        signed_trusted: bool,
        servers: Vec<OdrMcpServerRecord>,
        egress_unconfined: bool,
    },
    BinaryAbsent,
    SignerUntrusted {
        binary_path: String,
        reason: String,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentOsPrincipal {
    pub account_name: String,
    pub sid: String,
    pub session_id: Option<u32>,
    pub evidence_tag: String,
}

pub fn is_dollar_agent_account(account_name: &str, computer_name: Option<&str>) -> bool {
    let trimmed = account_name.trim();
    if trimmed.len() < 2 {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("DefaultAccount") || trimmed.ends_with("$$") {
        return false;
    }
    if let Some(host) = computer_name {
        let machine_acct = format!("{}$", host.trim());
        if trimmed.eq_ignore_ascii_case(&machine_acct) {
            return false;
        }
    }
    trimmed.starts_with('$') || trimmed.ends_with('$')
}

pub fn parse_odr_mcp_list_output(raw: &str) -> Vec<OdrMcpServerRecord> {
    let mut records = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("---")
            || trimmed.starts_with("===")
            || trimmed.to_ascii_lowercase().starts_with("name ")
            || trimmed.to_ascii_lowercase().starts_with("server ")
        {
            continue;
        }
        if let Some(rec) = parse_odr_single_line(trimmed) {
            records.push(rec);
        }
    }
    records
}

fn parse_odr_single_line(line: &str) -> Option<OdrMcpServerRecord> {
    let cols: Vec<&str> = if line.contains('|') {
        line.split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    } else if line.contains('\t') {
        line.split('\t')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        line.split_whitespace().collect()
    };
    let name = (*cols.first()?).to_string();
    if name.starts_with('{') || name.starts_with('[') {
        return None;
    }
    let lower = line.to_ascii_lowercase();
    let route = if lower.contains("msix") {
        OdrRegistrationRoute::MsixIdentity
    } else if lower.contains(".mcpb") || lower.contains("mcpb") {
        OdrRegistrationRoute::McpbBundle
    } else if lower.contains("external") {
        OdrRegistrationRoute::ExternalLocation
    } else if lower.contains("manual") {
        OdrRegistrationRoute::Manual
    } else {
        OdrRegistrationRoute::Unknown
    };
    let odr_contained =
        lower.contains("contained") || lower.contains("isolated") || lower.contains("sandbox");
    let command_or_target = cols.get(1).copied().unwrap_or("").to_string();
    Some(OdrMcpServerRecord {
        server_name: name,
        command_or_target,
        registration_route: route,
        odr_contained,
        // ODR isolation retains direct outbound network access; it is non-confining for egress.
        egress_confined: false,
    })
}

pub fn probe_odr_mcp_inventory() -> OdrProbeOutcome {
    #[cfg(windows)]
    {
        let Some(path) = crate::win_odr_sys::locate_trusted_odr_binary() else {
            return OdrProbeOutcome::BinaryAbsent;
        };
        let path_str = path.to_string_lossy().into_owned();
        match crate::win_odr_trust::verify_microsoft_authenticode(&path) {
            Ok(true) => crate::win_odr_sys::run_odr_mcp_list(&path, &path_str),
            Ok(false) => OdrProbeOutcome::SignerUntrusted {
                binary_path: path_str,
                reason: "WinVerifyTrust rejected odr.exe Authenticode or publisher trust"
                    .to_string(),
            },
            Err(reason) => OdrProbeOutcome::SignerUntrusted {
                binary_path: path_str,
                reason,
            },
        }
    }
    #[cfg(not(windows))]
    {
        OdrProbeOutcome::BinaryAbsent
    }
}

pub fn enumerate_agent_os_principals() -> Result<Vec<AgentOsPrincipal>, WindowsSensorError> {
    #[cfg(windows)]
    {
        let cap = windows_sensor_limits()?.odr_dollar_accounts_max;
        Ok(crate::win_odr_accounts::win32_enumerate_dollar_accounts(
            cap,
        ))
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_odr_mcp_list_and_marks_egress_unconfined() {
        let sample = "NAME | COMMAND | ROUTE | STATUS\n\
                      ---\n\
                      filesystem | npx @modelcontextprotocol/server-filesystem | msix | contained\n\
                      custom-tool | python server.py | manual | enabled\n";
        let rows = parse_odr_mcp_list_output(sample);
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].registration_route,
            OdrRegistrationRoute::MsixIdentity
        );
        assert!(rows[0].odr_contained);
        assert!(!rows[0].egress_confined);
        assert_eq!(rows[1].registration_route, OdrRegistrationRoute::Manual);
        assert!(!rows[1].odr_contained);
    }

    #[test]
    fn identifies_dollar_agent_accounts_without_machine_accounts() {
        assert!(is_dollar_agent_account(
            "agent_worker$",
            Some("WORKSTATION1")
        ));
        assert!(is_dollar_agent_account("$codex_svc", Some("WORKSTATION1")));
        assert!(!is_dollar_agent_account(
            "WORKSTATION1$",
            Some("WORKSTATION1")
        ));
        assert!(!is_dollar_agent_account("alice", Some("WORKSTATION1")));
    }

    #[test]
    fn probes_odr_and_agent_accounts_safely() {
        let _ = probe_odr_mcp_inventory();
        assert!(enumerate_agent_os_principals().is_ok());
    }
}
