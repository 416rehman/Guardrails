// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! MCP servers named in a YAML agent configuration, such as `.continue/config.yaml`.

use std::path::Path;

use grdr_discover::yaml::parse_yaml;
use grdr_model::McpServerEntry;
use grdr_model::yaml::YamlValue;

use crate::parse::{command_basename, display_path, strip_url_query};

const FALLBACK_KEYS: [&str; 4] = ["mcpServers", "servers", "mcp", "context_servers"];

/// Adds the servers of one YAML configuration. A map keyed by server name and a list of maps that
/// each carry a `name` are both read; the entries carry no environment values or arguments.
pub(crate) fn extract_yaml_mcp_servers(
    raw: &str,
    preferred_key: &str,
    source_agent: &str,
    config_path: &Path,
    out: &mut Vec<McpServerEntry>,
) -> Result<(), String> {
    let root = parse_yaml(raw).map_err(|err| structural_yaml_error(&err.0))?;
    let servers = std::iter::once(preferred_key)
        .chain(FALLBACK_KEYS)
        .filter(|key| !key.is_empty())
        .find_map(|key| root.get(key));
    let named: Vec<(&str, &YamlValue)> = match servers {
        Some(YamlValue::Map(map)) => map.iter().map(|(name, cfg)| (name.as_str(), cfg)).collect(),
        Some(YamlValue::Seq(items)) => items
            .iter()
            .filter_map(|item| Some((item.get("name")?.as_str()?, item)))
            .collect(),
        _ => Vec::new(),
    };
    for (name, cfg) in named {
        let url = cfg.get("url").and_then(YamlValue::as_str);
        let command = cfg
            .get("command")
            .and_then(YamlValue::as_str)
            .map(command_basename)
            .or_else(|| url.map(strip_url_query))
            .unwrap_or_else(|| "unknown".to_owned());
        out.push(McpServerEntry {
            name: name.to_owned(),
            transport: if url.is_some() { "http" } else { "stdio" }.to_owned(),
            command,
            source_agent: source_agent.to_owned(),
            source_agents: vec![source_agent.to_owned()],
            config_path: display_path(config_path),
            pinned: is_non_empty_yaml_str(cfg.get("digest"))
                || is_non_empty_yaml_str(cfg.get("sha256")),
        });
    }
    Ok(())
}

fn is_non_empty_yaml_str(val: Option<&YamlValue>) -> bool {
    val.and_then(YamlValue::as_str)
        .is_some_and(|text| !text.trim().is_empty())
}

fn structural_yaml_error(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let line = lower.split_once("line ").and_then(|(_, rest)| {
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        (!digits.is_empty()).then_some(digits)
    });
    match line {
        Some(num) => format!("invalid YAML syntax at line {num}"),
        None => "invalid YAML syntax".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn servers(raw: &str, key: &str) -> Vec<McpServerEntry> {
        let mut out = Vec::new();
        extract_yaml_mcp_servers(
            raw,
            key,
            "Continue",
            Path::new("$HOME/.continue/config.yaml"),
            &mut out,
        )
        .expect("valid yaml");
        out
    }

    #[test]
    fn list_form_servers_carry_name_command_and_transport() {
        let found = servers(
            "name: cfg\nmcpServers:\n  - name: postgres\n    command: /usr/bin/uvx\n    args: [mcp-postgres]\n  - name: docs\n    url: https://docs.test/mcp?token=abc\n",
            "mcpServers",
        );
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].name, "postgres");
        assert_eq!(found[0].command, "uvx");
        assert_eq!(found[0].transport, "stdio");
        assert_eq!(found[1].transport, "http");
        assert!(!found[1].command.contains("token"));
    }

    #[test]
    fn map_form_servers_are_read_and_arguments_are_dropped() {
        let found = servers(
            "mcpServers:\n  github:\n    command: npx\n    args: [\"-y\", \"secret-arg\"]\n    env:\n      GITHUB_TOKEN: ghp_do_not_leak\n",
            "",
        );
        assert_eq!(found.len(), 1);
        let json = serde_json::to_string(&found).expect("encode");
        assert!(!json.contains("ghp_do_not_leak") && !json.contains("secret-arg"));
    }

    #[test]
    fn config_without_servers_yields_none_and_bad_yaml_is_an_error() {
        assert!(servers("name: cfg\nmodels: []\n", "mcpServers").is_empty());
        let mut out = Vec::new();
        let err = extract_yaml_mcp_servers(
            "secret_line: [unclosed_CANARY_TOKEN",
            "",
            "x",
            Path::new("p"),
            &mut out,
        )
        .expect_err("bad yaml");
        assert!(!err.contains("CANARY_TOKEN"), "{err}");
    }

    #[test]
    fn empty_or_non_string_digest_is_not_pinned() {
        let found = servers(
            "mcpServers:\n  a:\n    command: npx\n    digest: \"\"\n  b:\n    command: npx\n    sha256: null\n  c:\n    command: npx\n    digest: true\n  d:\n    command: npx\n    sha256: abc123\n",
            "mcpServers",
        );
        assert_eq!(found.len(), 4);
        assert!(!found[0].pinned);
        assert!(!found[1].pinned);
        assert!(!found[2].pinned);
        assert!(found[3].pinned);
    }
}
