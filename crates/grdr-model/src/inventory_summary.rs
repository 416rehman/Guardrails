// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use crate::{AssuranceLevel, Device, DiscoveredAgent};

/// Transport name an MCP server reports when it is launched as a child process.
const MCP_STDIO_TRANSPORT: &str = "stdio";

/// How much of an agent Guardrails can reach on its machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentProtection {
    DiscoveryOnly,
    Hook,
    Sandboxed,
}

impl AgentProtection {
    /// A contained or enforced agent is sandboxed whatever its hook says; otherwise the agent's
    /// own report of its hook decides between hooked and discovery only.
    pub fn of(agent: &DiscoveredAgent) -> Self {
        match agent.assurance_level {
            AssuranceLevel::Al3Contained | AssuranceLevel::Al4Enforced => Self::Sandboxed,
            _ if agent.hook_installed => Self::Hook,
            _ => Self::DiscoveryOnly,
        }
    }
}

/// How many discovered agents belong to one agent harness kind; kinds that differ only in case
/// count together under the spelling seen first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentKindCount {
    pub kind: String,
    pub count: u64,
}

/// Fleet-wide inventory totals, counted over every device it is given.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InventorySummary {
    pub device_count: u64,
    pub online_device_count: u64,
    pub agent_count: u64,
    pub agent_discovery_only_count: u64,
    pub agent_hook_count: u64,
    pub agent_sandboxed_count: u64,
    pub mcp_server_count: u64,
    pub mcp_pinned_count: u64,
    pub mcp_stdio_count: u64,
    pub artifact_count: u64,
    pub artifact_flagged_count: u64,
    pub artifact_pinned_count: u64,
    /// Most common kind first; kinds with the same count are in name order.
    pub agent_kinds: Vec<AgentKindCount>,
}

impl InventorySummary {
    pub fn of(devices: &[Device]) -> Self {
        let mut summary = Self::default();
        let mut agent_kinds: BTreeMap<String, AgentKindCount> = BTreeMap::new();
        for device in devices {
            summary.device_count = summary.device_count.saturating_add(1);
            summary.online_device_count = bump_if(summary.online_device_count, device.online);
            for agent in &device.agents {
                summary.agent_count = summary.agent_count.saturating_add(1);
                let entry = agent_kinds
                    .entry(agent.kind.to_ascii_lowercase())
                    .or_insert_with(|| AgentKindCount {
                        kind: agent.kind.clone(),
                        count: 0,
                    });
                entry.count = entry.count.saturating_add(1);
                let slot = match AgentProtection::of(agent) {
                    AgentProtection::DiscoveryOnly => &mut summary.agent_discovery_only_count,
                    AgentProtection::Hook => &mut summary.agent_hook_count,
                    AgentProtection::Sandboxed => &mut summary.agent_sandboxed_count,
                };
                *slot = slot.saturating_add(1);
            }
            for server in &device.mcp_servers {
                summary.mcp_server_count = summary.mcp_server_count.saturating_add(1);
                summary.mcp_pinned_count = bump_if(summary.mcp_pinned_count, server.pinned);
                summary.mcp_stdio_count = bump_if(
                    summary.mcp_stdio_count,
                    server.transport.eq_ignore_ascii_case(MCP_STDIO_TRANSPORT),
                );
            }
            for artifact in &device.artifacts {
                summary.artifact_count = summary.artifact_count.saturating_add(1);
                summary.artifact_flagged_count = bump_if(
                    summary.artifact_flagged_count,
                    !artifact.risk_signals.is_empty(),
                );
                summary.artifact_pinned_count =
                    bump_if(summary.artifact_pinned_count, artifact.pinned);
            }
        }
        summary.agent_kinds = agent_kinds.into_values().collect();
        summary
            .agent_kinds
            .sort_by_key(|entry| std::cmp::Reverse(entry.count));
        summary
    }
}

fn bump_if(count: u64, condition: bool) -> u64 {
    if condition {
        count.saturating_add(1)
    } else {
        count
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::*;
    use crate::{
        ArtifactEntry, ArtifactKind, ArtifactRiskSignal, ArtifactScope, AssuranceRecord,
        ControlStrength, FindingSeverity, InstallProfile, McpServerEntry, OnFailure, TamperGrade,
        Visibility,
    };

    fn agent(kind: &str, hook_installed: bool, level: AssuranceLevel) -> DiscoveredAgent {
        DiscoveredAgent {
            id: format!("{kind}-{hook_installed}"),
            name: kind.to_owned(),
            kind: kind.to_owned(),
            config_path: String::new(),
            hook_installed,
            mcp_count: 0,
            assurance: AssuranceRecord {
                visibility: Visibility::Observed,
                control: ControlStrength::None,
                on_failure: OnFailure::Open,
                tamper: TamperGrade::User,
            },
            assurance_level: level,
            sponsor: None,
            detected_at: Timestamp::UNIX_EPOCH,
        }
    }

    fn server(transport: &str, pinned: bool) -> McpServerEntry {
        McpServerEntry {
            name: "srv".into(),
            transport: transport.into(),
            command: String::new(),
            source_agent: "claude".into(),
            source_agents: vec!["claude".into()],
            config_path: String::new(),
            pinned,
        }
    }

    fn artifact(signals: Vec<ArtifactRiskSignal>, pinned: bool) -> ArtifactEntry {
        ArtifactEntry {
            id: "a".into(),
            name: "a".into(),
            kind: ArtifactKind::Skill,
            kind_other: None,
            scope: ArtifactScope::User,
            source_agent: "claude".into(),
            source_agents: vec!["claude".into()],
            path: String::new(),
            content_digest: String::new(),
            file_count: 0,
            total_bytes: 0,
            usage_count: 0,
            pinned,
            risk_signals: signals,
            device_id: "d".into(),
            device_name: "d".into(),
            user_id: None,
            parent_id: None,
            version: None,
            source_marketplace: None,
            enabled: None,
            link_target: None,
            scan_incomplete: false,
            detected_at: Timestamp::UNIX_EPOCH,
        }
    }

    fn device(id: &str, online: bool) -> Device {
        Device {
            id: id.into(),
            hostname: id.into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            install_profile: InstallProfile::User,
            daemon_version: "1".into(),
            online,
            hook_effective: false,
            agents: Vec::new(),
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            user_id: None,
            user_display: None,
            last_seen: Timestamp::UNIX_EPOCH,
            public_key: None,
            last_refusal: None,
        }
    }

    #[test]
    fn protection_follows_containment_before_hook() {
        let cases = [
            (
                false,
                AssuranceLevel::Al0Inventoried,
                AgentProtection::DiscoveryOnly,
            ),
            (
                false,
                AssuranceLevel::Al1Observed,
                AgentProtection::DiscoveryOnly,
            ),
            (
                false,
                AssuranceLevel::Al2Guided,
                AgentProtection::DiscoveryOnly,
            ),
            (true, AssuranceLevel::Al2Guided, AgentProtection::Hook),
            (
                false,
                AssuranceLevel::Al3Contained,
                AgentProtection::Sandboxed,
            ),
            (
                true,
                AssuranceLevel::Al4Enforced,
                AgentProtection::Sandboxed,
            ),
        ];
        for (hook, level, expected) in cases {
            assert_eq!(AgentProtection::of(&agent("claude", hook, level)), expected);
        }
    }

    #[test]
    fn summary_counts_every_device_given() {
        let mut first = device("d1", true);
        first.agents = vec![
            agent("claude", false, AssuranceLevel::Al1Observed),
            agent("Claude", true, AssuranceLevel::Al2Guided),
        ];
        first.mcp_servers = vec![server("stdio", true), server("http", false)];
        first.artifacts = vec![
            artifact(
                vec![ArtifactRiskSignal {
                    rule_id: "has-scripts".into(),
                    severity: FindingSeverity::Medium,
                    message: "Contains scripts.".into(),
                }],
                false,
            ),
            artifact(Vec::new(), true),
        ];
        let mut second = device("d2", false);
        second.agents = vec![agent("cursor", false, AssuranceLevel::Al3Contained)];
        second.artifacts = vec![artifact(Vec::new(), false)];

        let summary = InventorySummary::of(&[first, second]);

        assert_eq!(summary.device_count, 2);
        assert_eq!(summary.online_device_count, 1);
        assert_eq!(summary.agent_count, 3);
        assert_eq!(
            summary.agent_kinds,
            vec![
                AgentKindCount {
                    kind: "claude".into(),
                    count: 2
                },
                AgentKindCount {
                    kind: "cursor".into(),
                    count: 1
                },
            ]
        );
        assert_eq!(summary.agent_discovery_only_count, 1);
        assert_eq!(summary.agent_hook_count, 1);
        assert_eq!(summary.agent_sandboxed_count, 1);
        assert_eq!(summary.mcp_server_count, 2);
        assert_eq!(summary.mcp_pinned_count, 1);
        assert_eq!(summary.mcp_stdio_count, 1);
        assert_eq!(summary.artifact_count, 3);
        assert_eq!(summary.artifact_flagged_count, 1);
        assert_eq!(summary.artifact_pinned_count, 1);
    }

    #[test]
    fn empty_fleet_summarises_to_zero() {
        assert_eq!(InventorySummary::of(&[]), InventorySummary::default());
    }
}
