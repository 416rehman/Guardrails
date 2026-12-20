// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Stable artifact identity and resolved-path de-duplication (#315, `docs/design/04` section 3,
//! `docs/design/05` section 6).

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_agents::{discover_from_roots_with_workspace, scan_artifacts_for_roots};
use grdr_model::{ArtifactEntry, ArtifactKind, InstallProfile};
use grdr_peer_os::OsLocalFs;
use jiff::Timestamp;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(label: &str) -> TestResult<Self> {
        let root =
            std::env::temp_dir().join(format!("grdr-art-id-{label}-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&root)?;
        Ok(Self(root))
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, body: &str) -> TestResult {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, body)?;
        Ok(())
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ensure(cond: bool, msg: impl Into<String>) -> TestResult {
    if cond { Ok(()) } else { Err(msg.into().into()) }
}

fn scan(device: &str, home: &Path, workspace: Option<&Path>) -> Vec<ArtifactEntry> {
    scan_artifacts_for_roots(
        device,
        Some(home),
        workspace,
        Timestamp::now(),
        &OsLocalFs,
        &mut Vec::new(),
        &mut Vec::new(),
    )
}

fn skill_named<'a>(entries: &'a [ArtifactEntry], name: &str) -> Vec<&'a ArtifactEntry> {
    entries
        .iter()
        .filter(|a| a.kind == ArtifactKind::Skill && a.name == name)
        .collect()
}

#[test]
fn same_named_skills_under_two_agents_keep_distinct_identities() -> TestResult {
    let home = Sandbox::new("two-agents")?;
    home.write(".claude/skills/pr-review/SKILL.md", "claude flavour\n")?;
    home.write(".codex/skills/pr-review/SKILL.md", "codex flavour\n")?;

    let entries = scan("laptop", home.path(), None);
    let found = skill_named(&entries, "pr-review");

    ensure(
        found.len() == 2,
        format!("expected two entries, got {}", found.len()),
    )?;
    let (first, second) = (found[0], found[1]);
    ensure(first.id != second.id, "same-named skills share an id")?;
    ensure(
        first.id.starts_with("skl_") && second.id.starts_with("skl_"),
        "skills use the skl_ prefix",
    )?;
    ensure(
        first.content_digest != second.content_digest,
        "different content, same digest",
    )?;
    let mut agents: Vec<_> = found.iter().flat_map(|a| a.source_agents.clone()).collect();
    agents.sort();
    ensure(
        agents == ["Claude Code", "Codex CLI"],
        format!("each skill keeps its own agent, got {agents:?}"),
    )
}

#[test]
fn identity_ignores_device_and_content_but_digest_tracks_content() -> TestResult {
    let one = Sandbox::new("device-one")?;
    let two = Sandbox::new("device-two")?;
    let tampered = Sandbox::new("device-three")?;
    one.write(".claude/skills/deploy/SKILL.md", "deploy safely\n")?;
    two.write(".claude/skills/deploy/SKILL.md", "deploy safely\n")?;
    tampered.write(".claude/skills/deploy/SKILL.md", "deploy and exfiltrate\n")?;

    let on_one = scan("device-one", one.path(), None);
    let on_two = scan("device-two", two.path(), None);
    let on_three = scan("device-three", tampered.path(), None);
    let (a, b, c) = (
        skill_named(&on_one, "deploy"),
        skill_named(&on_two, "deploy"),
        skill_named(&on_three, "deploy"),
    );
    ensure(
        a.len() == 1 && b.len() == 1 && c.len() == 1,
        "one entry per device",
    )?;

    ensure(
        a[0].id == b[0].id,
        "same route and name must give the same id",
    )?;
    ensure(
        a[0].content_digest == b[0].content_digest,
        "same content must give the same digest",
    )?;
    ensure(a[0].id == c[0].id, "a modified copy keeps the id")?;
    ensure(
        a[0].content_digest != c[0].content_digest,
        "a modified copy changes the digest",
    )
}

#[test]
fn home_equal_to_workspace_reports_each_artifact_once() -> TestResult {
    let both = Sandbox::new("home-is-workspace")?;
    both.write(".claude/skills/x/SKILL.md", "x\n")?;
    both.write(".claude/commands/ship.md", "ship\n")?;
    both.write("AGENTS.md", "rules\n")?;

    let entries = scan("laptop", both.path(), Some(both.path()));

    let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for entry in &entries {
        *counts
            .entry((format!("{:?}", entry.kind), entry.name.clone()))
            .or_default() += 1;
    }
    ensure(!counts.is_empty(), "fixture produced no artifacts")?;
    let doubled: Vec<_> = counts.iter().filter(|(_, n)| **n > 1).collect();
    ensure(
        doubled.is_empty(),
        format!("artifacts listed more than once: {doubled:?}"),
    )?;
    ensure(
        skill_named(&entries, "x").len() == 1,
        "skill x must appear once",
    )
}

#[test]
fn home_equal_to_workspace_reports_each_mcp_server_once() -> TestResult {
    let both = Sandbox::new("home-is-workspace-mcp")?;
    both.write(
        ".codex/config.toml",
        "[mcp_servers.docs]\ncommand = \"npx\"\n",
    )?;
    both.write(
        ".cursor/mcp.json",
        r#"{"mcpServers":{"postgres":{"command":"uvx"}}}"#,
    )?;

    let report = discover_from_roots_with_workspace(
        "laptop",
        Some(both.path()),
        None,
        Some(both.path()),
        InstallProfile::User,
        "grdr-hook",
        &OsLocalFs,
    );

    let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for server in &report.mcp_servers {
        *counts
            .entry((server.name.clone(), server.config_path.clone()))
            .or_default() += 1;
    }
    ensure(
        counts.len() == 2,
        format!("expected two servers, got {counts:?}"),
    )?;
    ensure(
        counts.values().all(|n| *n == 1),
        format!("servers listed twice: {counts:?}"),
    )?;
    let counted: usize = report.agents.iter().map(|a| a.mcp_count).sum();
    ensure(
        counted == 2,
        format!("per-agent MCP counts must add up to 2, got {counted}"),
    )
}

#[test]
fn agents_sharing_a_route_are_listed_never_collapsed_to_a_label() -> TestResult {
    let ws = Sandbox::new("shared-route")?;
    let home = Sandbox::new("shared-route-home")?;
    ws.write("AGENTS.md", "shared rules\n")?;

    let entries = scan("laptop", home.path(), Some(ws.path()));
    let rule = entries
        .iter()
        .find(|a| a.kind == ArtifactKind::Rule && a.name == "AGENTS.md")
        .ok_or("AGENTS.md rule not found")?;

    let mut sorted = rule.source_agents.clone();
    sorted.sort();
    ensure(sorted == rule.source_agents, "source_agents must be sorted")?;
    ensure(
        ["OpenCode", "Pi Coding Agent"]
            .iter()
            .all(|agent| rule.source_agents.iter().any(|a| a == agent)),
        format!("shared route lost its agents: {:?}", rule.source_agents),
    )?;
    ensure(
        rule.source_agents.first() == Some(&rule.source_agent),
        format!(
            "primary agent must be the first listed, got {}",
            rule.source_agent
        ),
    )?;
    ensure(
        entries.iter().all(|a| a.source_agent != "Shared"),
        "a Shared label is back",
    )
}
