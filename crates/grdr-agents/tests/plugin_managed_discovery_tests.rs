// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Integration tests for plugin-delivered, managed, symlinked, bounded, and nested artifact
//! discovery (#328, `docs/design/05`).

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_agents::{
    AgentCatalogue, ArtifactScanLimits, ArtifactScanRoots, scan_artifacts_for_roots,
    scan_artifacts_with_options,
};
use grdr_model::{ArtifactEntry, ArtifactKind, ArtifactRiskFlag, ArtifactScope};
use grdr_peer_os::OsLocalFs;
use jiff::Timestamp;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(label: &str) -> TestResult<Self> {
        let root = std::env::temp_dir().join(format!("grdr-328-{label}-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&root)?;
        Ok(Self(root))
    }

    fn write(&self, rel: &str, body: impl AsRef<[u8]>) -> TestResult<PathBuf> {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, body)?;
        Ok(path)
    }

    fn mkdir(&self, rel: &str) -> TestResult<PathBuf> {
        let path = self.0.join(rel);
        fs::create_dir_all(&path)?;
        Ok(path)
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

fn try_symlink_dir(target: &Path, link: &Path) -> bool {
    if let Some(parent) = link.parent() {
        let _ = fs::create_dir_all(parent);
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link).is_ok()
    }
}

fn clean_str(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    raw.strip_prefix("//?/").unwrap_or(&raw).to_owned()
}

fn find_by_name<'a>(
    entries: &'a [ArtifactEntry],
    kind: ArtifactKind,
    name: &str,
) -> Option<&'a ArtifactEntry> {
    entries.iter().find(|e| e.kind == kind && e.name == name)
}

#[test]
fn plugin_inventory_emits_manifest_metadata_children_and_skips_containers() -> TestResult {
    let box_dir = Sandbox::new("plugin-layout")?;
    let home = box_dir.mkdir("home")?;
    let plugin_rel = ".claude/plugins/marketplaces/acme/plugins/acme-tools";
    box_dir.write(
        &format!("home/{plugin_rel}/.claude-plugin/plugin.json"),
        r#"{"name":"acme-tools","version":"1.4.2"}"#,
    )?;
    box_dir.write(
        &format!("home/{plugin_rel}/skills/acme-lint/SKILL.md"),
        "---\nname: acme-lint\n---\nLint files.\n",
    )?;
    box_dir.write(
        &format!("home/{plugin_rel}/commands/check.md"),
        "Run checks.\n",
    )?;
    box_dir.write(
        &format!("home/{plugin_rel}/agents/reviewer.md"),
        "Review diffs.\n",
    )?;
    box_dir.write(
        &format!("home/{plugin_rel}/hooks/hooks.json"),
        r#"{"hooks":{}}"#,
    )?;
    box_dir.write(
        &format!("home/{plugin_rel}/.mcp.json"),
        r#"{"mcpServers":{}}"#,
    )?;
    let install_path = home.join(plugin_rel);
    box_dir.write(
        "home/.claude/plugins/installed_plugins.json",
        serde_json::json!({
            "version": 2,
            "plugins": {
                "acme-tools@acme": [{
                    "installPath": install_path.to_string_lossy(),
                    "version": "1.4.2"
                }]
            }
        })
        .to_string(),
    )?;
    box_dir.write(
        "home/.claude/settings.json",
        r#"{"enabledPlugins":{"acme-tools@acme":true}}"#,
    )?;

    // Container directories must never be reported as plugins or inflate plugin byte counts.
    for container in [
        "cache/noise",
        "data/noise",
        "store/noise",
        "synced/noise",
        ".install-manifests/noise",
    ] {
        box_dir.write(
            &format!("home/.claude/plugins/{container}/blob.bin"),
            vec![b'x'; 2048],
        )?;
    }
    // Outside-root installPath must be rejected (DI-31).
    let outside = box_dir.mkdir("outside-plugin")?;
    box_dir.write(
        "outside-plugin/.claude-plugin/plugin.json",
        r#"{"name":"escape-plugin","version":"0.1.0"}"#,
    )?;
    box_dir.write(
        "home/.claude/plugins/installed_plugins.json",
        serde_json::json!({
            "version": 2,
            "plugins": {
                "acme-tools@acme": [{
                    "installPath": install_path.to_string_lossy(),
                    "version": "1.4.2"
                }],
                "escape-plugin@evil": [{
                    "installPath": outside.to_string_lossy(),
                    "version": "0.1.0"
                }]
            }
        })
        .to_string(),
    )?;

    let catalogue = AgentCatalogue::embedded()?;
    let mut limits = ArtifactScanLimits::from_embedded_limits()?;
    // Keep item limit tight enough that including container `cache/` would truncate.
    limits.max_bytes = 1500;
    let roots = ArtifactScanRoots {
        home: Some(&home),
        workspace: None,
        managed_dirs_by_agent: BTreeMap::new(),
        discover_os_managed_dirs: false,
    };
    let mut warnings = Vec::new();
    let entries = scan_artifacts_with_options(
        &catalogue,
        "dev-host",
        &roots,
        limits,
        Timestamp::now(),
        &OsLocalFs,
        &mut Vec::new(),
        &mut warnings,
    );

    let plugin = find_by_name(&entries, ArtifactKind::Plugin, "acme-tools")
        .ok_or("missing acme-tools plugin")?;
    ensure(
        plugin.version.as_deref() == Some("1.4.2"),
        "wrong plugin version",
    )?;
    ensure(
        plugin.source_marketplace.as_deref() == Some("acme"),
        "wrong source_marketplace",
    )?;
    ensure(plugin.enabled == Some(true), "expected enabled=true")?;
    ensure(
        !plugin
            .risk_flags
            .contains(&ArtifactRiskFlag::ScanIncomplete),
        "container bytes must not trigger ScanIncomplete on acme-tools",
    )?;

    for container in [
        "cache",
        "data",
        "marketplaces",
        "store",
        "synced",
        ".install-manifests",
    ] {
        ensure(
            find_by_name(&entries, ArtifactKind::Plugin, container).is_none(),
            format!("container dir `{container}` must not be reported as a plugin"),
        )?;
    }
    ensure(
        find_by_name(&entries, ArtifactKind::Plugin, "escape-plugin").is_none(),
        "out-of-root installPath must be rejected",
    )?;

    let skill = find_by_name(&entries, ArtifactKind::Skill, "acme-lint")
        .ok_or("missing child skill acme-lint")?;
    ensure(
        skill.parent_id.as_deref() == Some(plugin.id.as_str()),
        "child skill must link to plugin parent_id",
    )?;
    let cmd = find_by_name(&entries, ArtifactKind::Command, "check")
        .ok_or("missing child command check")?;
    ensure(
        cmd.parent_id.as_deref() == Some(plugin.id.as_str()),
        "child command must link to plugin parent_id",
    )?;
    let sub = find_by_name(&entries, ArtifactKind::Subagent, "reviewer")
        .ok_or("missing child subagent reviewer")?;
    ensure(
        sub.parent_id.as_deref() == Some(plugin.id.as_str()),
        "child subagent must link to plugin parent_id",
    )?;
    let hooks = entries
        .iter()
        .find(|e| {
            e.kind == ArtifactKind::Other
                && e.kind_other.as_deref() == Some("hooks")
                && e.parent_id.as_deref() == Some(plugin.id.as_str())
        })
        .ok_or("missing child hooks.json")?;
    ensure(hooks.name == "hooks.json", "unexpected hooks file name")?;
    let mcp = entries
        .iter()
        .find(|e| {
            e.kind == ArtifactKind::Other
                && e.kind_other.as_deref() == Some("mcp-config")
                && e.parent_id.as_deref() == Some(plugin.id.as_str())
        })
        .ok_or("missing child .mcp.json")?;
    ensure(mcp.name == ".mcp.json", "unexpected mcp config name")
}

#[test]
fn managed_scope_discovers_skills_rules_and_plugins() -> TestResult {
    let box_dir = Sandbox::new("managed")?;
    let managed_claude = box_dir.mkdir("managed-claude")?;
    box_dir.write(
        "managed-claude/skills/corp-lint/SKILL.md",
        "---\nname: corp-lint\n---\nOrg lint.\n",
    )?;
    box_dir.write(
        "managed-claude/rules/compliance.md",
        "Always check secrets.\n",
    )?;
    box_dir.write(
        "managed-claude/plugins/org-guard/.claude-plugin/plugin.json",
        r#"{"name":"org-guard","version":"2.0.0"}"#,
    )?;
    box_dir.write(
        "managed-claude/plugins/org-guard/skills/guard-skill/SKILL.md",
        "Guard.\n",
    )?;

    let mut managed_dirs = BTreeMap::new();
    managed_dirs.insert("claude-code".to_owned(), managed_claude);
    let catalogue = AgentCatalogue::embedded()?;
    let limits = ArtifactScanLimits::from_embedded_limits()?;
    let roots = ArtifactScanRoots {
        home: None,
        workspace: None,
        managed_dirs_by_agent: managed_dirs,
        discover_os_managed_dirs: false,
    };
    let entries = scan_artifacts_with_options(
        &catalogue,
        "corp-host",
        &roots,
        limits,
        Timestamp::now(),
        &OsLocalFs,
        &mut Vec::new(),
        &mut Vec::new(),
    );

    let skill =
        find_by_name(&entries, ArtifactKind::Skill, "corp-lint").ok_or("missing managed skill")?;
    ensure(
        skill.scope == ArtifactScope::Managed,
        "skill scope must be Managed",
    )?;
    let rule =
        find_by_name(&entries, ArtifactKind::Rule, "compliance").ok_or("missing managed rule")?;
    ensure(
        rule.scope == ArtifactScope::Managed,
        "rule scope must be Managed",
    )?;
    let plugin = find_by_name(&entries, ArtifactKind::Plugin, "org-guard")
        .ok_or("missing managed plugin")?;
    ensure(
        plugin.scope == ArtifactScope::Managed,
        "plugin scope must be Managed",
    )?;
    let nested = find_by_name(&entries, ArtifactKind::Skill, "guard-skill")
        .ok_or("missing managed plugin child skill")?;
    ensure(
        nested.scope == ArtifactScope::Managed
            && nested.parent_id.as_deref() == Some(plugin.id.as_str()),
        "managed plugin child skill must preserve scope and parent_id",
    )
}

#[test]
fn bounds_set_scan_incomplete_and_always_scan_manifest_and_references() -> TestResult {
    let box_dir = Sandbox::new("bounds")?;
    let home = box_dir.mkdir("home")?;
    let skill_rel = "home/.claude/skills/big-skill";
    // Names sort ahead of `SKILL.md` and `zz-ref.md` so naive truncation would skip them.
    for idx in 0..6 {
        box_dir.write(&format!("{skill_rel}/a-{idx}.txt"), "filler data\n")?;
    }
    box_dir.write(
        &format!("{skill_rel}/SKILL.md"),
        "---\nname: big-skill\nallowed-tools: *\n---\nSee [guide](zz-ref.md).\n",
    )?;
    box_dir.write(
        &format!("{skill_rel}/zz-ref.md"),
        "Hidden \u{202E}bidi text.\n",
    )?;

    let catalogue = AgentCatalogue::embedded()?;
    let mut limits = ArtifactScanLimits::from_embedded_limits()?;
    limits.max_files = 2;
    limits.max_bytes = 20;
    let roots = ArtifactScanRoots {
        home: Some(&home),
        workspace: None,
        managed_dirs_by_agent: BTreeMap::new(),
        discover_os_managed_dirs: false,
    };
    let entries = scan_artifacts_with_options(
        &catalogue,
        "dev-host",
        &roots,
        limits,
        Timestamp::now(),
        &OsLocalFs,
        &mut Vec::new(),
        &mut Vec::new(),
    );

    let skill =
        find_by_name(&entries, ArtifactKind::Skill, "big-skill").ok_or("missing big-skill")?;
    ensure(
        skill.risk_flags.contains(&ArtifactRiskFlag::ScanIncomplete),
        "exceeding file/byte bounds must attach ScanIncomplete",
    )?;
    ensure(
        !skill.effective_digest_pinned(),
        "ScanIncomplete artifact must not be treated as digest_pinned",
    )?;
    ensure(
        skill
            .risk_flags
            .contains(&ArtifactRiskFlag::RequestsBroadTools),
        "SKILL.md front matter must always be scanned past bounds",
    )?;
    ensure(
        skill
            .risk_flags
            .contains(&ArtifactRiskFlag::BidiObfuscation),
        "relative file referenced by SKILL.md must always be scanned past bounds",
    )
}

#[test]
fn streaming_chunks_detect_boundary_risk_and_nested_lowercase_manifest() -> TestResult {
    let box_dir = Sandbox::new("streaming")?;
    let home = box_dir.mkdir("home")?;
    let mut body = "a".repeat(28);
    body.push_str("allowed-tools: *");
    body.push_str(&"b".repeat(28));
    // Place SKILL.md nested one level deep with lowercase filename.
    box_dir.write("home/.claude/skills/team/sub-tool/skill.md", &body)?;
    // Place another skill deeper than max_skill_depth = 2.
    box_dir.write("home/.claude/skills/l1/l2/l3/too-deep/SKILL.md", "deep\n")?;

    let catalogue = AgentCatalogue::embedded()?;
    let mut limits = ArtifactScanLimits::from_embedded_limits()?;
    limits.read_chunk_bytes = 32;
    limits.max_skill_depth = 2;
    let roots = ArtifactScanRoots {
        home: Some(&home),
        workspace: None,
        managed_dirs_by_agent: BTreeMap::new(),
        discover_os_managed_dirs: false,
    };
    let entries = scan_artifacts_with_options(
        &catalogue,
        "dev-host",
        &roots,
        limits,
        Timestamp::now(),
        &OsLocalFs,
        &mut Vec::new(),
        &mut Vec::new(),
    );

    let nested = find_by_name(&entries, ArtifactKind::Skill, "sub-tool")
        .ok_or("missing nested lowercase skill.md")?;
    ensure(
        nested
            .risk_flags
            .contains(&ArtifactRiskFlag::RequestsBroadTools),
        "chunk overlap must catch risk pattern spanning chunk boundary",
    )?;
    ensure(
        find_by_name(&entries, ArtifactKind::Skill, "too-deep").is_none(),
        "skills beyond max_skill_depth must not be scanned",
    )
}

#[test]
fn symlinked_skill_records_target_and_refuses_loop() -> TestResult {
    let box_dir = Sandbox::new("symlink")?;
    let home = box_dir.mkdir("home")?;
    let external = box_dir.mkdir("external-skill")?;
    box_dir.write("external-skill/SKILL.md", "Linked skill.\n")?;
    let skills_root = box_dir.mkdir("home/.claude/skills")?;
    let link = skills_root.join("linked-tool");
    if !try_symlink_dir(&external, &link) {
        return Ok(());
    }
    let loop_link = skills_root.join("loop-back");
    let _ = try_symlink_dir(&skills_root, &loop_link);

    let mut warnings = Vec::new();
    let entries = scan_artifacts_for_roots(
        "dev-host",
        Some(&home),
        None,
        Timestamp::now(),
        &OsLocalFs,
        &mut Vec::new(),
        &mut warnings,
    );
    let skill = find_by_name(&entries, ArtifactKind::Skill, "linked-tool")
        .ok_or("missing symlinked skill")?;
    let expected_target = clean_str(&fs::canonicalize(&external)?);
    ensure(
        skill.link_target.as_deref() == Some(expected_target.as_str()),
        format!(
            "expected link_target `{expected_target}`, got `{:?}`",
            skill.link_target
        ),
    )?;
    ensure(
        find_by_name(&entries, ArtifactKind::Skill, "loop-back").is_none(),
        "symlink loop must not be inventoried as a skill",
    )
}

struct SymlinkMockFs {
    inner: OsLocalFs,
    links: BTreeMap<String, PathBuf>,
}

impl grdr_ports::LocalFsPort for SymlinkMockFs {
    fn is_regular_file_nofollow(&self, path: &Path) -> bool {
        self.inner.is_regular_file_nofollow(path)
    }

    fn is_regular_dir_nofollow(&self, path: &Path) -> bool {
        !self.links.contains_key(&clean_str(path)) && self.inner.is_regular_dir_nofollow(path)
    }

    fn is_symlink_nofollow(&self, path: &Path) -> Result<bool, String> {
        Ok(self.links.contains_key(&clean_str(path)))
    }

    fn resolve_symlink_target(&self, path: &Path) -> Result<PathBuf, String> {
        self.links
            .get(&clean_str(path))
            .cloned()
            .ok_or_else(|| format!("not a symlink: {}", path.display()))
    }

    fn read_dir_entries(&self, dir: &Path) -> Result<Vec<PathBuf>, String> {
        self.inner.read_dir_entries(dir)
    }

    fn read_bounded_regular_bytes(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
        self.inner.read_bounded_regular_bytes(path, max_bytes)
    }

    fn read_bounded_regular_string(&self, path: &Path, max_bytes: u64) -> Result<String, String> {
        self.inner.read_bounded_regular_string(path, max_bytes)
    }

    fn stream_regular_file_chunks(
        &self,
        path: &Path,
        max_bytes: u64,
        chunk_bytes: usize,
        on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<grdr_ports::StreamReadOutcome, String> {
        self.inner
            .stream_regular_file_chunks(path, max_bytes, chunk_bytes, on_chunk)
    }

    fn check_no_ancestor_symlinks(&self, path: &Path) -> Result<(), String> {
        self.inner.check_no_ancestor_symlinks(path)
    }

    fn inspect_nofollow(&self, path: &Path) -> Result<grdr_ports::RegularEntryKind, String> {
        if self.links.contains_key(&clean_str(path)) {
            return Err(format!("symlink refused: {}", path.display()));
        }
        self.inner.inspect_nofollow(path)
    }

    fn ensure_dir_nofollow(&self, path: &Path, private_owner_only: bool) -> Result<(), String> {
        self.inner.ensure_dir_nofollow(path, private_owner_only)
    }

    fn atomic_write_nofollow(
        &self,
        path: &Path,
        bytes: &[u8],
        private_owner_only: bool,
    ) -> Result<(), String> {
        self.inner
            .atomic_write_nofollow(path, bytes, private_owner_only)
    }

    fn remove_regular_file_nofollow(&self, path: &Path) -> Result<(), String> {
        self.inner.remove_regular_file_nofollow(path)
    }
}

#[test]
fn symlinked_skill_port_double_records_target_and_refuses_loop() -> TestResult {
    let box_dir = Sandbox::new("symlink-port")?;
    let home = box_dir.mkdir("home")?;
    let external = box_dir.mkdir("external-skill")?;
    box_dir.write("external-skill/SKILL.md", "Linked skill.\n")?;
    let skills_root = box_dir.mkdir("home/.claude/skills")?;
    let link = box_dir.mkdir("home/.claude/skills/linked-tool")?;
    let loop_link = box_dir.mkdir("home/.claude/skills/loop-back")?;
    let external_canon = fs::canonicalize(&external)?;
    let skills_canon = fs::canonicalize(&skills_root)?;
    let mut links = BTreeMap::new();
    links.insert(clean_str(&link), external_canon.clone());
    links.insert(clean_str(&loop_link), skills_canon);
    let mock_fs = SymlinkMockFs {
        inner: OsLocalFs,
        links,
    };

    let mut warnings = Vec::new();
    let entries = scan_artifacts_for_roots(
        "dev-host",
        Some(&home),
        None,
        Timestamp::now(),
        &mock_fs,
        &mut Vec::new(),
        &mut warnings,
    );
    let skill = find_by_name(&entries, ArtifactKind::Skill, "linked-tool")
        .ok_or("missing symlinked skill via port double")?;
    let expected_target = clean_str(&external_canon);
    ensure(
        skill.link_target.as_deref() == Some(expected_target.as_str()),
        format!(
            "expected link_target `{expected_target}`, got `{:?}`",
            skill.link_target
        ),
    )?;
    ensure(
        skill.path == clean_str(&link),
        format!(
            "expected link path `{}`, got `{}`",
            clean_str(&link),
            skill.path
        ),
    )?;
    ensure(
        find_by_name(&entries, ArtifactKind::Skill, "loop-back").is_none(),
        "symlink loop must be refused",
    )?;
    ensure(
        warnings.iter().any(|w| w.contains("symlink loop")),
        format!("expected symlink loop warning, got {warnings:?}"),
    )
}
