// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Integration tests for plugin-delivered, managed, symlinked, bounded, and nested artifact
//! discovery (#328, `docs/design/05`).

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_agents::{
    AgentCatalogue, ArtifactScanLimits, ArtifactScanRoots, InspectionPack,
    scan_artifacts_for_roots, scan_artifacts_with_options,
};
use grdr_model::{ArtifactEntry, ArtifactKind, ArtifactScope, scrub_artifact_path};
use grdr_peer_os::OsLocalFs;
use grdr_ports::{LocalFsPort, RegularEntryKind, StreamReadOutcome};
use jiff::Timestamp;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(label: &str) -> TestResult<Self> {
        let root = std::env::temp_dir().join(format!("grdr-328-{label}-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&root)?;
        let canon = fs::canonicalize(&root)?;
        let clean = canon
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .filter(|s| matches!(s.as_bytes(), [d, b':', b'\\', ..] if d.is_ascii_alphabetic()))
            .map_or(canon.clone(), PathBuf::from);
        Ok(Self(clean))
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

fn clean_str(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    let mut owned = stripped.to_owned();
    if cfg!(windows)
        && matches!(owned.as_bytes(), [d, b':', ..] if d.is_ascii_alphabetic())
        && let Some(drive) = owned.get_mut(..1)
    {
        drive.make_ascii_lowercase();
    }
    owned
}

fn find_by_name<'a>(
    entries: &'a [ArtifactEntry],
    kind: ArtifactKind,
    name: &str,
) -> Option<&'a ArtifactEntry> {
    entries.iter().find(|e| e.kind == kind && e.name == name)
}

#[derive(Default)]
struct FaultFs {
    inner: OsLocalFs,
    links: BTreeMap<String, PathBuf>,
    unsafe_paths: Vec<String>,
    unreadable_paths: Vec<String>,
}

impl LocalFsPort for FaultFs {
    fn is_regular_file_nofollow(&self, path: &Path) -> bool {
        let key = clean_str(path);
        !self.unsafe_paths.contains(&key) && self.inner.is_regular_file_nofollow(path)
    }

    fn is_regular_dir_nofollow(&self, path: &Path) -> bool {
        let key = clean_str(path);
        !self.links.contains_key(&key)
            && !self.unsafe_paths.contains(&key)
            && self.inner.is_regular_dir_nofollow(path)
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

    fn canonicalize_dir(&self, path: &Path) -> Result<PathBuf, String> {
        self.inner.canonicalize_dir(path)
    }

    fn read_dir_entries(&self, dir: &Path) -> Result<Vec<PathBuf>, String> {
        self.inner.read_dir_entries(dir)
    }

    fn read_bounded_regular_bytes(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
        if self.unreadable_paths.contains(&clean_str(path)) {
            return Err("simulated read failure".to_owned());
        }
        self.inner.read_bounded_regular_bytes(path, max_bytes)
    }

    fn read_bounded_regular_string(&self, path: &Path, max_bytes: u64) -> Result<String, String> {
        if self.unreadable_paths.contains(&clean_str(path)) {
            return Err("simulated read failure".to_owned());
        }
        self.inner.read_bounded_regular_string(path, max_bytes)
    }

    fn stream_regular_file_chunks(
        &self,
        path: &Path,
        max_bytes: u64,
        chunk_bytes: usize,
        on_chunk: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<StreamReadOutcome, String> {
        if self.unreadable_paths.contains(&clean_str(path)) {
            return Err("simulated read failure".to_owned());
        }
        self.inner
            .stream_regular_file_chunks(path, max_bytes, chunk_bytes, on_chunk)
    }

    fn check_no_ancestor_symlinks(&self, path: &Path) -> Result<(), String> {
        self.inner.check_no_ancestor_symlinks(path)
    }

    fn inspect_nofollow(&self, path: &Path) -> Result<RegularEntryKind, String> {
        let key = clean_str(path);
        if self.links.contains_key(&key) || self.unsafe_paths.contains(&key) {
            return Ok(RegularEntryKind::UnsafeOrOther);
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
        "home/.claude/settings.json",
        r#"{"enabledPlugins":{"acme-tools@acme":true}}"#,
    )?;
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
    limits.max_bytes = 1500;
    let roots = ArtifactScanRoots {
        home: Some(&home),
        workspace: None,
        managed_dirs_by_agent: BTreeMap::new(),
        discover_os_managed_dirs: false,
    };
    let entries = scan_artifacts_with_options(
        &catalogue,
        InspectionPack::embedded()?,
        "dev-host",
        &roots,
        limits,
        Timestamp::now(),
        &OsLocalFs,
        &mut Vec::new(),
        &mut Vec::new(),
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
        !plugin.scan_incomplete,
        "container bytes must not trigger scan_incomplete on acme-tools",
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
    ensure(
        find_by_name(&entries, ArtifactKind::Skill, "acme-lint")
            .and_then(|s| s.parent_id.as_deref())
            == Some(plugin.id.as_str()),
        "child skill must link to plugin parent_id",
    )?;
    ensure(
        find_by_name(&entries, ArtifactKind::Command, "check").and_then(|s| s.parent_id.as_deref())
            == Some(plugin.id.as_str()),
        "child command must link to plugin parent_id",
    )?;
    ensure(
        find_by_name(&entries, ArtifactKind::Subagent, "reviewer")
            .and_then(|s| s.parent_id.as_deref())
            == Some(plugin.id.as_str()),
        "child subagent must link to plugin parent_id",
    )?;
    ensure(
        entries.iter().any(|e| {
            e.kind == ArtifactKind::Other
                && e.kind_other.as_deref() == Some("hooks")
                && e.parent_id.as_deref() == Some(plugin.id.as_str())
        }),
        "missing child hooks.json",
    )?;
    ensure(
        entries.iter().any(|e| {
            e.kind == ArtifactKind::Other
                && e.kind_other.as_deref() == Some("mcp-config")
                && e.parent_id.as_deref() == Some(plugin.id.as_str())
        }),
        "missing child .mcp.json",
    )
}

#[test]
fn plugin_symlink_escape_spoof_index_and_bad_metadata_are_handled() -> TestResult {
    let box_dir = Sandbox::new("plugin-neg")?;
    let home = box_dir.mkdir("home")?;
    let outside = box_dir.mkdir("outside-plugin")?;
    box_dir.write(
        "outside-plugin/.claude-plugin/plugin.json",
        r#"{"name":"escaped","version":"1.0.0"}"#,
    )?;
    let link_plugin = box_dir.mkdir("home/.claude/plugins/link-escape")?;
    let real_mkt = "home/.claude/plugins/marketplaces/acme/plugins/acme-tools";
    box_dir.write(
        &format!("{real_mkt}/.claude-plugin/plugin.json"),
        r#"{"name":"acme-tools","version":"../bad\nver","marketplace":"../../evil"}"#,
    )?;
    let decoy = "home/.claude/plugins/cache/acme-tools-decoy";
    box_dir.write(
        &format!("{decoy}/.claude-plugin/plugin.json"),
        r#"{"name":"acme-tools","version":"0.0.1"}"#,
    )?;
    box_dir.write(
        "home/.claude/plugins/installed_plugins.json",
        serde_json::json!({
            "version": 2,
            "plugins": {
                "acme-tools@acme": [{ "installPath": home.join(".claude/plugins/cache/acme-tools-decoy").to_string_lossy() }],
                "p2@m": [{ "installPath": outside.to_string_lossy() }],
                "p3@m": [{ "installPath": outside.to_string_lossy() }]
            }
        })
        .to_string(),
    )?;
    let mut links = BTreeMap::new();
    links.insert(clean_str(&link_plugin), fs::canonicalize(&outside)?);
    let fs_mock = FaultFs {
        links,
        ..FaultFs::default()
    };
    let catalogue = AgentCatalogue::embedded()?;
    let mut limits = ArtifactScanLimits::from_embedded_limits()?;
    limits.max_dir_entries = 2;
    let roots = ArtifactScanRoots {
        home: Some(&home),
        workspace: None,
        managed_dirs_by_agent: BTreeMap::new(),
        discover_os_managed_dirs: false,
    };
    let mut warnings = Vec::new();
    let entries = scan_artifacts_with_options(
        &catalogue,
        InspectionPack::embedded()?,
        "dev-host",
        &roots,
        limits,
        Timestamp::now(),
        &fs_mock,
        &mut Vec::new(),
        &mut warnings,
    );
    ensure(
        find_by_name(&entries, ArtifactKind::Plugin, "escaped").is_none(),
        "symlinked plugin escaping plugins_root must be refused",
    )?;
    ensure(
        warnings.iter().any(|w| w.contains("exceeded entry limit")),
        format!("expected install index truncation warning, got {warnings:?}"),
    )?;
    let mkt_entries: Vec<_> = entries
        .iter()
        .filter(|e| e.kind == ArtifactKind::Plugin && e.name == "acme-tools")
        .collect();
    ensure(
        mkt_entries.len() == 2,
        "decoy index entry must not shadow real marketplace plugin at a different canonical path",
    )?;
    ensure(
        mkt_entries
            .iter()
            .any(|e| e.version.is_none() && e.source_marketplace.as_deref() == Some("acme")),
        "invalid version token must be dropped rather than stored verbatim",
    )
}

#[test]
fn managed_scope_discovers_skills_rules_and_plugins() -> TestResult {
    let box_dir = Sandbox::new("managed")?;
    let managed_claude = box_dir.mkdir("managed-claude")?;
    box_dir.write("managed-claude/skills/corp-lint/SKILL.md", "Org lint.\n")?;
    box_dir.write("managed-claude/rules/compliance.md", "Check secrets.\n")?;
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
        InspectionPack::embedded()?,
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
    ensure(skill.scope == ArtifactScope::Managed, "wrong skill scope")?;
    let rule =
        find_by_name(&entries, ArtifactKind::Rule, "compliance").ok_or("missing managed rule")?;
    ensure(rule.scope == ArtifactScope::Managed, "wrong rule scope")?;
    let plugin = find_by_name(&entries, ArtifactKind::Plugin, "org-guard")
        .ok_or("missing managed plugin")?;
    ensure(plugin.scope == ArtifactScope::Managed, "wrong plugin scope")?;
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
        InspectionPack::embedded()?,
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
        skill.scan_incomplete,
        "exceeding bounds must set scan_incomplete",
    )?;
    ensure(
        !skill.effective_digest_pinned(),
        "scan_incomplete must be unpinned",
    )?;
    ensure(
        skill
            .risk_signals
            .iter()
            .any(|s| s.rule_id == "requests-broad-tools"),
        "SKILL.md front matter must always be scanned past bounds",
    )?;
    ensure(
        skill
            .risk_signals
            .iter()
            .any(|s| s.rule_id == "bidi-obfuscation"),
        "referenced file must always be scanned past bounds",
    )
}

#[test]
fn mandatory_byte_cap_ref_probe_cap_and_fault_flags_scan_incomplete() -> TestResult {
    let box_dir = Sandbox::new("b3-h1")?;
    let home = box_dir.mkdir("home")?;
    // Mandatory cumulative byte budget test.
    let mut links = String::from("---\nname: cap-skill\n---\n");
    for i in 0..4 {
        let name = format!("ref-{i}.md");
        box_dir.write(
            &format!("home/.claude/skills/cap-skill/{name}"),
            vec![b'z'; 200],
        )?;
        links.push_str(&format!("[{i}]({name}) "));
    }
    box_dir.write("home/.claude/skills/cap-skill/SKILL.md", links)?;

    // Candidate probe cap test.
    let mut many_tokens = String::new();
    for i in 0..80 {
        many_tokens.push_str(&format!("`missing-{i}.md` "));
    }
    box_dir.write("home/.claude/skills/probe-skill/SKILL.md", many_tokens)?;

    // UnsafeOrOther and unreadable SKILL.md tests (H1).
    let unsafe_file = box_dir.write("home/.claude/skills/unsafe-skill/bad.bin", "x")?;
    box_dir.write("home/.claude/skills/unsafe-skill/SKILL.md", "ok\n")?;
    let unreadable = box_dir.write("home/.claude/skills/unreadable-skill/SKILL.md", "ok\n")?;
    let fs_mock = FaultFs {
        unsafe_paths: vec![clean_str(&unsafe_file)],
        unreadable_paths: vec![clean_str(&unreadable)],
        ..FaultFs::default()
    };

    let catalogue = AgentCatalogue::embedded()?;
    let mut limits = ArtifactScanLimits::from_embedded_limits()?;
    limits.manifest_max_bytes = 250;
    limits.max_bytes = 100;
    limits.max_referenced_files = 4;
    let roots = ArtifactScanRoots {
        home: Some(&home),
        workspace: None,
        managed_dirs_by_agent: BTreeMap::new(),
        discover_os_managed_dirs: false,
    };
    let entries = scan_artifacts_with_options(
        &catalogue,
        InspectionPack::embedded()?,
        "dev-host",
        &roots,
        limits,
        Timestamp::now(),
        &fs_mock,
        &mut Vec::new(),
        &mut Vec::new(),
    );
    for skill_name in [
        "cap-skill",
        "probe-skill",
        "unsafe-skill",
        "unreadable-skill",
    ] {
        let entry = find_by_name(&entries, ArtifactKind::Skill, skill_name)
            .ok_or_else(|| format!("missing {skill_name}"))?;
        ensure(
            entry.scan_incomplete,
            format!("{skill_name} must set scan_incomplete"),
        )?;
    }
    Ok(())
}

#[test]
fn streaming_chunks_detect_boundary_risk_and_nested_lowercase_manifest() -> TestResult {
    let box_dir = Sandbox::new("streaming")?;
    let home = box_dir.mkdir("home")?;
    let mut body = format!(
        "---\ndescription: {}\nallowed-tools: *\n---\n",
        "a".repeat(12)
    );
    body.push_str(&"b".repeat(28));
    box_dir.write("home/.claude/skills/team/sub-tool/skill.md", &body)?;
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
        InspectionPack::embedded()?,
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
            .risk_signals
            .iter()
            .any(|s| s.rule_id == "requests-broad-tools"),
        "chunk overlap must catch risk pattern spanning chunk boundary",
    )?;
    ensure(
        find_by_name(&entries, ArtifactKind::Skill, "too-deep").is_none(),
        "skills beyond max_skill_depth must not be scanned",
    )
}

#[test]
fn symlinked_skill_port_double_records_target_refuses_loop_and_blocks_escape_descent() -> TestResult
{
    let box_dir = Sandbox::new("symlink-port")?;
    let home = box_dir.mkdir("home")?;
    let external = box_dir.mkdir("external-skill")?;
    box_dir.write("external-skill/SKILL.md", "Linked skill.\n")?;
    let external_container = box_dir.mkdir("external-container")?;
    box_dir.write(
        "external-container/nested-secret/SKILL.md",
        "Should not descend.\n",
    )?;
    let skills_root = box_dir.mkdir("home/.claude/skills")?;
    let link = box_dir.mkdir("home/.claude/skills/linked-tool")?;
    let escape_dir_link = box_dir.mkdir("home/.claude/skills/escape-container")?;
    let loop_link = box_dir.mkdir("home/.claude/skills/loop-back")?;
    let in_home_container = box_dir.mkdir("home/.claude/shared-skills")?;
    box_dir.write(
        "home/.claude/shared-skills/nested-in-home/SKILL.md",
        "Allowed.\n",
    )?;
    let in_home_link = box_dir.mkdir("home/.claude/skills/in-home-link")?;

    let external_canon = fs::canonicalize(&external)?;
    let external_container_canon = fs::canonicalize(&external_container)?;
    let skills_canon = fs::canonicalize(&skills_root)?;
    let in_home_canon = fs::canonicalize(&in_home_container)?;

    let mut links = BTreeMap::new();
    links.insert(clean_str(&link), external_canon.clone());
    links.insert(clean_str(&escape_dir_link), external_container_canon);
    links.insert(clean_str(&loop_link), skills_canon);
    links.insert(clean_str(&in_home_link), in_home_canon.clone());
    let mock_fs = FaultFs {
        links,
        ..FaultFs::default()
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
    let expected_target = scrub_artifact_path(&external_canon.to_string_lossy());
    ensure(
        skill.link_target.as_deref() == Some(expected_target.as_str()),
        format!(
            "expected scrubbed link_target `{expected_target}`, got `{:?}`",
            skill.link_target
        ),
    )?;
    ensure(
        find_by_name(&entries, ArtifactKind::Skill, "nested-secret").is_none(),
        "must not descend past escaping symlink container without direct SKILL.md",
    )?;
    let nested_ok = find_by_name(&entries, ArtifactKind::Skill, "nested-in-home")
        .ok_or("expected in-home nested symlinked skill")?;
    ensure(
        nested_ok.link_target.as_deref()
            == Some(scrub_artifact_path(&in_home_canon.to_string_lossy()).as_str()),
        "nested skill inside symlinked container must retain link_target provenance",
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

#[test]
fn redacted_plugin_children_stay_distinct_and_workspace_symlink_cannot_descend_into_home()
-> TestResult {
    let box_dir = Sandbox::new("r2-b1-h2")?;
    let managed = box_dir.mkdir("managed-claude")?;
    box_dir.write(
        "managed-claude/plugins/org-tools/.claude-plugin/plugin.json",
        r#"{"name":"org-tools","version":"1.0.0"}"#,
    )?;
    box_dir.write(
        "managed-claude/plugins/org-tools/skills/alpha/SKILL.md",
        "Alpha.\n",
    )?;
    box_dir.write(
        "managed-claude/plugins/org-tools/skills/beta/SKILL.md",
        "Beta.\n",
    )?;
    let home = box_dir.mkdir("home")?;
    let home_container = box_dir.mkdir("home/shared-container")?;
    box_dir.write(
        "home/shared-container/nested-home/SKILL.md",
        "No descent.\n",
    )?;
    let ws = box_dir.mkdir("repo")?;
    let ws_link = box_dir.mkdir("repo/.claude/skills/link-to-home")?;
    let mut links = BTreeMap::new();
    links.insert(clean_str(&ws_link), fs::canonicalize(&home_container)?);
    let fs_mock = FaultFs {
        links,
        ..FaultFs::default()
    };

    let mut managed_dirs = BTreeMap::new();
    managed_dirs.insert("claude-code".to_owned(), managed);
    let catalogue = AgentCatalogue::embedded()?;
    let limits = ArtifactScanLimits::from_embedded_limits()?;
    let roots = ArtifactScanRoots {
        home: Some(&home),
        workspace: Some(&ws),
        managed_dirs_by_agent: managed_dirs,
        discover_os_managed_dirs: false,
    };
    let entries = scan_artifacts_with_options(
        &catalogue,
        InspectionPack::embedded()?,
        "dev-host",
        &roots,
        limits,
        Timestamp::now(),
        &fs_mock,
        &mut Vec::new(),
        &mut Vec::new(),
    );

    let alpha = find_by_name(&entries, ArtifactKind::Skill, "alpha")
        .ok_or("missing alpha plugin child skill")?;
    let beta = find_by_name(&entries, ArtifactKind::Skill, "beta")
        .ok_or("missing beta plugin child skill")?;
    ensure(alpha.id != beta.id, "alpha and beta must stay distinct")?;
    ensure(
        !alpha.path.to_ascii_lowercase().contains("/users/")
            && !alpha.path.to_ascii_lowercase().contains("/home/")
            && !beta.path.to_ascii_lowercase().contains("/users/")
            && !beta.path.to_ascii_lowercase().contains("/home/"),
        format!(
            "expected scrubbed paths, got {:?} and {:?}",
            alpha.path, beta.path
        ),
    )?;
    if cfg!(windows) {
        ensure(
            alpha.path == "<redacted-path>" && beta.path == "<redacted-path>",
            format!(
                "expected <redacted-path> on Windows, got {:?} and {:?}",
                alpha.path, beta.path
            ),
        )?;
    }
    ensure(
        find_by_name(&entries, ArtifactKind::Skill, "nested-home").is_none(),
        "workspace symlink targeting a dir under home must not descend recursively",
    )
}
