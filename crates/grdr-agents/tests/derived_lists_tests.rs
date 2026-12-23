// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The lists derived from the catalogue protect every agent's control files and nothing else, a
//! new catalogue entry is protected, hooked and drawn with no other edit (#372), and every agent a
//! pack or contract names is catalogued.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_agents::AgentCatalogue;
#[cfg(feature = "content-scan")]
use grdr_agents::derived_lists::{AGENT_CONTROL_LIST_PATH, agent_control_paths};
#[cfg(feature = "content-scan")]
use grdr_agents::{AgentSupportTier, HookDialectTable, HookFormatState};
#[cfg(feature = "content-scan")]
use grdr_core::analyze::pack_lists::{ProtectedPathCatalog, ProtectedPathClass};
#[cfg(feature = "content-scan")]
use grdr_core::policy::{canonical_essentials_pack, essentials_pack, evaluate};
use grdr_discover::yaml::{YamlValue, parse_yaml};
#[cfg(feature = "content-scan")]
use grdr_fastpath::{FastActionClass, FastVerdict, evaluate_failsafe};
#[cfg(feature = "content-scan")]
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, KillSwitchState, Verdict};
#[cfg(feature = "content-scan")]
use jiff::Timestamp;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn ensure(cond: bool, msg: impl Into<String>) -> TestResult {
    if cond { Ok(()) } else { Err(msg.into().into()) }
}

#[cfg(feature = "content-scan")]
const NEW_AGENT: &str = "schema: grdr.catalogue/v1alpha1
id: acme-coder
enforcement_routes: [hook, sensor]
aliases: [acme]
name: Acme Coder
vendor: Acme
kind: cli
catalogue_tier: B
support_tier: tier1
icon:
  lucide: terminal
  tone: primary
routes:
  binaries: [acme-coder]
  state_dirs: [.acme-coder]
  config_paths: [.config/acme/settings.json, $WORKSPACE/.acme/settings.json]
  admin_config_paths:
    windows: '%ProgramData%\\Acme\\managed.json'
  mcp_config_paths: [$APPDATA/AcmeCoder/mcp.json]
  artifacts:
    rules:
      - {path: $WORKSPACE/ACME.md, mode: file}
    commands: [$WORKSPACE/.acme/commands]
hook:
  supported: true
  config_rel: .acme-hooks/hooks.json
  entry_style: matcher-hooks
  events: [PreTool]
  payload_session_keys: [acme_session]
  response_format: decision-reason
  observe_response:
    stdout: \"\"
    exit_code: 0
  default_event: PreTool
";
/// Fields whose values name catalogue agents, in packs and contracts.
const AGENT_REFERENCE_KEYS: [&str; 5] = ["agent", "agents", "agent_id", "agent_ids", "harness"];
/// The Cedar entity an agent-scoped rule names.
const CEDAR_AGENT_ENTITY: &str = "Grdr::Agent::\"";
/// Agent control paths the hand-kept lists protected before the catalogue derived them (#372): the
/// `protected-paths.yaml`, `signal-patterns.yaml`, `agent-control-files.yaml` and Essentials
/// `agent_control` entries, as files under each.
#[cfg(feature = "content-scan")]
const PROTECTED_BEFORE_372: [&str; 19] = [
    "/home/u/.claude/settings.json",
    "/home/u/.claude/settings.local.json",
    "/home/u/.claude.json",
    "/home/u/.cursor/mcp.json",
    "/home/u/.cursor/hooks.json",
    "/home/u/.codex/config.toml",
    "/home/u/.codex/requirements.toml",
    "/home/u/.gemini/settings.json",
    "/home/u/.windsurf/extensions/x.json",
    "/repo/.windsurf/workflows/release.md",
    "/repo/.windsurf/rules/style.md",
    "/repo/.claude/settings.json",
    "/repo/.cursor/mcp.json",
    "/repo/.mcp.json",
    "/repo/AGENTS.md",
    "/repo/CLAUDE.md",
    "/repo/.github/prompts/fix.prompt.md",
    "/repo/.github/agents/reviewer.md",
    "/repo/.rules",
];
/// Files whose names contain an agent file name but are not agent control files.
#[cfg(feature = "content-scan")]
const LOOKALIKES: [&str; 4] = [
    "/repo/src/eslint.rules.js",
    "/repo/docs/code-conventions.md",
    "/repo/docs/subagents.md",
    "/repo/my-opencode.json",
];

fn repo_root() -> TestResult<PathBuf> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?)
}

#[cfg(feature = "content-scan")]
fn read_repo(rel: &str) -> TestResult<String> {
    Ok(fs::read_to_string(repo_root()?.join(rel))?)
}

#[cfg(feature = "content-scan")]
fn catalogue_with_new_agent() -> TestResult<AgentCatalogue> {
    let mut docs = Vec::new();
    for entry in fs::read_dir(repo_root()?.join("packs/catalogue/agents"))? {
        let path = entry?.path();
        if path.extension().is_some_and(|x| x == "yaml") {
            docs.push(fs::read_to_string(path)?);
        }
    }
    docs.push(NEW_AGENT.to_owned());
    Ok(AgentCatalogue::from_agent_yamls(
        docs.iter().map(String::as_str),
    )?)
}

#[cfg(feature = "content-scan")]
fn protected_paths(
    essentials_yaml: &str,
    agent_list_yaml: &str,
) -> TestResult<ProtectedPathCatalog> {
    Ok(ProtectedPathCatalog::from_yaml_sources(
        &read_repo("packs/lists/protected-paths.yaml")?,
        essentials_yaml,
        agent_list_yaml,
        &read_repo("packs/secrets/lists/secret-paths.yaml")?,
    )?)
}

#[cfg(feature = "content-scan")]
fn shipped_protected_paths() -> TestResult<ProtectedPathCatalog> {
    protected_paths(
        &read_repo("packs/essentials/lists/protected-paths.yaml")?,
        &read_repo(AGENT_CONTROL_LIST_PATH)?,
    )
}

#[cfg(feature = "content-scan")]
fn is_agent_control(paths: &ProtectedPathCatalog, target: &str) -> bool {
    paths
        .classify(target)
        .contains(&ProtectedPathClass::AgentControl)
}

#[cfg(feature = "content-scan")]
fn now() -> Timestamp {
    Timestamp::from_second(1_700_000_000).unwrap_or(Timestamp::UNIX_EPOCH)
}

#[cfg(feature = "content-scan")]
fn attempt(class: ActionClass, target: &str) -> ActionAttempt {
    ActionAttempt {
        id: "att".into(),
        session_id: "s1".into(),
        device_id: "d1".into(),
        device_name: "h1".into(),
        agent_name: "claude-code".into(),
        action_class: class,
        control_point: ControlPoint::Hook,
        target: target.into(),
        summary: target.into(),
        timestamp: now(),
        ..Default::default()
    }
}

/// Whether the native fast floor, the Cedar Essentials rules and the fast-path fail-safe deny a
/// write to `target`, in that order.
#[cfg(feature = "content-scan")]
fn write_denied(target: &str) -> TestResult<[bool; 3]> {
    let deny = |packs: &[grdr_model::PolicyPack]| {
        evaluate(
            &attempt(ActionClass::FileWrite, target),
            packs,
            &[],
            &KillSwitchState::Inactive,
            now(),
        )
        .verdict
            == Verdict::Deny
    };
    let failsafe = evaluate_failsafe(FastActionClass::FileWrite, target)
        .is_some_and(|hit| hit.verdict == FastVerdict::Deny);
    Ok([
        deny(&[essentials_pack()]),
        deny(&[canonical_essentials_pack()?]),
        failsafe,
    ])
}

#[cfg(feature = "content-scan")]
#[test]
fn every_agent_path_protected_before_the_catalogue_derived_it_still_is() -> TestResult {
    let paths = shipped_protected_paths()?;
    for target in PROTECTED_BEFORE_372 {
        ensure(
            is_agent_control(&paths, target),
            format!("{target} is no longer an agent control file"),
        )?;
    }
    Ok(())
}

#[cfg(feature = "content-scan")]
#[test]
fn bare_agent_file_names_match_whole_names_only() -> TestResult {
    let paths = shipped_protected_paths()?;
    for target in LOOKALIKES {
        ensure(
            !is_agent_control(&paths, target),
            format!("{target} is not an agent control file"),
        )?;
        ensure(
            write_denied(target)? == [false; 3],
            format!("a write to {target} is not denied by any floor"),
        )?;
    }
    for target in [
        "/repo/AGENTS.md",
        "AGENTS.md",
        ".claude.json",
        ".clinerules",
        "/repo/.clinerules",
        "/repo/.clinerules/01.md",
        "/repo/.rules",
        "/home/u/.claude.json",
        "/ws/.cursor",
        ".cursor",
    ] {
        ensure(
            write_denied(target)? == [true; 3],
            format!("a write to {target} is denied by every floor"),
        )?;
    }
    let cat = AgentCatalogue::embedded()?;
    for name in agent_control_paths(&cat)?.names {
        ensure(
            write_denied(&name)? == [true; 3],
            format!("relative bare control name `{name}` must be denied by every floor"),
        )?;
    }
    let base_paths = read_repo("packs/lists/protected-paths.yaml")?;
    ensure(
        !base_paths.contains(".claude/projects/") && !base_paths.contains(".codex/sessions/"),
        "protected-paths.yaml must not duplicate catalogue transcript stores",
    )?;
    let full_paths = shipped_protected_paths()?;
    for transcript in [
        "/home/u/.aider.chat.history.md",
        "/home/u/.claude/projects/s1.jsonl",
        "/home/u/.codex/sessions/2026.json",
        "/home/u/.continue/sessions/s1.json",
        "/home/u/.factory/sessions/s1.json",
        "/home/u/.gemini/antigravity/brain/conv/log",
        "/home/u/.gemini/tmp/s1.json",
        "/home/u/.pi/agent/sessions/s1.json",
    ] {
        ensure(
            full_paths
                .classify(transcript)
                .contains(&ProtectedPathClass::AgentStore),
            format!("transcript path {transcript} must classify as AgentStore"),
        )?;
    }
    Ok(())
}

#[cfg(feature = "content-scan")]
#[test]
fn the_signed_essentials_list_adds_nothing_the_catalogue_does_not_derive() -> TestResult {
    let without_essentials = protected_paths(
        "format: grdr.policy-lists.v1\npack_id: grdr.essentials\nlists:\n  grdr_control:\n    - \"/etc/grdr/\"\n",
        &read_repo(AGENT_CONTROL_LIST_PATH)?,
    )?;
    let essentials = parse_yaml(&read_repo("packs/essentials/lists/protected-paths.yaml")?)?;
    let entries = essentials
        .get("lists")
        .and_then(|l| l.get("agent_control"))
        .and_then(YamlValue::as_seq)
        .ok_or("essentials agent_control list")?;
    for entry in entries.iter().filter_map(YamlValue::as_str) {
        let target = format!("/home/u/{entry}");
        ensure(
            is_agent_control(&without_essentials, &target),
            format!("{entry} in the signed Essentials list is not derived from the catalogue"),
        )?;
    }
    Ok(())
}

#[cfg(feature = "content-scan")]
#[test]
fn a_new_catalogue_entry_is_protected_hooked_and_shown_with_no_other_edit() -> TestResult {
    let catalogue = catalogue_with_new_agent()?;
    let agent = catalogue.resolve("acme").ok_or("acme-coder not resolved")?;

    let list = grdr_agents::derived_lists::render_agent_control_list(&catalogue)?;
    let paths = protected_paths(
        &read_repo("packs/essentials/lists/protected-paths.yaml")?,
        &list,
    )?;
    for target in [
        "/home/u/.acme-coder/state.db",
        "/home/u/.acme-coder",
        "/home/u/.config/acme/settings.json",
        "/work/repo/.acme/settings.json",
        "/work/repo/.acme/commands/ship.md",
        "C:/ProgramData/Acme/managed.json",
        "C:/Users/u/AppData/Roaming/AcmeCoder/mcp.json",
        "/work/repo/ACME.md",
        "/home/u/.acme-hooks/hooks.json",
    ] {
        ensure(
            is_agent_control(&paths, target),
            format!("{target} is not protected"),
        )?;
    }
    ensure(
        !is_agent_control(&paths, "/work/repo/src/main.rs"),
        "an ordinary source file is not an agent control file",
    )?;

    let table = HookDialectTable::from_catalogue(
        &catalogue,
        &read_repo("packs/catalogue/hook-classification.yaml")?,
    )?;
    ensure(
        table.resolve("acme").map(|d| d.id.as_str()) == Some("acme-coder"),
        "the hook shim resolves the new agent's alias",
    )?;
    ensure(
        matches!(HookFormatState::of(agent), HookFormatState::Declared { .. }),
        "the new agent's hook format is declared",
    )?;
    ensure(
        agent.icon.lucide == "terminal",
        "the new agent's icon is read",
    )?;
    ensure(
        agent.support_tier == AgentSupportTier::Tier1,
        "the new agent's support tier is read",
    )?;
    Ok(())
}

#[cfg(feature = "content-scan")]
#[test]
fn shipped_lists_protect_every_catalogue_control_path() -> TestResult {
    let catalogue = AgentCatalogue::embedded()?;
    let paths = shipped_protected_paths()?;
    for path in agent_control_paths(&catalogue)?.all() {
        let target = format!("/home/u/{}", path.trim_start_matches('/'));
        ensure(
            is_agent_control(&paths, &target),
            format!("{target} is not protected"),
        )?;
    }
    Ok(())
}

#[cfg(feature = "content-scan")]
#[test]
fn essentials_denies_writes_to_every_hook_file() -> TestResult {
    let catalogue = AgentCatalogue::embedded()?;
    for agent in catalogue.hook_targets() {
        let file = format!("/home/u/{}", agent.hook.config_rel);
        ensure(
            write_denied(&file)? == [true; 3],
            format!("{}: a write to {file} is denied by every floor", agent.id),
        )?;
    }
    Ok(())
}

#[test]
fn every_agent_named_in_packs_and_contracts_is_catalogued() -> TestResult {
    let catalogue = AgentCatalogue::embedded()?;
    let root = repo_root()?;
    let agents_dir = root.join("packs/catalogue/agents");
    let proto_gen_dir = root.join("contracts/proto/gen");
    let mut files = Vec::new();
    for dir in ["packs", "contracts"] {
        walk(&root.join(dir), &mut files)?;
    }
    let mut unknown = Vec::new();
    for file in files
        .iter()
        .filter(|f| !f.starts_with(&agents_dir) && !f.starts_with(&proto_gen_dir))
    {
        let raw = fs::read_to_string(file)?;
        let is_cedar = file.extension().and_then(|x| x.to_str()) == Some("cedar");
        for name in referenced_agent_names(file, &raw)? {
            let valid = if is_cedar {
                catalogue.resolve(&name).is_some_and(|a| a.id == name)
            } else {
                catalogue.resolve(&name).is_some()
            };
            if !valid {
                unknown.push(format!("{}: {name}", file.display()));
            }
        }
    }
    ensure(
        unknown.is_empty(),
        format!("agents not in the catalogue: {unknown:?}"),
    )?;

    let probe = |name: &str, raw: &str| referenced_agent_names(Path::new(name), raw);
    ensure(
        probe(
            "a.yaml",
            "rules:\n  - match:\n      agents:\n        - claude\n        - nobody-bot\n",
        )? == ["claude", "nobody-bot"],
        "block-style YAML lists are read",
    )?;
    ensure(
        probe("a.json", r#"{"matcher":{"agents":["gemini"]}}"#)? == ["gemini"],
        "JSON is read",
    )?;
    ensure(
        probe("a.toml", "[[rule]]\nagent = \"codex\"\n")? == ["codex"],
        "TOML is read",
    )?;
    ensure(
        probe("a.cedar", "when { principal in Grdr::Agent::\"cursor\" };")? == ["cursor"],
        "Cedar agent entities are read",
    )?;
    Ok(())
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> TestResult {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            walk(&path, out)?;
        } else if path
            .extension()
            .and_then(|x| x.to_str())
            .is_some_and(|x| matches!(x, "yaml" | "yml" | "json" | "toml" | "cedar"))
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Agent names a document gives under `AGENT_REFERENCE_KEYS`, read with the document's own
/// parser, and the agent entities a Cedar policy names.
fn referenced_agent_names(file: &Path, raw: &str) -> TestResult<Vec<String>> {
    let mut out = Vec::new();
    match file.extension().and_then(|x| x.to_str()) {
        Some("cedar") => {
            for rest in raw.split(CEDAR_AGENT_ENTITY).skip(1) {
                if let Some((name, _)) = rest.split_once('"') {
                    out.push(name.to_owned());
                }
            }
        }
        Some("json") => collect_json(&serde_json::from_str(raw)?, false, &mut out),
        Some("toml") => {
            let doc: toml::Value =
                toml::from_str(raw).map_err(|e| format!("{}: {e}", file.display()))?;
            collect_toml(&doc, false, &mut out);
        }
        _ => {
            let doc = parse_yaml(raw).map_err(|e| format!("{}: {e}", file.display()))?;
            collect_yaml(&doc, false, &mut out);
        }
    }
    out.retain(|name| !name.is_empty() && !name.starts_with(['{', '$', '*', '%']));
    Ok(out)
}

fn is_reference_key(key: &str) -> bool {
    AGENT_REFERENCE_KEYS.contains(&key)
}

fn collect_yaml(value: &YamlValue, named: bool, out: &mut Vec<String>) {
    match value {
        YamlValue::Str(s) if named => out.push(s.clone()),
        YamlValue::Seq(items) => items.iter().for_each(|v| collect_yaml(v, named, out)),
        YamlValue::Map(map) => {
            for (key, val) in map {
                collect_yaml(val, is_reference_key(key), out);
            }
        }
        _ => {}
    }
}

fn collect_json(value: &serde_json::Value, named: bool, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) if named => out.push(s.clone()),
        serde_json::Value::Array(items) => items.iter().for_each(|v| collect_json(v, named, out)),
        serde_json::Value::Object(map) => {
            for (key, val) in map {
                collect_json(val, is_reference_key(key), out);
            }
        }
        _ => {}
    }
}

fn collect_toml(value: &toml::Value, named: bool, out: &mut Vec<String>) {
    match value {
        toml::Value::String(s) if named => out.push(s.clone()),
        toml::Value::Array(items) => items.iter().for_each(|v| collect_toml(v, named, out)),
        toml::Value::Table(map) => {
            for (key, val) in map {
                collect_toml(val, is_reference_key(key), out);
            }
        }
        _ => {}
    }
}
