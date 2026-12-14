// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Adding an agent is one catalogue entry and one generator run (#372): every floor that ships a
//! copy of the agent control paths then protects the new agent's files.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_interface_gen::{RunMode, run};
use grdr_wasm::eval::rule_matches_attempt;
use grdr_wasm::{WasmActionAttempt, WasmPolicyPack, WasmSessionState};
use serde_json::json;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const NEW_AGENT: &str = "schema: grdr.catalogue/v1alpha1
id: acme-coder
aliases: [acme]
name: Acme Coder
vendor: Acme
kind: coding-agent
catalogue_tier: B
support_tier: tier2
icon:
  lucide: terminal
  tone: primary
routes:
  binaries: [acme-coder]
  windows_exes: [acme-coder.exe]
  state_dirs: [.acme-coder]
  config_paths: [.acme-coder/settings.json]
  artifacts:
    rules: [$WORKSPACE/ACME.md]
hook:
  supported: true
  config_rel: .acme-coder/settings.json
  entry_style: matcher-hooks
  events: [PreTool]
  response_format: decision-reason
  default_event: PreTool
";
const INPUTS: [&str; 3] = [
    "contracts/interface",
    "packs/catalogue/agents",
    "packs/detections/rules",
];

fn ensure(cond: bool, msg: impl Into<String>) -> TestResult {
    if cond { Ok(()) } else { Err(msg.into().into()) }
}

fn workspace_root() -> TestResult<PathBuf> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?)
}

fn copy_dir(src: &Path, dst: &Path) -> TestResult {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Whether the WASM Essentials agent control rule, matched the way the WASM evaluator matches it,
/// covers a write to `target`.
fn write_denied(pack: &WasmPolicyPack, target: &str) -> TestResult<bool> {
    let attempt: WasmActionAttempt = serde_json::from_value(json!({
        "agent_name": "acme-coder",
        "action_class": "file.write",
        "target": target,
    }))?;
    let rule = pack
        .rules
        .iter()
        .find(|rule| rule.id == "essentials.agent-control-files")
        .ok_or("the WASM Essentials pack has no agent control rule")?;
    Ok(rule_matches_attempt(
        rule,
        &attempt,
        &WasmSessionState::default(),
    ))
}

#[test]
fn one_new_entry_and_one_run_protect_the_new_agent_everywhere() -> TestResult {
    let temp_root =
        std::env::temp_dir().join(format!("grdr-catalogue-accept-{}", std::process::id()));
    if temp_root.exists() {
        fs::remove_dir_all(&temp_root)?;
    }
    let root = workspace_root()?;
    for rel in INPUTS {
        copy_dir(&root.join(rel), &temp_root.join(rel))?;
    }
    fs::copy(
        root.join("contracts/limits.toml"),
        temp_root.join("contracts/limits.toml"),
    )?;
    fs::create_dir_all(temp_root.join("deploy/release"))?;
    fs::copy(
        root.join("deploy/release/dist.toml"),
        temp_root.join("deploy/release/dist.toml"),
    )?;
    fs::write(
        temp_root.join("packs/catalogue/agents/acme-coder.yaml"),
        NEW_AGENT,
    )?;

    run(&temp_root, RunMode::Write)?;
    run(&temp_root, RunMode::Check)?;

    let read = |rel: &str| fs::read_to_string(temp_root.join(rel));
    let pack: WasmPolicyPack =
        serde_json::from_str(&read("crates/grdr-wasm/manifests/essentials-pack.json")?)?;
    ensure(
        write_denied(&pack, "/home/u/.acme-coder/settings.json")?,
        "the WASM Essentials pack denies a write to the new agent's settings",
    )?;
    ensure(
        write_denied(&pack, "/work/repo/ACME.md")?
            && write_denied(&pack, "ACME.md")?
            && write_denied(&pack, "/work/repo/.acme-coder")?,
        "the WASM Essentials pack denies writes to the new agent's rules file and state dir",
    )?;
    ensure(
        !write_denied(&pack, "/work/repo/docs/NOT-ACME.md.txt")?,
        "the WASM Essentials pack leaves unrelated files alone",
    )?;
    for rel in [
        "crates/grdr-model/src/catalogue_generated.rs",
        "crates/grdr-fastpath/src/catalogue_generated.rs",
    ] {
        let table = read(rel)?;
        ensure(
            table.contains("\".acme-coder/\"") && table.contains("\"ACME.md\""),
            format!("{rel} carries the new agent's floor needles"),
        )?;
    }
    ensure(
        read("crates/grdr-fastpath/src/catalogue_generated.rs")?
            .contains("(\"acme-coder\", &[\"acme\", \"Acme Coder\"])"),
        "the fast path names the new agent",
    )?;
    ensure(
        read("packs/agents/lists/agent-control-files.yaml")?.contains("\".acme-coder/\""),
        "the protected-path list names the new agent's folder",
    )?;
    ensure(
        read("packs/lists/l0-agent-images.yaml")?.contains("\"/acme-coder\"")
            && read("packs/l0/compiled-kql.kql")?.contains("acme-coder.exe"),
        "the L0 exports name the new agent's programs",
    )?;
    ensure(
        read("contracts/interface/generated/agent-support.json")?.contains("\"acme-coder\""),
        "the support list names the new agent",
    )?;

    fs::remove_dir_all(&temp_root)?;
    Ok(())
}
