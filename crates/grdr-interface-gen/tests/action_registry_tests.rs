// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Action and entity registries (design/27 sections 15.4 to 15.6): every CI check fails on its
//! own fixture with a message that names the fix, and the shipped registries resolve.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_interface_gen::action_model::{Effect, NAV_PREFIX};
use grdr_interface_gen::loader::load_interface_bundle;

type TestResult = Result<(), Box<dyn Error>>;

const EXPECT_PREFIX: &str = "# expect: ";
const TARGET_PREFIX: &str = "# target: ";
const MIN_FAILING_FIXTURES: usize = 25;

fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or("crate sits under <repo>/crates/grdr-interface-gen")?;
    Ok(root.to_path_buf())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> TestResult {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// A scratch checkout holding only what the loader reads.
fn scratch_checkout(root: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let temp_root =
        std::env::temp_dir().join(format!("grdr-interface-gen-actions-{}", std::process::id()));
    if temp_root.exists() {
        fs::remove_dir_all(&temp_root)?;
    }
    copy_dir_recursive(
        &root.join("contracts/interface"),
        &temp_root.join("contracts/interface"),
    )?;
    copy_dir_recursive(
        &root.join("packs/catalogue/agents"),
        &temp_root.join("packs/catalogue/agents"),
    )?;
    fs::copy(
        root.join("contracts/limits.toml"),
        temp_root.join("contracts/limits.toml"),
    )?;
    fs::create_dir_all(temp_root.join("deploy/release"))?;
    fs::copy(
        root.join("deploy/release/dist.toml"),
        temp_root.join("deploy/release/dist.toml"),
    )?;
    Ok(temp_root)
}

#[test]
fn every_action_fixture_fails_with_the_fix_it_names() -> TestResult {
    let root = workspace_root()?;
    let temp_root = scratch_checkout(&root)?;
    let iface = temp_root.join("contracts/interface");
    let mut fixtures: Vec<PathBuf> =
        fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/actions"))?
            .map(|e| e.map(|e| e.path()))
            .collect::<Result<_, _>>()?;
    fixtures.sort();
    let mut failing = 0_usize;
    let mut problems = Vec::new();
    for fixture in &fixtures {
        let name = fixture
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let body = fs::read_to_string(fixture)?;
        let mut lines = body.lines();
        let expect = lines
            .next()
            .and_then(|l| l.strip_prefix(EXPECT_PREFIX))
            .ok_or_else(|| format!("{name}: first line must be '{EXPECT_PREFIX}<text>'"))?;
        let target = lines
            .next()
            .and_then(|l| l.strip_prefix(TARGET_PREFIX))
            .ok_or_else(|| format!("{name}: second line must be '{TARGET_PREFIX}<file>'"))?;
        let path = iface.join(format!("{target}.toml"));
        let original = fs::read_to_string(&path)?;
        fs::write(&path, format!("{original}\n{body}"))?;
        let outcome = load_interface_bundle(&temp_root);
        fs::write(&path, original)?;
        match (expect, outcome) {
            ("ok", Ok(_)) => {}
            ("ok", Err(err)) => problems.push(format!("{name}: must load, got {err}")),
            (_, Ok(_)) => problems.push(format!("{name}: must fail with '{expect}'")),
            (_, Err(err)) => {
                failing = failing.saturating_add(1);
                let text = err.to_string();
                if !text.contains("GRDR-GEN-0004") || !text.contains(expect) {
                    problems.push(format!("{name}: expected '{expect}', got {text}"));
                }
            }
        }
    }
    fs::remove_dir_all(&temp_root)?;
    if !problems.is_empty() {
        return Err(problems.join("\n").into());
    }
    if failing < MIN_FAILING_FIXTURES {
        return Err(format!("only {failing} failing fixtures; each check needs one").into());
    }
    Ok(())
}

#[test]
fn shipped_shortcuts_bind_only_action_ids_and_the_issue_chords_resolve() -> TestResult {
    let bundle = load_interface_bundle(&workspace_root()?)?;
    let reg = &bundle.actions;
    for shortcut in &bundle.shortcuts {
        if reg.action(&shortcut.action).is_none() {
            return Err(format!("shortcut '{}' binds a missing action", shortcut.keys).into());
        }
    }
    for (keys, action) in [
        ("G then H", "nav.home"),
        ("G then S", "nav.activity"),
        ("G then R", "nav.respond"),
    ] {
        let bound = bundle
            .shortcuts
            .iter()
            .find(|s| s.keys == keys)
            .ok_or_else(|| format!("no shortcut for '{keys}'"))?;
        if bound.action != action {
            return Err(format!("'{keys}' binds '{}', expected '{action}'", bound.action).into());
        }
    }
    Ok(())
}

#[test]
fn every_palette_route_has_a_nav_action_that_takes_its_requirements_from_the_route() -> TestResult {
    let bundle = load_interface_bundle(&workspace_root()?)?;
    let reg = &bundle.actions;
    for route in bundle.routes.routes.iter().filter(|r| r.palette) {
        let id = format!("{NAV_PREFIX}{}", route.spec.id);
        let action = reg
            .action(&id)
            .ok_or_else(|| format!("palette route '{}' has no action", route.spec.id))?;
        let Effect::Navigate { route: target, .. } = &action.spec.effect else {
            return Err(format!("'{id}' must navigate").into());
        };
        if target != &route.spec.id
            || action.derived.permission != route.permission
            || action.derived.requires != route.requires
        {
            return Err(
                format!("'{id}' must take its permission and requirement from the route").into(),
            );
        }
    }
    Ok(())
}

#[test]
fn derived_fields_come_from_the_method_and_never_from_a_row() -> TestResult {
    let bundle = load_interface_bundle(&workspace_root()?)?;
    let reg = &bundle.actions;
    let ack = reg
        .action("findings.acknowledge")
        .ok_or("findings.acknowledge missing")?;
    if ack.derived.permission != "finding.update" || ack.derived.confirm != "none" {
        return Err(format!("unexpected derivation: {:?}", ack.derived).into());
    }
    let freeze = reg
        .action("system.kill-switch")
        .ok_or("system.kill-switch missing")?;
    if freeze.derived.confirm != "typed" || freeze.derived.audit != "critical_mutation" {
        return Err(format!(
            "flow must take its final method's class: {:?}",
            freeze.derived
        )
        .into());
    }
    Ok(())
}

#[test]
fn entity_kinds_cover_every_object_route_and_open_actions_are_generated() -> TestResult {
    let bundle = load_interface_bundle(&workspace_root()?)?;
    let reg = &bundle.actions;
    for entity in &reg.entities {
        if reg.action(&format!("open.{}", entity.kind)).is_none() {
            return Err(format!("kind '{}' has no open action", entity.kind).into());
        }
    }
    Ok(())
}
