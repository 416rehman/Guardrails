// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Route registry v2 (design/27 section 3.7): every validation fails on its own fixture
//! with a message that names the fix, and literal console paths in code are found.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_interface_gen::loader::load_interface_bundle;
use grdr_interface_gen::route_literals::{literals_error, scan_files};
use grdr_interface_gen::route_model::{Presence, RouteKind};

type TestResult = Result<(), Box<dyn Error>>;

const EXPECT_PREFIX: &str = "# expect: ";

fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or("crate sits under <repo>/crates/grdr-interface-gen")?;
    Ok(root.to_path_buf())
}

fn fixtures_dir(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(kind)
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

#[test]
fn every_route_fixture_fails_with_the_fix_it_names() -> TestResult {
    let root = workspace_root()?;
    let temp_root =
        std::env::temp_dir().join(format!("grdr-interface-gen-routes-{}", std::process::id()));
    if temp_root.exists() {
        fs::remove_dir_all(&temp_root)?;
    }
    let iface = temp_root.join("contracts/interface");
    copy_dir_recursive(&root.join("contracts/interface"), &iface)?;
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
    let routes_path = iface.join("routes.toml");
    let original = fs::read_to_string(&routes_path)?;

    let mut fixtures: Vec<PathBuf> = fs::read_dir(fixtures_dir("routes"))?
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
        let expect = body
            .lines()
            .next()
            .and_then(|l| l.strip_prefix(EXPECT_PREFIX))
            .ok_or_else(|| format!("{name}: first line must be '{EXPECT_PREFIX}<text>'"))?;
        fs::write(&routes_path, format!("{original}\n{body}"))?;
        match (expect, load_interface_bundle(&temp_root)) {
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
    if failing < 20 {
        return Err(format!("only {failing} failing fixtures; each check needs one").into());
    }
    Ok(())
}

#[test]
fn workspace_registry_covers_the_tree_with_realm_homes_and_web_redirects() -> TestResult {
    let bundle = load_interface_bundle(&workspace_root()?)?;
    let tree = &bundle.routes;
    let get = |id: &str| {
        tree.routes
            .iter()
            .find(|r| r.spec.id == id)
            .ok_or_else(|| format!("route '{id}' missing"))
    };
    for area in [
        "home",
        "activity",
        "respond",
        "protect",
        "inventory",
        "coverage",
        "integrations",
        "settings",
    ] {
        if get(area)?.spec.kind != RouteKind::Area {
            return Err(format!("'{area}' must be an area").into());
        }
    }
    let protect = get("protect")?;
    if protect.web != Presence::Redirect || protect.path != "/protect" {
        return Err("protect redirects to its default page on the web".into());
    }
    let tab = get("protect.rules.rule.overview")?;
    if tab.path != "/protect/rules/$ruleId" || tab.depth != 3 {
        return Err(format!(
            "default tab drops its segment: {} at depth {}",
            tab.path, tab.depth
        )
        .into());
    }
    if get("op.overview")?.realm != "operator" {
        return Err("operator rows sit in the operator realm".into());
    }
    Ok(())
}

#[test]
fn literal_console_paths_and_unknown_deep_links_are_reported() -> TestResult {
    let bundle = load_interface_bundle(&workspace_root()?)?;
    let dir = fixtures_dir("literals");
    let found = scan_files(&[dir.join("literal_path.tsx")], &bundle.routes)?;
    let texts: Vec<&str> = found.iter().map(|f| f.text.as_str()).collect();
    for expected in ["/inventory", "/protect", "grdr://open/privacy"] {
        if !texts.contains(&expected) {
            return Err(format!("missing '{expected}' in {texts:?}").into());
        }
    }
    let message = literals_error(&found).to_string();
    if !message.contains("navigate by route id") || !message.contains("literal_path.tsx:") {
        return Err(format!("error must name the file and the fix: {message}").into());
    }

    let clean = scan_files(&[dir.join("route_ids.tsx")], &bundle.routes)?;
    if !clean.is_empty() {
        return Err(format!("route ids are not literals: {clean:?}").into());
    }
    Ok(())
}

#[test]
fn workspace_sources_hold_no_console_path_literals() -> TestResult {
    let root = workspace_root()?;
    let bundle = load_interface_bundle(&root)?;
    let found = grdr_interface_gen::route_literals::scan_repo(&root, &bundle.routes)?;
    if found.is_empty() {
        Ok(())
    } else {
        Err(literals_error(&found).to_string().into())
    }
}
