// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr hook install` with no `--agent` picks the only agent found on the host, and lists the
//! candidates when there are several.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn host_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir =
        std::env::temp_dir().join(format!("grdr-agent-default-{name}-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn check(condition: bool, detail: impl FnOnce() -> String) -> Result<(), Box<dyn Error>> {
    if condition {
        Ok(())
    } else {
        Err(detail().into())
    }
}

fn plant(host: &Path, relative: &str) -> Result<(), Box<dyn Error>> {
    let path = host.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, "{}")?;
    Ok(())
}

fn hook_install_preview(host: &Path, extra: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_grdr"))
        .current_dir(host)
        .env("HOME", host)
        .env("USERPROFILE", host)
        .env("GRDR_TEST_CALLER", "person")
        .args(["hook", "install"])
        .args(extra)
        .output()?)
}

#[test]
fn the_only_agent_on_the_host_is_picked() -> Result<(), Box<dyn Error>> {
    let host = host_dir("one")?;
    plant(&host, ".claude/settings.json")?;
    let out = hook_install_preview(&host, &[])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    check(out.status.success(), || format!("{stdout} {stderr}"))?;
    check(stdout.contains("Dry run for `claude-code`"), || {
        stdout.to_string()
    })?;
    fs::remove_dir_all(&host)?;
    Ok(())
}

#[test]
fn two_agents_on_the_host_are_listed_and_nothing_is_installed() -> Result<(), Box<dyn Error>> {
    let host = host_dir("two")?;
    plant(&host, ".claude/settings.json")?;
    plant(&host, ".codex/hooks.json")?;
    let out = hook_install_preview(&host, &[])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    check(out.status.code() == Some(2), || stderr.to_string())?;
    check(stderr.contains("GRDR-CLI-0008"), || stderr.to_string())?;
    check(
        stderr.contains("claude-code") && stderr.contains("codex"),
        || stderr.to_string(),
    )?;
    check(out.stdout.is_empty(), || "stdout was not empty".to_owned())?;
    fs::remove_dir_all(&host)?;
    Ok(())
}

#[test]
fn an_explicit_agent_is_used_even_when_two_are_found() -> Result<(), Box<dyn Error>> {
    let host = host_dir("explicit")?;
    plant(&host, ".claude/settings.json")?;
    plant(&host, ".codex/hooks.json")?;
    let out = hook_install_preview(&host, &["--agent", "codex"])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    check(out.status.success(), || format!("{stdout} {stderr}"))?;
    check(stdout.contains("Dry run for `codex`"), || {
        stdout.to_string()
    })?;
    fs::remove_dir_all(&host)?;
    Ok(())
}

#[test]
fn a_host_with_no_agent_says_so() -> Result<(), Box<dyn Error>> {
    let host = host_dir("none")?;
    let out = hook_install_preview(&host, &[])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    check(out.status.code() == Some(2), || stderr.to_string())?;
    check(stderr.contains("GRDR-CLI-0007"), || stderr.to_string())?;
    fs::remove_dir_all(&host)?;
    Ok(())
}
