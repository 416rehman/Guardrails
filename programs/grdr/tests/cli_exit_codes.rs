// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr check` and `grdr status` exit codes follow `contracts/interface/cli.toml`.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const HTTP_DAEMON: &str = "http://127.0.0.1:8788";

fn run(args: &[&str], home: &Path) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_grdr"))
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("LOCALAPPDATA", home)
        .env("XDG_RUNTIME_DIR", home)
        .env("GRDR_TEST_CALLER", "person")
        .env_remove("GRDR_LOCAL_ENDPOINT")
        .env_remove("GRDR_DECIDE_ENDPOINT")
        .output()?)
}

fn home() -> Result<PathBuf, Box<dyn Error>> {
    let id = uuid::Uuid::now_v7().simple().to_string();
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("x{}", id.get(20..).unwrap_or(&id)));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn expect_exit(args: &[&str], home: &Path, want: i32) -> Result<Output, Box<dyn Error>> {
    let out = run(args, home)?;
    let got = out.status.code().ok_or("killed by signal")?;
    if got != want {
        return Err(format!(
            "`grdr {}` exited {got}, wanted {want}: {}{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(out)
}

#[test]
fn check_allow_exits_0_and_deny_exits_1() -> Result<(), Box<dyn Error>> {
    let dir = home()?;
    let allow = expect_exit(
        &["check", "--action", "exec", "--target", "echo ok"],
        &dir,
        0,
    )?;
    if !String::from_utf8_lossy(&allow.stdout).contains("offline-essentials") {
        return Err("expected the offline-essentials source without a service".into());
    }
    expect_exit(
        &[
            "check",
            "--action",
            "file.write",
            "--target",
            ".claude/settings.json",
        ],
        &dir,
        1,
    )?;
    Ok(())
}

#[test]
fn bad_flags_and_http_addresses_exit_2() -> Result<(), Box<dyn Error>> {
    let dir = home()?;
    expect_exit(&["check", "--nope"], &dir, 2)?;
    expect_exit(&["status", "--daemon", HTTP_DAEMON], &dir, 2)?;
    expect_exit(&["status", "--endpoint", HTTP_DAEMON], &dir, 2)?;
    expect_exit(
        &[
            "check",
            "--action",
            "exec",
            "--target",
            "x",
            "--endpoint",
            HTTP_DAEMON,
        ],
        &dir,
        2,
    )?;
    Ok(())
}

#[test]
fn status_without_a_running_service_exits_5() -> Result<(), Box<dyn Error>> {
    expect_exit(&["status"], &home()?, 5)?;
    Ok(())
}
