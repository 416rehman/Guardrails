// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The CLI knows when an agent started it: `policy apply` then files a proposal and exits 3, any
//! other command that changes state is refused with exit 4, and reads still run. The agent is
//! simulated by copying this test executable under an agent's executable name and letting the copy
//! start the CLI, so the process tree the CLI walks is a real one.

use std::error::Error;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

const ARGS_ENV: &str = "GRDR_TEST_PARENT_ARGS";
const RESULT_ENV: &str = "GRDR_TEST_PARENT_RESULT";
const SEPARATOR: char = '\u{1f}';
const EXIT_PROPOSAL: i32 = 3;
const EXIT_REFUSED: i32 = 4;
const BUSY_RETRIES: usize = 20;
const BUSY_RETRY_DELAY: Duration = Duration::from_millis(25);

static SHARED_AGENT_EXE: OnceLock<Result<PathBuf, String>> = OnceLock::new();

fn agent_executable_name() -> &'static str {
    if cfg!(windows) {
        "claude.exe"
    } else {
        "claude"
    }
}

/// Runs inside the copy named like an agent: starts the CLI and records how it ended.
#[test]
fn parent_runs_the_cli() -> Result<(), Box<dyn Error>> {
    let (Ok(args), Ok(result)) = (std::env::var(ARGS_ENV), std::env::var(RESULT_ENV)) else {
        return Ok(());
    };
    let status = Command::new(env!("CARGO_BIN_EXE_grdr"))
        .args(args.split(SEPARATOR))
        .output()?;
    let code = status.status.code().unwrap_or(-1);
    let report = format!(
        "{code}\n{}\n{}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
    fs::write(result, report)?;
    Ok(())
}

struct Finished {
    code: i32,
    output: String,
}

fn run_cli_under_an_agent(args: &[&str], dir: &Path) -> Result<Finished, Box<dyn Error>> {
    let parent = shared_agent_executable()?;
    let result = dir.join("result.txt");
    let mut command = Command::new(parent);
    command
        .args([
            "--exact",
            "parent_runs_the_cli",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ARGS_ENV, args.join(&SEPARATOR.to_string()))
        .env(RESULT_ENV, &result)
        .env("HOME", dir)
        .env("USERPROFILE", dir)
        .env("LOCALAPPDATA", dir)
        .env("XDG_STATE_HOME", dir)
        .env("XDG_DATA_HOME", dir);
    let status = spawn_status_with_busy_retry(&mut command)?;
    if !status.success() {
        return Err("the simulated agent parent failed".into());
    }
    let report = fs::read_to_string(&result)?;
    let (code, output) = report
        .split_once('\n')
        .ok_or("the parent wrote no result")?;
    Ok(Finished {
        code: code.trim().parse()?,
        output: output.to_owned(),
    })
}

fn shared_agent_executable() -> Result<&'static PathBuf, Box<dyn Error>> {
    // Copy once before any test thread forks so Linux does not inherit a write fd and fail exec with ETXTBSY.
    let cached = SHARED_AGENT_EXE.get_or_init(|| {
        let dir =
            std::env::temp_dir().join(format!("grdr-agent-caller-bin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let exe_name = agent_executable_name();
        let staged = dir.join(format!("{exe_name}.tmp"));
        let parent = dir.join(exe_name);
        let current = std::env::current_exe().map_err(|e| e.to_string())?;
        fs::copy(current, &staged).map_err(|e| e.to_string())?;
        fs::rename(&staged, &parent).map_err(|e| e.to_string())?;
        Ok(parent)
    });
    cached
        .as_ref()
        .map_err(|err| -> Box<dyn Error> { err.clone().into() })
}

fn spawn_status_with_busy_retry(command: &mut Command) -> Result<ExitStatus, std::io::Error> {
    for _ in 0..BUSY_RETRIES {
        match command.status() {
            Err(err) if err.kind() == ErrorKind::ExecutableFileBusy => {
                thread::sleep(BUSY_RETRY_DELAY);
            }
            outcome => return outcome,
        }
    }
    command.status()
}

fn scratch_dir(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::env::temp_dir().join(format!("grdr-agent-caller-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Proposal files the CLI wrote anywhere under `dir`.
fn proposal_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        let Ok(entries) = fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("prop_") && n.ends_with(".json"))
            {
                found.push(path);
            }
        }
    }
    found
}

#[test]
fn policy_apply_from_an_agent_files_a_proposal_and_exits_3() {
    let dir = scratch_dir("propose").unwrap();
    let finished = run_cli_under_an_agent(
        &[
            "policy",
            "apply",
            "--target",
            "default.cedar",
            "--reason",
            "tighten exec",
        ],
        &dir,
    )
    .unwrap();
    assert_eq!(finished.code, EXIT_PROPOSAL, "{}", finished.output);
    assert_eq!(
        proposal_files(&dir).len(),
        1,
        "an agent files the proposal and nothing more: {}",
        finished.output
    );
}

#[test]
fn an_exception_request_from_an_agent_is_a_proposal_too() {
    let dir = scratch_dir("exception").unwrap();
    let finished = run_cli_under_an_agent(
        &[
            "exceptions",
            "request",
            "--target",
            "net.example",
            "--reason",
            "need it",
        ],
        &dir,
    )
    .unwrap();
    assert_eq!(finished.code, EXIT_PROPOSAL, "{}", finished.output);
}

#[test]
fn a_mutating_command_from_an_agent_is_refused_with_exit_4() {
    let dir = scratch_dir("refuse").unwrap();
    let finished = run_cli_under_an_agent(&["hook", "uninstall"], &dir).unwrap();
    assert_eq!(finished.code, EXIT_REFUSED, "{}", finished.output);
    assert!(
        finished.output.contains("changes state") || finished.output.contains("agent lineage"),
        "{}",
        finished.output
    );
}

#[test]
fn a_read_command_from_an_agent_still_runs() {
    let dir = scratch_dir("read").unwrap();
    let finished = run_cli_under_an_agent(&["scan", "--json"], &dir).unwrap();
    assert_eq!(finished.code, 0, "{}", finished.output);
}

/// The override exists only for tests. No workflow, deploy script, install path or release
/// definition may name the feature that turns it on.
#[test]
fn no_workflow_or_install_path_enables_the_test_override() {
    const FEATURE: &str = "test-caller-override";
    fn walk(dir: &Path, hits: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if !matches!(
                    path.file_name().and_then(|n| n.to_str()),
                    Some("node_modules" | "target" | ".git")
                ) {
                    walk(&path, hits);
                }
            } else if fs::read_to_string(&path).is_ok_and(|text| text.contains(FEATURE)) {
                hits.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut hits = Vec::new();
    for dir in [
        ".github",
        "deploy",
        "platform",
        "scripts",
        "release-please-config.json",
    ] {
        let path = root.join(dir);
        if path.is_dir() {
            walk(&path, &mut hits);
        } else if fs::read_to_string(&path).is_ok_and(|text| text.contains(FEATURE)) {
            hits.push(path);
        }
    }
    assert!(
        hits.is_empty(),
        "these files enable the test override: {hits:?}"
    );
}
