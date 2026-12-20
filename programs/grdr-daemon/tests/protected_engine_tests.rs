// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A Protected daemon refuses to start without a verified policy engine in its worker
//! directories (beside it, or the package `libexec` directory).

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

fn staged_daemon(label: &str) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "grdr-protected-engine-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let source = PathBuf::from(env!("CARGO_BIN_EXE_grdr-daemon"));
    let file_name = source.file_name().ok_or("daemon binary has no file name")?;
    let staged = dir.join(file_name);
    // A link, never a copy: a copy holds a writable descriptor that a sibling test's fork can
    // inherit, and executing the copy meanwhile fails with ETXTBSY on Linux.
    std::fs::hard_link(&source, &staged)?;
    Ok((dir, staged))
}

fn engine_file_name() -> &'static str {
    if cfg!(windows) {
        "grdr-engine.exe"
    } else {
        "grdr-engine"
    }
}

fn assert_refuses_without_engine(
    daemon: &Path,
    dir: &Path,
    expected_reason: &str,
) -> Result<(), Box<dyn Error>> {
    let output = Command::new(daemon)
        .args(["--profile", "protected", "--data-dir"])
        .arg(dir.join("data"))
        .args(["--state-dir"])
        .arg(dir.join("state"))
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.success()
        || !stderr.contains("GRDR-DAEM-0020")
        || !stderr.contains(expected_reason)
    {
        return Err(format!(
            "expected a GRDR-DAEM-0020 refusal naming `{expected_reason}`, got: {stderr}"
        )
        .into());
    }
    if dir.join("state").exists() || dir.join("data").exists() {
        return Err("refused start must not create daemon state".into());
    }
    Ok(())
}

#[test]
fn protected_daemon_without_engine_exits_with_coded_error() -> Result<(), Box<dyn Error>> {
    let (dir, daemon) = staged_daemon("absent")?;
    let result = assert_refuses_without_engine(&daemon, &dir, "not found");
    let _ = std::fs::remove_dir_all(&dir);
    result
}

#[test]
fn protected_daemon_with_unverified_engine_exits_with_coded_error() -> Result<(), Box<dyn Error>> {
    let (dir, daemon) = staged_daemon("unverified")?;
    let engine = dir.join(engine_file_name());
    std::fs::write(&engine, b"not a trusted engine")?;
    // Writable by everyone, so the file itself fails verification even where the test runs as
    // root or an elevated administrator, who own what they create; elsewhere its ancestors fail
    // first. Both are `untrusted`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o666))?;
    }
    #[cfg(windows)]
    {
        let granted = Command::new("icacls")
            .arg(&engine)
            .args(["/grant", "*S-1-1-0:(M)"])
            .output()?;
        if !granted.status.success() {
            return Err(format!(
                "icacls failed: {}",
                String::from_utf8_lossy(&granted.stderr)
            )
            .into());
        }
    }
    let result = assert_refuses_without_engine(&daemon, &dir, "untrusted");
    let _ = std::fs::remove_dir_all(&dir);
    result
}

#[test]
fn parallel_staging_and_launching_never_hits_a_busy_executable() -> Result<(), Box<dyn Error>> {
    const THREADS: usize = 32;
    const ROUNDS: usize = 16;
    let workers: Vec<_> = (0..THREADS)
        .map(|thread| {
            std::thread::spawn(move || -> Result<(), String> {
                for round in 0..ROUNDS {
                    let (dir, daemon) = staged_daemon(&format!("parallel-{thread}-{round}"))
                        .map_err(|e| e.to_string())?;
                    let result = assert_refuses_without_engine(&daemon, &dir, "not found");
                    let _ = std::fs::remove_dir_all(&dir);
                    result.map_err(|e| e.to_string())?;
                }
                Ok(())
            })
        })
        .collect();
    for worker in workers {
        worker.join().map_err(|_| "worker thread panicked")??;
    }
    Ok(())
}
