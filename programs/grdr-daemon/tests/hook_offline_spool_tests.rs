// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A hook offline spool written while the daemon is stopped is sealed into the audit spool when
//! the daemon starts, and cleared.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use grdr_peer_os::fs_open::create_private_dir_all;
use grdr_store_local::spool::{SegmentedSpool, SpoolPolicy};
use grdr_store_local::spool_io::SpoolLane;
use grdr_wire::hook_spool::{HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_SPOOL_FILE};

const INGEST_DEADLINE: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(200);

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn offline_hook_spool_is_sealed_on_daemon_startup_and_cleared() {
    let spine = seal_spool_through_a_daemon_start().expect("daemon run");
    let of_type = |t: &str| -> Vec<&serde_json::Value> {
        spine.iter().filter(|r| r["record_type"] == t).collect()
    };
    let opened = of_type("hook_offline_batch");
    let sealed = of_type("hook_offline_decision");
    let closed = of_type("hook_offline_ingest");
    assert_eq!(opened.len(), 1, "{spine:?}");
    assert_eq!(opened[0]["dropped_by_shim"], 3);
    assert_eq!(sealed.len(), 2, "{spine:?}");
    assert_eq!(sealed[0]["verdict"], "block");
    assert_eq!(sealed[0]["claim"], "unverified");
    assert_eq!(sealed[1]["line"], 3);
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0]["sealed"], 2);
    assert_eq!(closed[0]["malformed"], 1);
}

/// Writes a spool while no daemon runs, starts one, waits until the spool is gone, stops it and
/// returns the Spine lane it left behind.
fn seal_spool_through_a_daemon_start() -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    let id = std::process::id().saturating_add(870_000);
    let root = test_root(id);
    let _ = std::fs::remove_dir_all(&root);
    let state_dir = root.join("state");
    let _ = create_private_dir_all(&state_dir)?;
    let lines = [
        r#"{"ts_ms":1,"agent":"claude-code","session_sha":"00aa","target_sha":"11bb","verdict":"block","reason":"offline rule"}"#,
        "not a shim record",
        r#"{"ts_ms":2,"agent":"cursor","session_sha":"22cc","target_sha":"33dd","verdict":"allow","reason":"post-action logged offline"}"#,
    ];
    std::fs::write(
        state_dir.join(HOOK_OFFLINE_SPOOL_FILE),
        format!(
            "{}
",
            lines.join(
                "
"
            )
        ),
    )?;
    std::fs::write(state_dir.join(HOOK_OFFLINE_DROPS_FILE), "3")?;

    let daemon = spawn_daemon(&root, &state_dir, id)?;
    let started = Instant::now();
    while has_offline_files(&state_dir) {
        if started.elapsed() > INGEST_DEADLINE {
            return Err("the daemon never sealed the offline hook spool".into());
        }
        std::thread::sleep(POLL);
    }
    drop(daemon);

    let spool = SegmentedSpool::open(state_dir.join("spool"), SpoolPolicy::from_embedded_limits())?;
    let spine = spool
        .read_lane_records(SpoolLane::Spine)?
        .into_iter()
        .filter_map(|r| serde_json::from_slice(&r.payload).ok())
        .collect();
    let _ = std::fs::remove_dir_all(&root);
    Ok(spine)
}

fn has_offline_files(state_dir: &Path) -> bool {
    std::fs::read_dir(state_dir).is_ok_and(|entries| {
        entries.filter_map(Result::ok).any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with(HOOK_OFFLINE_SPOOL_FILE) || name.starts_with(HOOK_OFFLINE_DROPS_FILE)
        })
    })
}

fn spawn_daemon(root: &Path, state_dir: &Path, id: u32) -> Result<ChildGuard, Box<dyn Error>> {
    let (decide, local, ingest) = if cfg!(windows) {
        (
            format!(r"\\.\pipe\grdr-hs-decide-{id}"),
            format!(r"\\.\pipe\grdr-hs-local-{id}"),
            format!(r"\\.\pipe\grdr-hs-ingest-{id}"),
        )
    } else {
        (
            root.join(format!("d-{id}.sock")).display().to_string(),
            root.join(format!("l-{id}.sock")).display().to_string(),
            root.join(format!("s-{id}.sock")).display().to_string(),
        )
    };
    let child = Command::new(env!("CARGO_BIN_EXE_grdr-daemon"))
        .args(["--profile", "user", "--data-dir"])
        .arg(root.join("data"))
        .arg("--state-dir")
        .arg(state_dir)
        .args(["--decide-endpoint", &decide])
        .args(["--local-endpoint", &local])
        .args(["--sensor-ingest-endpoint", &ingest])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(ChildGuard(child))
}

/// A private, non-temporary root short enough for Unix socket paths.
fn test_root(id: u32) -> PathBuf {
    let key = if cfg!(windows) {
        "LOCALAPPDATA"
    } else {
        "HOME"
    };
    let base = std::env::var_os(key)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| {
            if cfg!(unix) {
                std::fs::canonicalize(&p).unwrap_or(p)
            } else {
                p
            }
        })
        .unwrap_or_else(std::env::temp_dir);
    base.join(format!(".grdr-hs-{id}"))
}
