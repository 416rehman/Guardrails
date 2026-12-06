// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::{Path, PathBuf};

use grdr_model::InstallProfile;
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
use grdr_store_local::spool_io::SpoolLane;
use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES, HOOK_OFFLINE_SPOOL_FILE,
    HOOK_OFFLINE_SPOOL_LOCK_FILE,
};

use super::claim::{self, Rejection, pending_path};
use super::records::{OPEN_TYPE, RECORD_TYPE, SUMMARY_TYPE};
use super::*;
use crate::state::DaemonState;

struct Fixture {
    base: PathBuf,
    state_dir: PathBuf,
    state: DaemonState,
}

impl Fixture {
    fn new() -> Self {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-daemon-hook-spool-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let state_dir = base.join("state");
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            state_dir.clone(),
            InstallProfile::User,
        )
        .expect("init daemon state");
        Self {
            base,
            state_dir,
            state,
        }
    }

    fn live_spool(&self) -> PathBuf {
        self.state_dir.join(HOOK_OFFLINE_SPOOL_FILE)
    }

    fn write_spool(&self, lines: &[String]) {
        let body: String = lines.iter().map(|l| format!("{l}\n")).collect();
        std::fs::write(self.live_spool(), body).expect("write spool");
    }

    fn spine(&self) -> Vec<serde_json::Value> {
        let guard = self.state.inner.lock().expect("state lock");
        guard
            .spool
            .read_lane_records_paginated(SpoolLane::Spine, 0, usize::MAX, usize::MAX)
            .expect("read spine lane")
            .into_iter()
            .filter_map(|r| serde_json::from_slice(&r.payload).ok())
            .collect()
    }

    fn of_type(&self, record_type: &str) -> Vec<serde_json::Value> {
        self.spine()
            .into_iter()
            .filter(|r| r["record_type"] == record_type)
            .collect()
    }

    fn sealed_lines(&self) -> Vec<u64> {
        self.of_type(RECORD_TYPE)
            .iter()
            .filter_map(|r| r["line"].as_u64())
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn shim_line(ts: i64, verdict: &str) -> String {
    format!(
        r#"{{"ts_ms":{ts},"agent":"claude-code","session_sha":"00aa","target_sha":"11bb","verdict":"{verdict}","reason":"offline rule"}}"#
    )
}

fn budget(per_lock: usize, per_pass: usize) -> IngestBudget {
    IngestBudget {
        cap_bytes: embedded_limits()
            .expect("limits")
            .hook_offline_spool_cap_bytes,
        per_lock,
        per_pass,
    }
}

fn leftovers(state_dir: &Path) -> Vec<PathBuf> {
    [
        state_dir.join(HOOK_OFFLINE_SPOOL_FILE),
        state_dir.join(HOOK_OFFLINE_DROPS_FILE),
        pending_path(state_dir, HOOK_OFFLINE_SPOOL_FILE),
        pending_path(state_dir, HOOK_OFFLINE_DROPS_FILE),
        state_dir.join("hook-offline-ingest.progress"),
    ]
    .into_iter()
    .filter(|p| std::fs::symlink_metadata(p).is_ok())
    .collect()
}

#[test]
fn spool_written_while_stopped_is_sealed_once_and_cleared() {
    let fx = Fixture::new();
    fx.write_spool(&[
        shim_line(1, "block"),
        "not a shim record".to_owned(),
        r#"{"ts_ms":2,"agent":"cursor","session_sha":"not-hex","target_sha":"22cc","verdict":"allow","reason":"x"}"#.to_owned(),
        shim_line(3, "allow"),
    ]);
    std::fs::write(fx.state_dir.join(HOOK_OFFLINE_DROPS_FILE), "5").expect("write drops");

    let report = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("ingest");
    assert_eq!(
        report,
        IngestReport {
            sealed: 2,
            malformed: 2,
            dropped_by_shim: 5,
            ..IngestReport::default()
        }
    );
    assert!(leftovers(&fx.state_dir).is_empty());

    let open = fx.of_type(OPEN_TYPE);
    assert_eq!(open.len(), 1);
    assert_eq!(open[0]["dropped_by_shim"], 5);
    assert_eq!(open[0]["truncated"], false);
    let sealed = fx.of_type(RECORD_TYPE);
    assert_eq!(fx.sealed_lines(), vec![1, 4]);
    assert_eq!(sealed[0]["verdict"], "block");
    assert_eq!(sealed[0]["claim"], "unverified");
    assert!(
        sealed[0].get("batch_sha").is_none(),
        "only the batch opener carries the digest"
    );
    let summary = fx.of_type(SUMMARY_TYPE);
    assert_eq!(summary.len(), 1);
    assert_eq!(summary[0]["sealed"], 2);
    assert_eq!(summary[0]["malformed"], 2);
    assert_eq!(summary[0]["batch"], sealed[0]["batch"]);

    let before = fx.spine().len();
    assert!(
        ingest_hook_offline_spool(&fx.state, &fx.state_dir)
            .expect("second pass")
            .is_quiet()
    );
    assert_eq!(fx.spine().len(), before);
}

#[test]
fn a_failed_clean_up_is_finished_on_the_next_pass_without_sealing_again() {
    let fx = Fixture::new();
    fx.write_spool(&[shim_line(1, "block"), shim_line(2, "allow")]);
    let Taken::Batch(batch) =
        claim::take_batch(&fx.state_dir, false, budget(4, 8).cap_bytes).expect("claim")
    else {
        panic!("a batch must be claimed");
    };
    let report = seal_batch(&fx.state, &fx.state_dir, false, &batch, budget(4, 8)).expect("seal");
    assert_eq!(report.sealed, 2);
    assert!(pending_path(&fx.state_dir, HOOK_OFFLINE_SPOOL_FILE).exists());
    let before = fx.spine().len();

    let retry = ingest_with_budget(&fx.state, &fx.state_dir, budget(4, 8)).expect("retry");
    assert!(retry.is_quiet(), "{retry:?}");
    assert_eq!(
        fx.spine().len(),
        before,
        "a sealed batch is never sealed again"
    );
    assert!(leftovers(&fx.state_dir).is_empty());
}

#[test]
fn a_crash_before_progress_is_saved_resumes_after_the_last_sealed_line() {
    let fx = Fixture::new();
    fx.write_spool(&(1..=5).map(|i| shim_line(i, "block")).collect::<Vec<_>>());
    let progress_path = fx.state_dir.join("hook-offline-ingest.progress");

    let first = ingest_with_budget(&fx.state, &fx.state_dir, budget(1, 2)).expect("pass 1");
    assert_eq!((first.sealed, first.remaining), (2, 3));
    let saved = std::fs::read(&progress_path).expect("progress after pass 1");

    let second = ingest_with_budget(&fx.state, &fx.state_dir, budget(1, 2)).expect("pass 2");
    assert_eq!((second.sealed, second.remaining), (2, 1));
    std::fs::write(&progress_path, saved).expect("roll progress back as a crash would");

    let last = ingest_with_budget(&fx.state, &fx.state_dir, budget(1, 2)).expect("pass 3");
    assert_eq!((last.sealed, last.remaining), (1, 0));
    assert_eq!(fx.sealed_lines(), vec![1, 2, 3, 4, 5]);
    assert_eq!(fx.of_type(OPEN_TYPE).len(), 1);
    assert_eq!(fx.of_type(SUMMARY_TYPE).len(), 1);
    assert!(leftovers(&fx.state_dir).is_empty());
}

#[test]
fn a_pending_batch_that_is_not_a_file_is_quarantined_and_ingest_continues() {
    let fx = Fixture::new();
    std::fs::create_dir_all(pending_path(&fx.state_dir, HOOK_OFFLINE_SPOOL_FILE))
        .expect("plant directory");

    let report = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("pass");
    assert_eq!(report.rejected, Some(Rejection::NotRegularFile));
    let rejected = fx.of_type(SUMMARY_TYPE);
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0]["rejected"], true);
    assert!(!pending_path(&fx.state_dir, HOOK_OFFLINE_SPOOL_FILE).exists());

    fx.write_spool(&[shim_line(1, "block")]);
    let next = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("next pass");
    assert_eq!(next.sealed, 1, "a quarantined batch never wedges the spool");
}

#[cfg(unix)]
#[test]
fn symlinked_or_shared_writable_spools_are_refused_without_wedging() {
    use std::os::unix::fs::PermissionsExt as _;

    let fx = Fixture::new();
    let outside = fx.base.join("outside.jsonl");
    std::fs::write(&outside, format!("{}\n", shim_line(1, "allow"))).expect("outside file");
    std::os::unix::fs::symlink(&outside, fx.live_spool()).expect("symlink");
    let linked = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("pass");
    assert_eq!(linked.rejected, Some(Rejection::NotRegularFile));
    assert!(outside.exists(), "the link target is never touched");

    fx.write_spool(&[shim_line(2, "allow")]);
    std::fs::set_permissions(fx.live_spool(), std::fs::Permissions::from_mode(0o666))
        .expect("chmod");
    let shared = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("pass");
    assert_eq!(shared.rejected, Some(Rejection::Untrusted));
    assert!(fx.of_type(RECORD_TYPE).is_empty());

    fx.write_spool(&[shim_line(3, "block")]);
    assert_eq!(
        ingest_hook_offline_spool(&fx.state, &fx.state_dir)
            .expect("pass")
            .sealed,
        1
    );
}

#[test]
fn a_shim_holding_the_lock_defers_the_pass_and_leaves_the_spool_untouched() {
    let fx = Fixture::new();
    fx.write_spool(&[shim_line(1, "block")]);
    let before = std::fs::read(fx.live_spool()).expect("spool bytes");
    let lock = open_nofollow_file(
        &fx.state_dir.join(HOOK_OFFLINE_SPOOL_LOCK_FILE),
        OpenNofollowAccess::ReadWriteCreate,
        0o600,
    )
    .expect("open lock");
    lock.lock().expect("hold lock like an appending shim");

    let report = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("pass");
    assert!(report.is_quiet());
    assert_eq!(std::fs::read(fx.live_spool()).expect("spool bytes"), before);
    assert!(!pending_path(&fx.state_dir, HOOK_OFFLINE_SPOOL_FILE).exists());
    assert!(fx.spine().iter().all(|r| r["record_type"] != OPEN_TYPE));

    drop(lock);
    assert_eq!(
        ingest_hook_offline_spool(&fx.state, &fx.state_dir)
            .expect("pass")
            .sealed,
        1
    );
}

#[test]
fn a_spool_over_the_cap_is_sealed_up_to_the_cap_and_marked_truncated() {
    let fx = Fixture::new();
    let small_cap = 1024u64;
    let line = shim_line(1, "block");
    let read_cap = small_cap.saturating_add(HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES);
    let count = usize::try_from(read_cap).expect("cap") / line.len() + 8;
    fx.write_spool(&vec![line; count]);

    let tight = IngestBudget {
        cap_bytes: small_cap,
        per_lock: 256,
        per_pass: 65_536,
    };
    let report = ingest_with_budget(&fx.state, &fx.state_dir, tight).expect("pass");
    assert!(report.sealed > 0 && report.sealed < count, "{report:?}");
    assert_eq!(fx.of_type(OPEN_TYPE)[0]["truncated"], true);
}

#[test]
fn a_shim_append_after_the_claim_lands_in_a_fresh_file_for_the_next_pass() {
    let fx = Fixture::new();
    fx.write_spool(&[shim_line(1, "block")]);
    let Taken::Batch(_) =
        claim::take_batch(&fx.state_dir, false, budget(4, 8).cap_bytes).expect("claim")
    else {
        panic!("a batch must be claimed");
    };
    fx.write_spool(&[shim_line(2, "allow")]);

    let first = ingest_with_budget(&fx.state, &fx.state_dir, budget(4, 8)).expect("pass");
    assert_eq!(first.sealed, 1);
    assert!(fx.live_spool().exists(), "the fresh file is the next batch");
    let second = ingest_with_budget(&fx.state, &fx.state_dir, budget(4, 8)).expect("pass");
    assert_eq!(second.sealed, 1);
    assert_eq!(fx.of_type(OPEN_TYPE).len(), 2);
    assert_eq!(fx.of_type(SUMMARY_TYPE).len(), 2);
    assert!(leftovers(&fx.state_dir).is_empty());
}
