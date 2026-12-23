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

pub(super) struct Fixture {
    pub(super) base: PathBuf,
    pub(super) state_dir: PathBuf,
    pub(super) state: DaemonState,
}

impl Fixture {
    pub(super) fn new() -> Self {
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

    pub(super) fn write_spool(&self, lines: &[String]) {
        let body: String = lines.iter().map(|l| format!("{l}\n")).collect();
        std::fs::write(self.live_spool(), body).expect("write spool");
    }

    pub(super) fn spine(&self) -> Vec<serde_json::Value> {
        let guard = self.state.inner.lock().expect("state lock");
        guard
            .spool
            .read_lane_records_paginated(SpoolLane::Spine, 0, usize::MAX, usize::MAX)
            .expect("read spine lane")
            .into_iter()
            .filter_map(|r| serde_json::from_slice(&r.payload).ok())
            .collect()
    }

    pub(super) fn of_type(&self, record_type: &str) -> Vec<serde_json::Value> {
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

pub(super) fn shim_line(ts: i64, verdict: &str) -> String {
    format!(
        r#"{{"ts_ms":{ts},"agent":"claude-code","session_sha":"00aa","target_sha":"11bb","verdict":"{verdict}","reason":"offline rule"}}"#
    )
}

fn budget(per_lock: usize, per_pass: usize) -> IngestBudget {
    IngestBudget {
        per_lock,
        per_pass,
        ..default_test_budget()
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

    // Unlock explicitly before drop so a concurrent fork in another test cannot pin the flock.
    lock.unlock().expect("release lock");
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
        ..default_test_budget()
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

pub(super) fn new_protected_fixture() -> Fixture {
    let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
        ".grdr-daemon-prot-spool-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let data_dir = base.join("data");
    let state_dir = data_dir.join("state");
    let state = DaemonState::initialize_unprivileged_for_test(
        data_dir,
        state_dir.clone(),
        InstallProfile::Protected,
    )
    .expect("init protected daemon state");
    Fixture {
        base,
        state_dir,
        state,
    }
}

#[test]
fn protected_dropbox_claims_per_principal_and_direct_batches_into_spine() {
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
    use grdr_peer_os::hook_spool_fs::{
        current_spool_principal_key, prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
    };
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_SPOOL_FILE, offline_spool_dir,
    };
    use grdr_wire::peer_auth::Profile;
    use std::io::Write as _;

    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    assert!(dropbox.is_dir(), "daemon startup must create hook-spool");

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let data_mode = std::fs::metadata(fx.base.join("data"))
            .expect("data meta")
            .mode()
            & 0o777;
        assert_eq!(
            data_mode, 0o711,
            "nested data_dir keeps execute-only traversal"
        );
        let dropbox_mode = std::fs::metadata(&dropbox).expect("dropbox meta").mode() & 0o7777;
        assert_eq!(dropbox_mode, 0o1733);
    }

    let principal = current_spool_principal_key().expect("principal");
    let bucket_a = offline_spool_dir(Profile::Protected, &fx.state_dir, Some(&principal));
    let _b_dir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &bucket_a).expect("prep a");
    let mut file_a = open_nofollow_file(
        &bucket_a.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("create a");
    set_offline_spool_file_mode(&file_a, true, Some(&dropbox)).expect("acl a");
    let health_line = r#"{"ts_ms":2,"agent":"unknown-agent","session_sha":"11bb","target_sha":"22cc","verdict":"hook-no-format","reason":"no dialect"}"#;
    writeln!(file_a, "{}", shim_line(1, "block")).expect("write a1");
    writeln!(file_a, "{health_line}").expect("write a2");
    drop(file_a);

    let fallback_name = grdr_wire::hook_spool::generate_protected_fallback_bucket_name(&principal)
        .expect("fallback bucket name");
    let bucket_b = dropbox.join(&fallback_name);
    let _b_dir2 = prepare_hook_offline_spool_dir(true, Some(&dropbox), &bucket_b).expect("prep b");
    let mut file_b = open_nofollow_file(
        &bucket_b.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("create b");
    set_offline_spool_file_mode(&file_b, true, Some(&dropbox)).expect("acl b");
    writeln!(file_b, "{}", shim_line(3, "allow")).expect("write b");
    drop(file_b);

    // Use a generous wall-clock budget so loaded Windows/macOS runners do not hit
    // the 2s production deadline between bucket_a and bucket_b during a single pass.
    let single_pass_budget = IngestBudget {
        pass_budget_ms: 30_000,
        ..default_test_budget()
    };
    let report =
        ingest_hook_offline_sweep_with_budget(&fx.state, &fx.state_dir, single_pass_budget, 0)
            .expect("protected dropbox sweep");
    assert_eq!(
        report.sealed, 3,
        "all protected buckets seal on first pass: {report:?}"
    );

    let sealed = fx.of_type(RECORD_TYPE);
    assert_eq!(
        sealed.len(),
        3,
        "all protected buckets seal on first pass: {sealed:?}"
    );
    assert_eq!(fx.of_type(OPEN_TYPE).len(), 2);
    assert_eq!(fx.of_type(SUMMARY_TYPE).len(), 2);
    assert!(!bucket_a.join(HOOK_OFFLINE_SPOOL_FILE).exists());
    assert!(
        !bucket_b.exists(),
        "drained empty fallback bucket is reaped"
    );
    assert!(leftovers(&fx.state_dir).is_empty());
    assert!(leftovers(&dropbox).is_empty());
    assert!(!dropbox.join("hook-offline-ingest.progress").exists());
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn protected_dropbox_quarantines_hardlinks_without_wedging() {
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
    use grdr_peer_os::hook_spool_fs::{
        current_spool_principal_key, prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
    };
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_SPOOL_FILE, offline_spool_dir,
    };
    use grdr_wire::peer_auth::Profile;
    use std::io::Write as _;

    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let principal = current_spool_principal_key().expect("principal");
    let bucket = offline_spool_dir(Profile::Protected, &fx.state_dir, Some(&principal));
    let _dir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &bucket).expect("prep bucket");

    let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
    let target_file = fx.base.join("linked-target.jsonl");
    std::fs::write(&target_file, format!("{}\n", shim_line(10, "block"))).expect("target write");
    std::fs::hard_link(&target_file, &spool).expect("hardlink into spool");

    #[cfg(unix)]
    {
        let rejected =
            ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("quarantine pass");
        assert_eq!(rejected.rejected, Some(Rejection::Untrusted));
        assert!(fx.of_type(RECORD_TYPE).is_empty());
        assert!(!spool.exists(), "quarantined spool moved out of dropbox");

        let mut clean = open_nofollow_file(&spool, OpenNofollowAccess::AppendCreate, 0o600)
            .expect("open clean");
        set_offline_spool_file_mode(&clean, true, Some(&dropbox)).expect("acl clean");
        writeln!(clean, "{}", shim_line(11, "allow")).expect("write clean");
        drop(clean);

        let next = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("clean pass");
        assert_eq!(next.sealed, 1);
        assert_eq!(fx.of_type(RECORD_TYPE).len(), 1);
    }
    #[cfg(windows)]
    {
        assert!(ingest_hook_offline_spool(&fx.state, &fx.state_dir).is_err());
        assert!(
            spool.exists(),
            "hardlinked spool rejected before entering state_dir"
        );
        assert!(!pending_path(&fx.state_dir, HOOK_OFFLINE_SPOOL_FILE).exists());
        assert!(fx.of_type(RECORD_TYPE).is_empty());

        let valid_name = grdr_wire::hook_spool::generate_protected_fallback_bucket_name(&principal)
            .expect("valid fallback bucket name");
        let valid_bucket = dropbox.join(&valid_name);
        let _valid_dir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &valid_bucket)
            .expect("prep valid");
        let valid_spool = valid_bucket.join(HOOK_OFFLINE_SPOOL_FILE);
        let mut clean = open_nofollow_file(&valid_spool, OpenNofollowAccess::AppendCreate, 0o600)
            .expect("open clean");
        set_offline_spool_file_mode(&clean, true, Some(&dropbox)).expect("acl clean");
        writeln!(clean, "{}", shim_line(11, "allow")).expect("write clean");
        drop(clean);

        let next = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("clean pass");
        assert_eq!(next.sealed, 1);
        assert_eq!(fx.of_type(RECORD_TYPE).len(), 1);
    }
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn protected_dropbox_accepts_direct_spool_and_ignores_outside_user_default() {
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
    use grdr_peer_os::hook_spool_fs::set_offline_spool_file_mode;
    use grdr_wire::hook_spool::{HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_SPOOL_FILE};
    use std::io::Write as _;

    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let mut direct = open_nofollow_file(
        &dropbox.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("open direct spool");
    set_offline_spool_file_mode(&direct, true, Some(&dropbox)).expect("acl direct");
    writeln!(direct, "{}", shim_line(21, "block")).expect("write direct");
    drop(direct);

    let report = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("ingest direct");
    assert_eq!(report.sealed, 1);
    assert_eq!(fx.of_type(RECORD_TYPE).len(), 1);
    assert!(!dropbox.join(HOOK_OFFLINE_SPOOL_FILE).exists());
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn protected_dropbox_skips_hostile_bucket_and_clears_stale_pending_drops() {
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
    use grdr_peer_os::hook_spool_fs::{
        current_spool_principal_key, prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
    };
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_SPOOL_FILE,
        HOOK_OFFLINE_SPOOL_LOCK_FILE, offline_spool_dir,
    };
    use grdr_wire::peer_auth::Profile;
    use std::io::Write as _;

    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);

    // Seed a stale orphan drops file that must not carry over into a new batch without drops.
    std::fs::write(pending_path(&fx.state_dir, HOOK_OFFLINE_DROPS_FILE), "99")
        .expect("seed stale pending drops");

    // Hostile invalid bucket sorts before valid bucket and places a directory where the lock belongs.
    let hostile = offline_spool_dir(Profile::Protected, &fx.state_dir, Some("aaa-hostile"));
    std::fs::create_dir_all(hostile.join(HOOK_OFFLINE_SPOOL_LOCK_FILE)).expect("hostile lock dir");
    std::fs::write(
        hostile.join(HOOK_OFFLINE_SPOOL_FILE),
        format!("{}\n", shim_line(1, "block")),
    )
    .expect("hostile spool");

    // Owner-mismatched valid-shaped bucket (non-empty) must also be skipped without locking.
    let foreign_key = if cfg!(unix) {
        "u-999999999"
    } else {
        "s-S-1-5-21-999-888-777-4242"
    };
    let foreign_nonempty = dropbox.join(foreign_key);
    std::fs::create_dir_all(&foreign_nonempty).expect("foreign nonempty");
    std::fs::write(
        foreign_nonempty.join(HOOK_OFFLINE_SPOOL_FILE),
        format!("{}\n", shim_line(9, "block")),
    )
    .expect("foreign spool");

    // Empty invalid and empty owner-mismatched buckets self-heal via non-recursive removal.
    let empty_invalid = dropbox.join("empty-invalid");
    let empty_foreign = dropbox.join(if cfg!(unix) {
        "u-999999998"
    } else {
        "s-S-1-5-21-999-888-777-4243"
    });
    std::fs::create_dir_all(&empty_invalid).expect("empty invalid");
    std::fs::create_dir_all(&empty_foreign).expect("empty foreign");

    let principal = current_spool_principal_key().expect("principal");
    let valid = offline_spool_dir(Profile::Protected, &fx.state_dir, Some(&principal));
    let _dir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &valid).expect("prep valid");
    let mut file = open_nofollow_file(
        &valid.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("open valid");
    set_offline_spool_file_mode(&file, true, Some(&dropbox)).expect("acl valid");
    writeln!(file, "{}", shim_line(2, "allow")).expect("write valid");
    drop(file);

    let report = ingest_hook_offline_spool(&fx.state, &fx.state_dir).expect("skip hostile bucket");
    assert_eq!(report.sealed, 1);
    assert_eq!(report.dropped_by_shim, 0);
    assert_eq!(fx.of_type(OPEN_TYPE)[0]["dropped_by_shim"], 0);
    assert!(
        hostile.join(HOOK_OFFLINE_SPOOL_FILE).exists(),
        "hostile bucket was skipped rather than corrupting or blocking ingest"
    );
    assert!(
        foreign_nonempty.join(HOOK_OFFLINE_SPOOL_FILE).exists(),
        "owner-mismatched non-empty bucket was skipped without taking locks"
    );
    assert!(!empty_invalid.exists(), "empty invalid subdir was reaped");
    assert!(
        !empty_foreign.exists(),
        "empty mismatched subdir was reaped"
    );
    assert!(!valid.join(HOOK_OFFLINE_SPOOL_FILE).exists());
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn background_tick_is_non_blocking_across_many_locked_buckets_and_seals_unlocked() {
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
    use grdr_peer_os::hook_spool_fs::{
        current_spool_principal_key, prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
    };
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_SPOOL_LOCK_FILE,
        generate_protected_fallback_bucket_name, offline_spool_dir,
    };
    use grdr_wire::peer_auth::Profile;
    use std::io::Write as _;
    use std::time::{Duration, Instant};

    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let principal = current_spool_principal_key().expect("principal");

    let mut held_locks = Vec::new();
    for idx in 0..20 {
        let fb_name = generate_protected_fallback_bucket_name(&principal).expect("fallback name");
        let bucket = dropbox.join(fb_name);
        let _dir =
            prepare_hook_offline_spool_dir(true, Some(&dropbox), &bucket).expect("prep locked");
        let mut spool = open_nofollow_file(
            &bucket.join(HOOK_OFFLINE_SPOOL_FILE),
            OpenNofollowAccess::AppendCreate,
            0o600,
        )
        .expect("open locked spool");
        set_offline_spool_file_mode(&spool, true, Some(&dropbox)).expect("acl locked spool");
        writeln!(spool, "{}", shim_line(100 + idx, "block")).expect("write locked");
        drop(spool);

        let lock = open_nofollow_file(
            &bucket.join(HOOK_OFFLINE_SPOOL_LOCK_FILE),
            OpenNofollowAccess::ReadWriteCreate,
            0o600,
        )
        .expect("open lock");
        set_offline_spool_file_mode(&lock, true, Some(&dropbox)).expect("acl lock");
        lock.lock().expect("hold lock");
        held_locks.push((bucket, lock));
    }

    let canonical = offline_spool_dir(Profile::Protected, &fx.state_dir, Some(&principal));
    let _cdir =
        prepare_hook_offline_spool_dir(true, Some(&dropbox), &canonical).expect("prep canonical");
    let mut cfile = open_nofollow_file(
        &canonical.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("open canonical spool");
    set_offline_spool_file_mode(&cfile, true, Some(&dropbox)).expect("acl canonical");
    writeln!(cfile, "{}", shim_line(500, "allow")).expect("write canonical");
    drop(cfile);

    let mut scheduler = crate::runtime_loops::SchedulerCadence::new("dev-nonblock-test");
    assert_eq!(
        claim::LOCK_WAIT,
        Duration::ZERO,
        "protected ingest claims must use non-blocking try-lock"
    );
    let tick_started = Instant::now();
    scheduler.tick_with_ingest_budget(1, &fx.state, &fx.state_dir, default_test_budget());
    assert!(
        tick_started.elapsed() < Duration::from_secs(2),
        "SchedulerCadence::tick must not block on offline spool I/O"
    );
    let wait_started = Instant::now();
    scheduler.finish_hook_spool_ingest();
    assert!(
        wait_started.elapsed() < Duration::from_secs(4),
        "non-blocking try_lock sweep must finish well inside 20 * 250ms blocking delay"
    );

    assert_eq!(fx.of_type(RECORD_TYPE).len(), 1);
    assert!(!canonical.join(HOOK_OFFLINE_SPOOL_FILE).exists());
    for (bucket, _lock) in &held_locks {
        assert!(bucket.join(HOOK_OFFLINE_SPOOL_FILE).exists());
    }
    drop(held_locks);
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn fair_owner_planner_caps_noisy_owner_rotates_and_honors_scan_and_time_bounds() {
    use super::protected_buckets::{
        BucketCandidate, BucketKind, DropboxScanCursor, interleave_owner_buckets,
        plan_protected_candidates,
    };
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
    use grdr_peer_os::hook_spool_fs::{
        current_spool_principal_key, prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
    };
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_SPOOL_FILE, generate_protected_fallback_bucket_name,
    };
    use std::collections::BTreeMap;
    use std::io::Write as _;

    let mut grouped: BTreeMap<String, Vec<BucketCandidate>> = BTreeMap::new();
    let owner_a = "u-1000".to_owned();
    let owner_b = "u-2000".to_owned();
    let a_buckets: Vec<BucketCandidate> = (0..20)
        .map(|i| BucketCandidate {
            path: PathBuf::from(format!("/hook-spool/u-1000-{i:032x}")),
            owner_key: owner_a.clone(),
            expected_owner: None,
            kind: BucketKind::Fallback,
        })
        .collect();
    let b_bucket = BucketCandidate {
        path: PathBuf::from("/hook-spool/u-2000"),
        owner_key: owner_b.clone(),
        expected_owner: None,
        kind: BucketKind::Canonical,
    };
    grouped.insert(owner_a.clone(), a_buckets);
    grouped.insert(owner_b.clone(), vec![b_bucket.clone()]);

    let tight = IngestBudget {
        max_buckets_per_owner: 4,
        max_buckets_per_pass: 64,
        ..default_test_budget()
    };

    let pass0 = interleave_owner_buckets(grouped.clone(), None, tight, 0);
    assert_eq!(pass0.len(), 5);
    assert_eq!(
        pass0.iter().filter(|c| c.owner_key == owner_a).count(),
        4,
        "noisy owner capped at max_buckets_per_owner"
    );
    assert!(
        pass0.contains(&b_bucket),
        "second owner still scheduled in pass 0 despite 20 buckets in owner A"
    );
    assert_eq!(
        pass0[1], b_bucket,
        "round-robin yields owner B on second slot"
    );

    let pass1 = interleave_owner_buckets(grouped, None, tight, 1);
    assert_eq!(pass1[0], b_bucket, "pass 1 rotates owner B first");
    assert_ne!(
        pass0.iter().find(|c| c.owner_key == owner_a),
        pass1.iter().find(|c| c.owner_key == owner_a),
        "pass 1 advances fallback slice for owner A"
    );

    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let principal = current_spool_principal_key().expect("principal");
    for i in 0..6 {
        let fb = generate_protected_fallback_bucket_name(&principal).expect("fb");
        let bdir = dropbox.join(fb);
        let _d = prepare_hook_offline_spool_dir(true, Some(&dropbox), &bdir).expect("prep");
        let mut f = open_nofollow_file(
            &bdir.join(HOOK_OFFLINE_SPOOL_FILE),
            OpenNofollowAccess::AppendCreate,
            0o600,
        )
        .expect("open");
        set_offline_spool_file_mode(&f, true, Some(&dropbox)).expect("acl");
        writeln!(f, "{}", shim_line(i, "allow")).expect("write");
    }

    let scan_capped = IngestBudget {
        max_scan_entries: 3,
        max_buckets_per_owner: 10,
        max_buckets_per_pass: 10,
        ..default_test_budget()
    };
    let generous_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut cursor = DropboxScanCursor::default();
    let scanned = plan_protected_candidates(&dropbox, scan_capped, &mut cursor, generous_deadline)
        .expect("scan capped");
    assert_eq!(scanned.len(), 3, "read_dir respects max_scan_entries");
    assert_eq!(
        cursor.cycle(),
        0,
        "cursor stays within cycle 0 mid-directory"
    );
    let next_scanned =
        plan_protected_candidates(&dropbox, scan_capped, &mut cursor, generous_deadline)
            .expect("scan resume");
    assert_eq!(
        next_scanned.len(),
        3,
        "resumed pass yields remaining 3 buckets"
    );

    let zero_time_budget = IngestBudget {
        pass_budget_ms: 0,
        ..default_test_budget()
    };
    let timed_out =
        ingest_hook_offline_sweep_with_budget(&fx.state, &fx.state_dir, zero_time_budget, 0)
            .expect("zero time budget");
    assert!(
        timed_out.is_quiet(),
        "zero time budget exits before claiming"
    );
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn protected_runtime_writers_preserve_nested_data_and_dropbox_permissions() {
    let fx = new_protected_fixture();
    let data_dir = fx.base.join("data");

    {
        let mut guard = fx.state.inner.lock().expect("state lock");
        crate::receipt_audit::persist_snapshot(&mut guard).expect("persist snapshot");
        crate::engine_snapshot::persist_encrypted_engine_snapshot(
            &guard.data_dir,
            &guard.state_dir,
            &guard.signing_key,
            &guard.device_id,
            guard.epoch,
            guard.dir_trust,
            b"{}",
        )
        .expect("persist engine snapshot");
        let ladder = grdr_os_service::ladder::CrashLoopLadder::new(
            jiff::Timestamp::UNIX_EPOCH,
            grdr_os_service::ladder::FloorRuleUnion::default(),
        );
        crate::ladder_codec::persist_ladder_state(
            &data_dir.join("engine-ladder.bin"),
            &ladder,
            &[],
        )
        .expect("persist ladder state");
        crate::dir_guard::ensure_existing_dir_trusted_or_private(&fx.state_dir, guard.dir_trust)
            .expect("verify existing shared state dir");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        assert_eq!(
            std::fs::metadata(&data_dir).expect("data meta").mode() & 0o777,
            0o711,
            "nested data_dir must stay 0o711 across snapshot, engine, and ladder writes"
        );
        assert_eq!(
            std::fs::metadata(&fx.state_dir).expect("state meta").mode() & 0o777,
            0o755,
            "state_dir must stay 0o755 across runtime writes"
        );
    }

    let dropbox = fx
        .state_dir
        .join(grdr_wire::hook_spool::HOOK_OFFLINE_DROPBOX_DIR);
    assert!(dropbox.is_dir(), "protected dropbox remains intact");
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn interleave_owner_buckets_prevents_canonical_and_fallback_starvation() {
    use super::protected_buckets::{BucketCandidate, BucketKind, interleave_owner_buckets};
    use std::collections::{BTreeMap, BTreeSet};

    let owner = "u-1000".to_owned();
    let tight = IngestBudget {
        max_buckets_per_owner: 4,
        max_buckets_per_pass: 64,
        ..default_test_budget()
    };

    // Case A: 1 canonical + 4 fallbacks under per_owner = 4 previously stranded fallbacks[3] forever.
    let mut grouped_a = BTreeMap::new();
    let mut buckets_a = vec![BucketCandidate {
        path: PathBuf::from("/hook-spool/u-1000"),
        owner_key: owner.clone(),
        expected_owner: None,
        kind: BucketKind::Canonical,
    }];
    for i in 0..4 {
        buckets_a.push(BucketCandidate {
            path: PathBuf::from(format!("/hook-spool/u-1000-{i:032x}")),
            owner_key: owner.clone(),
            expected_owner: None,
            kind: BucketKind::Fallback,
        });
    }
    grouped_a.insert(owner.clone(), buckets_a);
    let pass0_a: BTreeSet<PathBuf> = interleave_owner_buckets(grouped_a.clone(), None, tight, 0)
        .into_iter()
        .map(|c| c.path)
        .collect();
    let pass1_a: BTreeSet<PathBuf> = interleave_owner_buckets(grouped_a, None, tight, 1)
        .into_iter()
        .map(|c| c.path)
        .collect();
    let union_a: BTreeSet<PathBuf> = pass0_a.union(&pass1_a).cloned().collect();
    assert_eq!(
        union_a.len(),
        5,
        "all 1 canonical + 4 fallbacks covered across 2 passes"
    );

    // Case B: > per_owner canonical buckets + fallbacks under one shared owner key.
    let mut grouped_b = BTreeMap::new();
    let mut buckets_b = Vec::new();
    for i in 0..6 {
        buckets_b.push(BucketCandidate {
            path: PathBuf::from(format!("/hook-spool/shared-canon-{i:02}")),
            owner_key: owner.clone(),
            expected_owner: None,
            kind: BucketKind::Canonical,
        });
    }
    for i in 0..2 {
        buckets_b.push(BucketCandidate {
            path: PathBuf::from(format!("/hook-spool/u-1000-{i:032x}")),
            owner_key: owner.clone(),
            expected_owner: None,
            kind: BucketKind::Fallback,
        });
    }
    grouped_b.insert(owner, buckets_b);
    let pass0_b: BTreeSet<PathBuf> = interleave_owner_buckets(grouped_b.clone(), None, tight, 0)
        .into_iter()
        .map(|c| c.path)
        .collect();
    let pass1_b: BTreeSet<PathBuf> = interleave_owner_buckets(grouped_b, None, tight, 1)
        .into_iter()
        .map(|c| c.path)
        .collect();
    let union_b: BTreeSet<PathBuf> = pass0_b.union(&pass1_b).cloned().collect();
    assert_eq!(
        union_b.len(),
        8,
        "all 6 canonicals + 2 fallbacks covered across 2 passes"
    );
}

#[test]
fn plan_protected_candidates_multi_pass_traverses_past_max_scan_entries() {
    use super::protected_buckets::{DropboxScanCursor, plan_protected_candidates};
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
    use grdr_peer_os::hook_spool_fs::{
        current_spool_principal_key, prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
    };
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_SPOOL_FILE, generate_protected_fallback_bucket_name,
    };
    use std::collections::BTreeSet;
    use std::io::Write as _;

    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let principal = current_spool_principal_key().expect("principal");

    for i in 0..12 {
        let junk = dropbox.join(format!("000-foreign-junk-{i:02}"));
        std::fs::create_dir(&junk).expect("create junk dir");
        std::fs::write(junk.join("occupier.txt"), b"keep").expect("keep non-empty junk");
    }

    let mut expected_buckets = BTreeSet::new();
    for i in 0..3 {
        let fb = generate_protected_fallback_bucket_name(&principal).expect("fb");
        let bdir = dropbox.join(fb);
        let _d = prepare_hook_offline_spool_dir(true, Some(&dropbox), &bdir).expect("prep");
        let mut f = open_nofollow_file(
            &bdir.join(HOOK_OFFLINE_SPOOL_FILE),
            OpenNofollowAccess::AppendCreate,
            0o600,
        )
        .expect("open spool");
        set_offline_spool_file_mode(&f, true, Some(&dropbox)).expect("acl");
        writeln!(f, "{}", shim_line(900 + i, "allow")).expect("write");
        expected_buckets.insert(bdir);
    }

    let scan_capped = IngestBudget {
        max_scan_entries: 4,
        max_buckets_per_owner: 10,
        max_buckets_per_pass: 10,
        pass_budget_ms: 10_000,
        ..default_test_budget()
    };
    let mut cursor = DropboxScanCursor::default();
    let mut discovered = BTreeSet::new();
    let generous_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    for _ in 0..5 {
        let pass = plan_protected_candidates(&dropbox, scan_capped, &mut cursor, generous_deadline)
            .expect("scan");
        assert!(pass.len() <= 4);
        for candidate in pass {
            discovered.insert(candidate.path);
        }
        if discovered == expected_buckets && cursor.cycle() >= 1 {
            break;
        }
    }
    assert_eq!(discovered, expected_buckets);
    assert!(cursor.cycle() >= 1);

    let mut sweep_cursor = DropboxScanCursor::default();
    for _ in 0..6 {
        let _ = ingest_hook_offline_sweep_with_budget_and_cursor(
            &fx.state,
            &fx.state_dir,
            scan_capped,
            &mut sweep_cursor,
        )
        .expect("bounded multi-pass sweep");
    }
    assert_eq!(fx.of_type(RECORD_TYPE).len(), 3);
    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn protected_scheduler_cadence_rotates_and_reaps_across_multiple_passes() {
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
    use grdr_peer_os::hook_spool_fs::{
        current_spool_principal_key, prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
    };
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_DROPBOX_DIR, HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_SPOOL_LOCK_FILE,
        generate_protected_fallback_bucket_name, offline_spool_dir,
    };
    use grdr_wire::peer_auth::Profile;
    use std::io::Write as _;

    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let principal = current_spool_principal_key().expect("principal");

    let canonical = offline_spool_dir(Profile::Protected, &fx.state_dir, Some(&principal));
    let _cdir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &canonical).expect("prep");
    let mut cspool = open_nofollow_file(
        &canonical.join(HOOK_OFFLINE_SPOOL_FILE),
        OpenNofollowAccess::AppendCreate,
        0o600,
    )
    .expect("open c spool");
    set_offline_spool_file_mode(&cspool, true, Some(&dropbox)).expect("acl c spool");
    writeln!(cspool, "{}", shim_line(1, "block")).expect("write c");
    drop(cspool);
    let clock = open_nofollow_file(
        &canonical.join(HOOK_OFFLINE_SPOOL_LOCK_FILE),
        OpenNofollowAccess::ReadWriteCreate,
        0o600,
    )
    .expect("open c lock");
    set_offline_spool_file_mode(&clock, true, Some(&dropbox)).expect("acl c lock");
    clock.lock().expect("lock canonical");

    let empty_fb =
        dropbox.join(generate_protected_fallback_bucket_name(&principal).expect("empty"));
    let _edir =
        prepare_hook_offline_spool_dir(true, Some(&dropbox), &empty_fb).expect("prep empty");

    let mut fallback_dirs = Vec::new();
    for i in 0..6 {
        let fb = dropbox.join(generate_protected_fallback_bucket_name(&principal).expect("fb"));
        let _fdir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &fb).expect("prep fb");
        let mut spool = open_nofollow_file(
            &fb.join(HOOK_OFFLINE_SPOOL_FILE),
            OpenNofollowAccess::AppendCreate,
            0o600,
        )
        .expect("open fb");
        set_offline_spool_file_mode(&spool, true, Some(&dropbox)).expect("acl fb");
        writeln!(spool, "{}", shim_line(10 + i, "allow")).expect("write fb");
        fallback_dirs.push(fb);
    }

    let mut scheduler = crate::runtime_loops::SchedulerCadence::new("dev-prot-e2e");
    scheduler.tick_with_ingest_budget(1, &fx.state, &fx.state_dir, default_test_budget());
    scheduler.finish_hook_spool_ingest();
    let sealed_after_pass0 = fx.of_type(RECORD_TYPE).len();
    // Production pass_budget_ms (2s) can stop pass 0 early on loaded Windows runners.
    assert!(
        (1..=3).contains(&sealed_after_pass0),
        "pass 0 probes locked canonical + 3 fallback slots, sealed {sealed_after_pass0}"
    );

    let mut next_tick = 31u64;
    for _ in 0..6 {
        scheduler.tick_with_ingest_budget(
            next_tick,
            &fx.state,
            &fx.state_dir,
            default_test_budget(),
        );
        scheduler.finish_hook_spool_ingest();
        next_tick = next_tick.saturating_add(30);
        if fx.of_type(RECORD_TYPE).len() == 6
            && !empty_fb.exists()
            && fallback_dirs.iter().all(|fb| !fb.exists())
        {
            break;
        }
    }
    assert_eq!(
        fx.of_type(RECORD_TYPE).len(),
        6,
        "multi-pass cadence rotates through and drains all 6 fallback buckets"
    );
    assert!(!empty_fb.exists(), "orphaned empty fallback reaped");
    for fb in &fallback_dirs {
        assert!(
            !fb.exists(),
            "fallback bucket {} reaped after drain",
            fb.display()
        );
    }

    clock.unlock().expect("release canonical lock");
    drop(clock);
    scheduler.tick_with_ingest_budget(next_tick, &fx.state, &fx.state_dir, default_test_budget());
    scheduler.finish();
    assert_eq!(
        fx.of_type(RECORD_TYPE).len(),
        7,
        "unlocked canonical sealed on next pass"
    );
    assert!(canonical.exists(), "canonical bucket directory remains");

    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn plan_protected_candidates_rejects_symlink_or_junction_ancestor_on_root() {
    use super::protected_buckets::{DropboxScanCursor, plan_protected_candidates};
    use std::time::{Duration, Instant};

    let fx = new_protected_fixture();
    let link_parent = fx.base.join("symlink-parent");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&fx.state_dir, &link_parent).expect("create symlink parent");
    }
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link_parent)
            .arg(&fx.state_dir)
            .status()
            .expect("run mklink /J");
        assert!(status.success(), "mklink /J failed: {status}");
    }

    let linked_dropbox = link_parent.join(grdr_wire::hook_spool::HOOK_OFFLINE_DROPBOX_DIR);
    let mut cursor = DropboxScanCursor::default();
    let deadline = Instant::now() + Duration::from_secs(10);
    let err = plan_protected_candidates(
        &linked_dropbox,
        default_test_budget(),
        &mut cursor,
        deadline,
    )
    .expect_err("ancestor symlink or junction on root must fail");
    assert!(err.contains("GRDR-DAEM-0002"), "{err}");
    assert_eq!(cursor.cycle(), 0);

    let _ = std::fs::remove_dir_all(&fx.base);
}

#[test]
fn plan_protected_candidates_respects_expired_deadline_without_advancing_cursor() {
    use super::protected_buckets::{
        BucketCandidate, DropboxScanCursor, plan_protected_candidates, scan_dropbox_chunk,
    };
    use grdr_peer_os::hook_spool_fs::{
        current_spool_principal_key, prepare_hook_offline_spool_dir,
    };
    use grdr_wire::hook_spool::{
        HOOK_OFFLINE_DROPBOX_DIR, generate_protected_fallback_bucket_name,
    };
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    let fx = new_protected_fixture();
    let dropbox = fx.state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
    let principal = current_spool_principal_key().expect("principal");
    for _ in 0..4 {
        let fb = generate_protected_fallback_bucket_name(&principal).expect("fb");
        let bdir = dropbox.join(fb);
        let _d = prepare_hook_offline_spool_dir(true, Some(&dropbox), &bdir).expect("prep");
    }

    let mut raw_entries = std::fs::read_dir(&dropbox).expect("read_dir");
    let mut grouped: BTreeMap<String, Vec<BucketCandidate>> = BTreeMap::new();
    let expired = Instant::now();
    let (scanned, hit_eof) = scan_dropbox_chunk(&mut raw_entries, 10, expired, &mut grouped);
    assert_eq!(
        scanned, 0,
        "expired deadline stops scan_dropbox_chunk before iterating"
    );
    assert!(!hit_eof);
    assert!(grouped.is_empty());

    let mut cursor = DropboxScanCursor::default();
    let empty_pass =
        plan_protected_candidates(&dropbox, default_test_budget(), &mut cursor, expired)
            .expect("expired deadline yields empty");
    assert!(empty_pass.is_empty());
    assert_eq!(cursor.cycle(), 0);
    assert!(matches!(cursor, DropboxScanCursor::AtStart { cycle: 0 }));

    let active_deadline = Instant::now() + Duration::from_secs(10);
    let partial_budget = IngestBudget {
        max_scan_entries: 2,
        ..default_test_budget()
    };
    let first_two =
        plan_protected_candidates(&dropbox, partial_budget, &mut cursor, active_deadline)
            .expect("partial scan");
    assert_eq!(first_two.len(), 2);
    assert!(matches!(
        cursor,
        DropboxScanCursor::Scanning { cycle: 0, .. }
    ));

    let expired_resume =
        plan_protected_candidates(&dropbox, partial_budget, &mut cursor, Instant::now())
            .expect("expired mid-scan yields empty");
    assert!(expired_resume.is_empty());
    assert!(
        matches!(cursor, DropboxScanCursor::Scanning { cycle: 0, .. }),
        "expired deadline mid-scan preserves Scanning cursor without advancing ReadDir"
    );

    let rest = plan_protected_candidates(&dropbox, partial_budget, &mut cursor, active_deadline)
        .expect("resume after expired pass");
    assert_eq!(
        rest.len(),
        2,
        "resuming after expired deadline must yield the remaining 2 buckets"
    );

    let _ = std::fs::remove_dir_all(&fx.base);
}
