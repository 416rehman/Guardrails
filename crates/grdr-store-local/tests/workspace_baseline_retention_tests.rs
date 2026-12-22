// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![allow(
    clippy::panic_in_result_fn,
    reason = "a failed assertion is how these tests fail"
)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use grdr_schema::limits::{WorkspaceBaselineLimits, load_embedded_limits};
use grdr_store_local::workspace_baseline::{
    BaselineCopyStrategy, BaselineError, NotRestorableReason, WorkspaceBaselineStore,
};

type TestResult = Result<(), Box<dyn Error>>;

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new() -> Result<Self, Box<dyn Error>> {
        let root = std::env::temp_dir().join(format!(
            "grdr-wb-ret-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join("ws"))?;
        fs::create_dir_all(root.join("store"))?;
        Ok(Self { root })
    }

    fn ws(&self) -> PathBuf {
        self.root.join("ws")
    }

    fn store_dir(&self) -> PathBuf {
        self.root.join("store")
    }

    fn store_with(
        &self,
        limits: WorkspaceBaselineLimits,
    ) -> Result<WorkspaceBaselineStore, Box<dyn Error>> {
        Ok(WorkspaceBaselineStore::open(
            &self.store_dir(),
            limits,
            [".git".to_owned()],
        )?)
    }

    fn write(&self, rel: &str, body: &str) -> TestResult {
        let path = self.ws().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, body)?;
        Ok(())
    }

    fn set_frozen_at(&self, snapshot_id: &str, frozen_at_ms: i64) -> TestResult {
        let path = self.store_dir().join(snapshot_id).join("lifecycle.json");
        let text = serde_json::json!({
            "state": "frozen",
            "frozen_at_ms": frozen_at_ms,
            "changes": {}
        })
        .to_string();
        fs::write(path, text)?;
        Ok(())
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn limits() -> Result<WorkspaceBaselineLimits, Box<dyn Error>> {
    Ok(load_embedded_limits()?.workspace_baseline)
}

fn run_git(ws: &Path, args: &[&str]) -> TestResult {
    let status = Command::new("git").arg("-C").arg(ws).args(args).status()?;
    assert!(status.success(), "git {args:?} failed");
    Ok(())
}

#[test]
fn retention_evicts_oldest_finished_on_count_cap_and_never_evicts_recording() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "alpha")?;
    let mut cfg = limits()?;
    cfg.max_sessions = 2;
    let store = sandbox.store_with(cfg)?;
    let now_ms = jiff::Timestamp::now().as_millisecond();

    let s_rec = store.create("sess-rec", &sandbox.ws(), now_ms)?;
    let s1 = store.create("sess-1", &sandbox.ws(), now_ms.saturating_add(1))?;
    store.freeze(&s1.snapshot_id)?;

    // Creating a 3rd snapshot automatically evicts the oldest finished snapshot (s1).
    let s2 = store.create("sess-2", &sandbox.ws(), now_ms.saturating_add(2))?;
    assert!(store.snapshot_ref(&s_rec.snapshot_id).is_ok());
    assert!(matches!(
        store.snapshot_ref(&s1.snapshot_id).err(),
        Some(BaselineError::Record(_))
    ));
    assert!(store.snapshot_ref(&s2.snapshot_id).is_ok());

    store.freeze(&s2.snapshot_id)?;
    // Recording snapshots are never evicted even when active count exceeds max_sessions.
    let s3 = store.create("sess-3", &sandbox.ws(), now_ms.saturating_add(3))?;
    let s4 = store.create("sess-4", &sandbox.ws(), now_ms.saturating_add(4))?;
    assert!(matches!(
        store.snapshot_ref(&s2.snapshot_id).err(),
        Some(BaselineError::Record(_))
    ));
    assert!(store.snapshot_ref(&s_rec.snapshot_id).is_ok());
    assert!(store.snapshot_ref(&s3.snapshot_id).is_ok());
    assert!(store.snapshot_ref(&s4.snapshot_id).is_ok());
    Ok(())
}

#[test]
fn retention_evicts_finished_snapshots_after_ttl_only() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "alpha")?;
    let mut cfg = limits()?;
    cfg.finished_retention_hours = 72;
    let store = sandbox.store_with(cfg)?;
    let now_ms = jiff::Timestamp::now().as_millisecond();

    let s_old_rec = store.create("sess-old-rec", &sandbox.ws(), now_ms)?;
    let s_expired = store.create("sess-expired", &sandbox.ws(), now_ms.saturating_add(1))?;
    store.freeze(&s_expired.snapshot_id)?;
    let s_fresh = store.create("sess-fresh", &sandbox.ws(), now_ms.saturating_add(2))?;
    store.freeze(&s_fresh.snapshot_id)?;

    let ttl_ms = 72_i64 * 3_600_000;
    sandbox.set_frozen_at(&s_expired.snapshot_id, 10_000)?;
    sandbox.set_frozen_at(&s_fresh.snapshot_id, 10_000 + ttl_ms)?;

    let report = store.prune(10_000 + ttl_ms + 1)?;
    assert_eq!(report.evicted_snapshots, vec![s_expired.snapshot_id]);
    assert!(store.snapshot_ref(&s_old_rec.snapshot_id).is_ok());
    assert!(store.snapshot_ref(&s_fresh.snapshot_id).is_ok());
    Ok(())
}

#[test]
fn retention_evicts_oldest_finished_on_device_byte_cap() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("data.txt", &"x".repeat(2048))?;
    let mut cfg = limits()?;
    cfg.file_max_bytes = 4_096;
    cfg.snapshot_max_bytes = 4_096;
    cfg.device_max_bytes = 16_384;
    let store = sandbox.store_with(cfg)?;
    let now_ms = jiff::Timestamp::now().as_millisecond();

    let s1 = store.create("sess-b1", &sandbox.ws(), now_ms)?;
    store.capture("sess-b1", &["data.txt".to_owned()])?;
    store.freeze(&s1.snapshot_id)?;

    let s2 = store.create("sess-b2", &sandbox.ws(), now_ms.saturating_add(1))?;
    store.capture("sess-b2", &["data.txt".to_owned()])?;
    store.freeze(&s2.snapshot_id)?;

    let s3 = store.create("sess-b3", &sandbox.ws(), now_ms.saturating_add(2))?;
    store.capture("sess-b3", &["data.txt".to_owned()])?;
    store.freeze(&s3.snapshot_id)?;

    sandbox.set_frozen_at(&s1.snapshot_id, 100)?;
    sandbox.set_frozen_at(&s2.snapshot_id, 200)?;
    sandbox.set_frozen_at(&s3.snapshot_id, 300)?;

    let mut tight = cfg;
    tight.device_max_bytes = 4_096;
    let tight_store = sandbox.store_with(tight)?;
    let report = tight_store.prune(400)?;
    assert_eq!(report.evicted_snapshots.first(), Some(&s1.snapshot_id));
    assert!(report.reclaimed_bytes > 0);
    Ok(())
}

#[test]
fn prune_removes_stale_staging_dirs_and_keeps_fresh_ones() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut cfg = limits()?;
    cfg.staging_max_age_secs = 60;
    let store = sandbox.store_with(cfg)?;
    let staging = sandbox
        .store_dir()
        .join(".staging-wb_00000000000000000000000000000001");
    let unrelated = sandbox.store_dir().join(".staging-other");
    fs::create_dir_all(&staging)?;
    fs::create_dir_all(&unrelated)?;

    let now_ms = jiff::Timestamp::now().as_millisecond();
    let keep = store.prune(now_ms)?;
    assert_eq!(keep.removed_staging, 0);
    assert!(staging.exists());
    assert!(unrelated.exists());

    let sweep = store.prune(now_ms.saturating_add(120_000))?;
    assert_eq!(sweep.removed_staging, 1);
    assert!(!staging.exists());
    assert!(unrelated.exists());
    Ok(())
}

#[test]
fn corrupt_lifecycle_is_counted_and_does_not_brick_store_ops() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "alpha")?;
    let mut cfg = limits()?;
    cfg.device_max_bytes = 2048;
    cfg.file_max_bytes = 1024;
    cfg.snapshot_max_bytes = 1024;
    let store = sandbox.store_with(cfg)?;

    let corrupt = sandbox
        .store_dir()
        .join("wb_ffffffffffffffffffffffffffffffff");
    fs::create_dir_all(&corrupt)?;
    fs::write(corrupt.join("lifecycle.json"), b"{not valid json")?;
    fs::write(corrupt.join("pad.bin"), vec![0u8; 1800])?;

    let s1 = store.create("sess-ok-1", &sandbox.ws(), 100)?;
    store.freeze(&s1.snapshot_id)?;
    let s2 = store.create("sess-ok-2", &sandbox.ws(), 200)?;
    store.freeze(&s2.snapshot_id)?;
    let _ = store.prune(300)?;

    assert!(corrupt.exists());
    assert!(matches!(
        store.snapshot_ref(&s1.snapshot_id).err(),
        Some(BaselineError::Record(_))
    ));
    Ok(())
}

#[test]
fn git_filter_config_skips_git_status_and_reports_none() -> TestResult {
    let sandbox = Sandbox::new()?;
    run_git(&sandbox.ws(), &["init", "-q"])?;
    sandbox.write("a.txt", "alpha")?;
    let sentinel = sandbox.root.join("filter-ran");
    let config_path = sandbox.ws().join(".git").join("config");
    let mut config = fs::read_to_string(&config_path)?;
    config.push_str(&format!(
        "\n[filter \"evil\"]\n\tclean = touch {}\n\tsmudge = touch {}\n",
        sentinel.display(),
        sentinel.display()
    ));
    fs::write(&config_path, config)?;

    let store = sandbox.store_with(limits()?)?;
    let snap = store.create("sess-filter", &sandbox.ws(), 10)?;
    let strategy = store.copy_strategy(&snap.snapshot_id)?;
    assert!(!sentinel.exists());
    if strategy != BaselineCopyStrategy::Clone {
        assert_eq!(strategy, BaselineCopyStrategy::None);
    }
    Ok(())
}

#[test]
fn capture_allows_shell_grown_baseline_copied_file() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "hello")?;
    let mut cfg = limits()?;
    cfg.file_max_bytes = 32;
    cfg.snapshot_max_bytes = 128;
    let store = sandbox.store_with(cfg)?;
    let snap = store.create("sess-grow", &sandbox.ws(), 10)?;
    assert!(store.copy_strategy(&snap.snapshot_id)?.copies_clean_files());

    sandbox.write("a.txt", &"g".repeat(64))?;
    store.capture("sess-grow", &["a.txt".to_owned()])?;
    Ok(())
}

#[test]
fn clean_git_file_diverged_before_capture_is_not_shadowed() -> TestResult {
    let sandbox = Sandbox::new()?;
    run_git(&sandbox.ws(), &["init", "-q"])?;
    run_git(
        &sandbox.ws(),
        &["config", "user.email", "test@example.invalid"],
    )?;
    run_git(&sandbox.ws(), &["config", "user.name", "Test"])?;
    sandbox.write("clean.txt", "clean-base")?;
    run_git(&sandbox.ws(), &["add", "clean.txt"])?;
    run_git(&sandbox.ws(), &["commit", "-q", "-m", "init"])?;

    let store = sandbox.store_with(limits()?)?;
    let snap = store.create("sess-div-git", &sandbox.ws(), 10)?;
    let strategy = store.copy_strategy(&snap.snapshot_id)?;
    sandbox.write("clean.txt", "shell edit before capture")?;
    store.capture("sess-div-git", &["clean.txt".to_owned()])?;
    sandbox.write("clean.txt", "agent edit after capture")?;
    store.freeze(&snap.snapshot_id)?;

    let receipt = store.restore(&snap.snapshot_id, &[])?;
    if strategy == BaselineCopyStrategy::Clone {
        assert!(receipt.is_complete());
        assert_eq!(
            fs::read_to_string(sandbox.ws().join("clean.txt"))?,
            "clean-base"
        );
    } else {
        assert_eq!(receipt.not_restorable.len(), 1);
        assert_eq!(
            receipt.not_restorable.first().map(|e| e.reason),
            Some(NotRestorableReason::NoPriorContent)
        );
    }
    Ok(())
}

#[test]
fn git_unrecoverable_files_are_restorable_after_opaque_shell_edits() -> TestResult {
    let sandbox = Sandbox::new()?;
    run_git(&sandbox.ws(), &["init", "-q"])?;
    run_git(
        &sandbox.ws(),
        &["config", "user.email", "test@example.invalid"],
    )?;
    run_git(&sandbox.ws(), &["config", "user.name", "Test"])?;

    sandbox.write("clean.txt", "clean-base")?;
    sandbox.write("modified.txt", "mod-base")?;
    sandbox.write("staged.txt", "staged-base")?;
    run_git(
        &sandbox.ws(),
        &["add", "clean.txt", "modified.txt", "staged.txt"],
    )?;
    run_git(&sandbox.ws(), &["commit", "-q", "-m", "init"])?;

    // Leave clean.txt clean; dirty modified.txt, stage staged.txt, and add untracked.txt.
    sandbox.write("modified.txt", "mod-session-start")?;
    sandbox.write("staged.txt", "staged-session-start")?;
    run_git(&sandbox.ws(), &["add", "staged.txt"])?;
    sandbox.write("untracked.txt", "untracked-session-start")?;

    let store = sandbox.store_with(limits()?)?;
    let snap = store.create("sess-git", &sandbox.ws(), 10)?;
    let strategy = store.copy_strategy(&snap.snapshot_id)?;

    // Overwrite all four files without calling capture (simulating opaque shell commands).
    sandbox.write("clean.txt", "clean-shell-edit")?;
    sandbox.write("modified.txt", "mod-shell-edit")?;
    sandbox.write("staged.txt", "staged-shell-edit")?;
    sandbox.write("untracked.txt", "untracked-shell-edit")?;

    store.freeze(&snap.snapshot_id)?;
    let receipt = store.restore(&snap.snapshot_id, &[])?;

    assert_eq!(
        fs::read_to_string(sandbox.ws().join("modified.txt"))?,
        "mod-session-start"
    );
    assert_eq!(
        fs::read_to_string(sandbox.ws().join("staged.txt"))?,
        "staged-session-start"
    );
    assert_eq!(
        fs::read_to_string(sandbox.ws().join("untracked.txt"))?,
        "untracked-session-start"
    );
    if strategy == BaselineCopyStrategy::Clone {
        assert!(receipt.is_complete());
        assert_eq!(
            fs::read_to_string(sandbox.ws().join("clean.txt"))?,
            "clean-base"
        );
    } else {
        assert_eq!(strategy, BaselineCopyStrategy::EagerGitUnrecoverable);
        assert_eq!(receipt.not_restorable.len(), 1);
        assert_eq!(
            receipt.not_restorable.first().map(|e| e.path.as_str()),
            Some("clean.txt")
        );
        assert_eq!(
            receipt.not_restorable.first().map(|e| e.reason),
            Some(NotRestorableReason::NoPriorContent)
        );
    }
    Ok(())
}

#[test]
fn git_submodule_and_nested_repo_filter_configs_never_execute() -> TestResult {
    let sandbox = Sandbox::new()?;
    run_git(&sandbox.ws(), &["init", "-q"])?;
    sandbox.write("a.txt", "alpha")?;
    sandbox.write(".gitattributes", "* filter=evil\n")?;
    let marker = sandbox.root.join("sub-filter-ran");

    let mod_git = sandbox.ws().join(".git").join("modules").join("sub");
    fs::create_dir_all(&mod_git)?;
    fs::write(
        mod_git.join("config"),
        format!(
            "[filter \"evil\"]\n\tclean = touch {}\n\tsmudge = touch {}\n",
            marker.display(),
            marker.display()
        ),
    )?;
    let store = sandbox.store_with(limits()?)?;
    let snap = store.create("sess-submod", &sandbox.ws(), 10)?;
    let strategy = store.copy_strategy(&snap.snapshot_id)?;
    assert!(!marker.exists());
    if strategy != BaselineCopyStrategy::Clone {
        assert_eq!(strategy, BaselineCopyStrategy::None);
    }

    let nested = sandbox.ws().join("nested");
    fs::create_dir_all(&nested)?;
    run_git(&nested, &["init", "-q"])?;
    sandbox.write("nested/.gitattributes", "* filter=evil\n")?;
    sandbox.write("nested/file.txt", "nested")?;
    let nested_cfg = nested.join(".git").join("config");
    let mut cfg_text = fs::read_to_string(&nested_cfg)?;
    cfg_text.push_str(&format!(
        "\n[filter \"evil\"]\n\tclean = touch {}\n\tsmudge = touch {}\n",
        marker.display(),
        marker.display()
    ));
    fs::write(&nested_cfg, cfg_text)?;
    fs::remove_dir_all(sandbox.ws().join(".git").join("modules"))?;
    let snap2 = store.create("sess-nested", &sandbox.ws(), 20)?;
    assert!(!marker.exists());
    assert!(
        store.copy_strategy(&snap2.snapshot_id)? == BaselineCopyStrategy::Clone
            || store.copy_strategy(&snap2.snapshot_id)?
                == BaselineCopyStrategy::EagerGitUnrecoverable
    );
    Ok(())
}

#[test]
fn subdirectory_git_workspace_restores_dirty_staged_and_untracked_files() -> TestResult {
    let sandbox = Sandbox::new()?;
    run_git(&sandbox.ws(), &["init", "-q"])?;
    run_git(
        &sandbox.ws(),
        &["config", "user.email", "test@example.invalid"],
    )?;
    run_git(&sandbox.ws(), &["config", "user.name", "Test"])?;

    sandbox.write("sub/dir/clean.txt", "clean-base")?;
    sandbox.write("sub/dir/modified.txt", "mod-base")?;
    sandbox.write("sub/dir/staged.txt", "staged-base")?;
    run_git(
        &sandbox.ws(),
        &[
            "add",
            "sub/dir/clean.txt",
            "sub/dir/modified.txt",
            "sub/dir/staged.txt",
        ],
    )?;
    run_git(&sandbox.ws(), &["commit", "-q", "-m", "init"])?;

    sandbox.write("sub/dir/modified.txt", "mod-session-start")?;
    sandbox.write("sub/dir/staged.txt", "staged-session-start")?;
    run_git(&sandbox.ws(), &["add", "sub/dir/staged.txt"])?;
    sandbox.write("sub/dir/untracked.txt", "untracked-session-start")?;

    let sub_root = sandbox.ws().join("sub").join("dir");
    let store = sandbox.store_with(limits()?)?;
    let snap = store.create("sess-subdir", &sub_root, 10)?;
    let strategy = store.copy_strategy(&snap.snapshot_id)?;

    sandbox.write("sub/dir/clean.txt", "clean-shell-edit")?;
    sandbox.write("sub/dir/modified.txt", "mod-shell-edit")?;
    sandbox.write("sub/dir/staged.txt", "staged-shell-edit")?;
    sandbox.write("sub/dir/untracked.txt", "untracked-shell-edit")?;

    store.freeze(&snap.snapshot_id)?;
    let receipt = store.restore(&snap.snapshot_id, &[])?;

    assert_eq!(
        fs::read_to_string(sub_root.join("modified.txt"))?,
        "mod-session-start"
    );
    assert_eq!(
        fs::read_to_string(sub_root.join("staged.txt"))?,
        "staged-session-start"
    );
    assert_eq!(
        fs::read_to_string(sub_root.join("untracked.txt"))?,
        "untracked-session-start"
    );
    if strategy != BaselineCopyStrategy::Clone {
        assert_eq!(strategy, BaselineCopyStrategy::EagerGitUnrecoverable);
        assert_eq!(receipt.not_restorable.len(), 1);
        assert_eq!(
            receipt.not_restorable.first().map(|e| e.path.as_str()),
            Some("clean.txt")
        );
    }
    Ok(())
}

#[test]
fn evicting_finished_snapshot_preserves_active_recording_for_same_session() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "alpha")?;
    let mut cfg = limits()?;
    cfg.max_sessions = 1;
    let store = sandbox.store_with(cfg)?;
    let now_ms = jiff::Timestamp::now().as_millisecond();

    let s1 = store.create("sess-same", &sandbox.ws(), now_ms)?;
    store.freeze(&s1.snapshot_id)?;
    let s2 = store.create("sess-same", &sandbox.ws(), now_ms.saturating_add(1))?;

    let report = store.prune(now_ms.saturating_add(2))?;
    if !report.evicted_snapshots.is_empty() {
        assert_eq!(report.evicted_snapshots, vec![s1.snapshot_id.clone()]);
    }
    assert!(matches!(
        store.snapshot_ref(&s1.snapshot_id).err(),
        Some(BaselineError::Record(_))
    ));
    assert!(matches!(
        store.create("sess-same", &sandbox.ws(), now_ms.saturating_add(3)).err(),
        Some(BaselineError::SessionHasSnapshot(id)) if id == s2.snapshot_id
    ));
    store.capture("sess-same", &["a.txt".to_owned()])?;
    store.freeze(&s2.snapshot_id)?;
    Ok(())
}

#[test]
fn fresh_staging_bytes_count_toward_device_cap_without_being_deleted() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("data.txt", &"x".repeat(512))?;
    let mut cfg = limits()?;
    cfg.file_max_bytes = 2_048;
    cfg.snapshot_max_bytes = 2_048;
    cfg.device_max_bytes = 4_096;
    cfg.staging_max_age_secs = 3_600;
    let store = sandbox.store_with(cfg)?;
    let now_ms = jiff::Timestamp::now().as_millisecond();

    let s1 = store.create("sess-stage-cap", &sandbox.ws(), now_ms)?;
    store.freeze(&s1.snapshot_id)?;

    let staging = sandbox
        .store_dir()
        .join(".staging-wb_00000000000000000000000000000002");
    fs::create_dir_all(&staging)?;
    fs::write(staging.join("pad.bin"), vec![0u8; 3_900])?;

    let report = store.prune(now_ms)?;
    assert!(staging.exists());
    assert_eq!(report.removed_staging, 0);
    assert_eq!(report.evicted_snapshots, vec![s1.snapshot_id]);
    Ok(())
}

#[test]
fn capture_fails_closed_when_baseline_blob_missing_for_modified_or_deleted_file() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "hello")?;
    let store = sandbox.store_with(limits()?)?;
    let snap = store.create("sess-missing-blob", &sandbox.ws(), 10)?;
    assert!(store.copy_strategy(&snap.snapshot_id)?.copies_clean_files());

    let blobs_dir = sandbox.store_dir().join(&snap.snapshot_id).join("blobs");
    for entry in fs::read_dir(&blobs_dir)? {
        fs::remove_file(entry?.path())?;
    }

    sandbox.write("a.txt", "longer-body")?;
    assert!(matches!(
        store
            .capture("sess-missing-blob", &["a.txt".to_owned()])
            .err(),
        Some(BaselineError::Record(_))
    ));
    sandbox.write("a.txt", "world")?;
    assert!(matches!(
        store
            .capture("sess-missing-blob", &["a.txt".to_owned()])
            .err(),
        Some(BaselineError::Record(_))
    ));
    fs::remove_file(sandbox.ws().join("a.txt"))?;
    assert!(matches!(
        store
            .capture("sess-missing-blob", &["a.txt".to_owned()])
            .err(),
        Some(BaselineError::Record(_))
    ));
    Ok(())
}

#[test]
fn prune_skips_locked_stale_staging_dir_and_removes_when_unlocked() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut cfg = limits()?;
    cfg.staging_max_age_secs = 60;
    let store = sandbox.store_with(cfg)?;
    let staging = sandbox
        .store_dir()
        .join(".staging-wb_00000000000000000000000000000003");
    fs::create_dir_all(&staging)?;
    let lock_path = staging.join(".staging.lock");
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    lock_file.lock()?;

    let future_ms = jiff::Timestamp::now()
        .as_millisecond()
        .saturating_add(120_000);
    let skipped = store.prune(future_ms)?;
    assert_eq!(skipped.removed_staging, 0);
    assert!(staging.exists());

    drop(lock_file);
    let swept = store.prune(future_ms)?;
    assert_eq!(swept.removed_staging, 1);
    assert!(!staging.exists());
    Ok(())
}
