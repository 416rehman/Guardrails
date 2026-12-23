// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![allow(
    clippy::panic_in_result_fn,
    reason = "a failed assertion is how these tests fail"
)]

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use grdr_ports::BaselineLifecycle;
use grdr_schema::limits::{WorkspaceBaselineLimits, load_embedded_limits};
use grdr_store_local::workspace_baseline::{
    BaselineError, NotRestorableReason, WorkspaceBaselineStore,
};

type TestResult = Result<(), Box<dyn Error>>;

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new() -> Result<Self, Box<dyn Error>> {
        let root = std::env::temp_dir().join(format!(
            "grdr-wb-sec-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join("ws"))?;
        fs::create_dir_all(root.join("store"))?;
        Ok(Self { root })
    }

    fn seeded_for_link() -> Result<Self, Box<dyn Error>> {
        let sandbox = Self::new()?;
        sandbox.write("a.txt", "alpha")?;
        sandbox.write("sub/b.txt", "bravo")?;
        Ok(sandbox)
    }

    fn ws(&self) -> PathBuf {
        self.root.join("ws")
    }

    fn store_with(
        &self,
        limits: WorkspaceBaselineLimits,
    ) -> Result<WorkspaceBaselineStore, Box<dyn Error>> {
        Ok(WorkspaceBaselineStore::open(
            &self.root.join("store"),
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
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn limits() -> Result<WorkspaceBaselineLimits, Box<dyn Error>> {
    Ok(load_embedded_limits()?.workspace_baseline)
}

#[test]
fn error_codes_are_unique_and_match_display_prefix() {
    let errors = [
        BaselineError::Root("r".into()),
        BaselineError::TooManyFiles { max: 1 },
        BaselineError::BadPath("p".into()),
        BaselineError::FileTooLarge {
            path: "f".into(),
            max: 1,
        },
        BaselineError::SnapshotFull { max: 1 },
        BaselineError::NoRecordingSnapshot,
        BaselineError::WrongState {
            id: "wb_x".into(),
            actual: "a",
            needed: "b",
        },
        BaselineError::RestoreIncomplete {
            receipt_id: "rr_x".into(),
            restored: 1,
            left: 1,
        },
        BaselineError::Io("io".into()),
        BaselineError::Record("rec".into()),
        BaselineError::NotRegular("nr".into()),
        BaselineError::SessionHasSnapshot("wb_y".into()),
        BaselineError::UnsafePath("u".into()),
    ];
    let mut seen = BTreeSet::new();
    for err in &errors {
        let code = err.code();
        assert!(seen.insert(code), "duplicate code {code}");
        assert!(err.to_string().starts_with(code), "{err}");
    }
    assert_eq!(seen.len(), 13);
    assert!(seen.contains("GRDR-LSTORE-0021"));
    assert!(seen.contains("GRDR-LSTORE-0033"));
    assert!(!seen.contains("GRDR-LSTORE-0020"));
}

#[test]
fn open_rejects_invalid_limits_and_bad_session_ids() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut bad = limits()?;
    bad.file_max_bytes = 0;
    assert!(sandbox.store_with(bad).is_err());

    let mut inverted = limits()?;
    inverted.file_max_bytes = inverted.snapshot_max_bytes.saturating_add(1);
    assert!(sandbox.store_with(inverted).is_err());

    let store = sandbox.store_with(limits()?)?;
    for bad_sid in ["", "a/b", "a\\b", "bad\nid", &"s".repeat(129)] {
        let err = store.create(bad_sid, &sandbox.ws(), 10).err();
        assert!(matches!(err, Some(BaselineError::Record(_))), "{bad_sid:?}");
    }
    Ok(())
}

#[test]
fn diverged_baseline_is_not_shadowed_by_late_capture() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "original")?;
    let store = sandbox.store_with(limits()?)?;
    let snap = store.create("sess-div", &sandbox.ws(), 10)?;

    sandbox.write("a.txt", "shell edit before capture")?;
    store.capture("sess-div", &["a.txt".to_owned()])?;
    sandbox.write("a.txt", "agent edit after capture")?;
    sandbox.write("untracked.txt", "shell created")?;
    store.capture("sess-div", &["untracked.txt".to_owned()])?;
    sandbox.write("untracked.txt", "agent edit")?;

    store.freeze(&snap.snapshot_id)?;
    let copies_clean = store.copy_strategy(&snap.snapshot_id)?.copies_clean_files();
    let receipt = store.restore(&snap.snapshot_id, &[])?;
    assert!(!receipt.is_complete());
    if copies_clean {
        assert_eq!(receipt.not_restorable.len(), 1);
        assert_eq!(
            receipt.not_restorable.first().map(|e| e.path.as_str()),
            Some("untracked.txt")
        );
        assert_eq!(fs::read_to_string(sandbox.ws().join("a.txt"))?, "original");
    } else {
        assert_eq!(receipt.not_restorable.len(), 2);
        for entry in &receipt.not_restorable {
            assert_eq!(entry.reason, NotRestorableReason::NoPriorContent);
        }
        assert_eq!(
            fs::read_to_string(sandbox.ws().join("a.txt"))?,
            "agent edit after capture"
        );
    }
    assert_eq!(
        fs::read_to_string(sandbox.ws().join("untracked.txt"))?,
        "agent edit"
    );
    assert_eq!(
        store.snapshot_ref(&snap.snapshot_id)?.lifecycle,
        BaselineLifecycle::CircuitBreakerTripped
    );
    Ok(())
}

#[test]
fn snapshot_max_bytes_is_enforced_with_dedup_on_capture_and_restore() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "1234567890")?;
    sandbox.write("b.txt", "1234567890")?;
    sandbox.write("c.txt", "abcdefghij")?;
    let mut small = limits()?;
    small.file_max_bytes = 16;
    small.snapshot_max_bytes = 16;
    let store = sandbox.store_with(small)?;
    store.create("sess-cap", &sandbox.ws(), 10)?;

    store.capture("sess-cap", &["a.txt".to_owned()])?;
    // Identical content deduplicates so b.txt fits within the 16-byte cap.
    store.capture("sess-cap", &["b.txt".to_owned()])?;
    let err = store.capture("sess-cap", &["c.txt".to_owned()]).err();
    assert!(matches!(err, Some(BaselineError::SnapshotFull { .. })));
    Ok(())
}

#[test]
fn restore_enforces_snapshot_max_bytes_when_keeping_replaced_content() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "1234567890")?;
    let mut small = limits()?;
    small.file_max_bytes = 16;
    small.snapshot_max_bytes = 16;
    let store = sandbox.store_with(small)?;
    let snap = store.create("sess-rcap", &sandbox.ws(), 10)?;
    store.capture("sess-rcap", &["a.txt".to_owned()])?;
    // Distinct 10-byte replacement would push the 16-byte snapshot store to 20 bytes.
    sandbox.write("a.txt", "abcdefghij")?;
    store.freeze(&snap.snapshot_id)?;
    let receipt = store.restore(&snap.snapshot_id, &[])?;
    assert!(!receipt.is_complete());
    assert_eq!(receipt.not_restorable.len(), 1);
    assert_eq!(
        receipt.not_restorable.first().map(|e| e.reason),
        Some(NotRestorableReason::TooLargeToKeep)
    );
    assert_eq!(
        fs::read_to_string(sandbox.ws().join("a.txt"))?,
        "abcdefghij"
    );
    Ok(())
}

#[test]
fn cross_process_capture_respects_external_freeze() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "alpha")?;
    let store_a = sandbox.store_with(limits()?)?;
    let store_b = sandbox.store_with(limits()?)?;
    let snap = store_a.create("sess-xp", &sandbox.ws(), 10)?;
    store_b.freeze(&snap.snapshot_id)?;
    let err = store_a.capture("sess-xp", &["a.txt".to_owned()]).err();
    assert!(matches!(err, Some(BaselineError::NoRecordingSnapshot)));
    Ok(())
}

#[test]
fn windows_reserved_names_and_trailing_dots_are_rejected() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("ok.txt", "ok")?;
    let store = sandbox.store_with(limits()?)?;
    store.create("sess-win", &sandbox.ws(), 10)?;
    for name in ["CON", "nul.txt", "COM1", "lpt9.log", "foo.", "bar "] {
        let err = store.capture("sess-win", &[name.to_owned()]).err();
        assert!(matches!(err, Some(BaselineError::BadPath(_))), "{name}");
    }
    Ok(())
}

#[test]
fn subset_restore_keeps_partially_restored_until_all_changes_are_restored() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "alpha")?;
    sandbox.write("b.txt", "bravo")?;
    let store = sandbox.store_with(limits()?)?;
    let snap = store.create("sess-sub", &sandbox.ws(), 10)?;
    store.capture("sess-sub", &["a.txt".to_owned(), "b.txt".to_owned()])?;
    sandbox.write("a.txt", "edit-a")?;
    sandbox.write("b.txt", "edit-b")?;
    store.freeze(&snap.snapshot_id)?;

    let partial = store.restore(&snap.snapshot_id, &["a.txt".to_owned()])?;
    assert!(partial.is_complete());
    assert_eq!(
        store.snapshot_ref(&snap.snapshot_id)?.lifecycle,
        BaselineLifecycle::CircuitBreakerTripped
    );
    let lifecycle_text = fs::read_to_string(
        sandbox
            .root
            .join("store")
            .join(&snap.snapshot_id)
            .join("lifecycle.json"),
    )?;
    assert!(lifecycle_text.contains("partially_restored"));

    let full = store.restore(&snap.snapshot_id, &[])?;
    assert!(full.is_complete());
    assert_eq!(
        store.snapshot_ref(&snap.snapshot_id)?.lifecycle,
        BaselineLifecycle::Restored
    );
    Ok(())
}

#[test]
fn staging_dir_is_ignored_and_same_tick_snapshot_is_adopted() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "alpha")?;
    let staging = sandbox
        .root
        .join("store")
        .join(".staging-wb_00000000000000000000000000000000");
    fs::create_dir_all(&staging)?;
    let store_a = sandbox.store_with(limits()?)?;
    let store_b = sandbox.store_with(limits()?)?;
    // Prime store_a with a miss before store_b creates a snapshot in the same mtime tick.
    assert!(matches!(
        store_a.capture("sess-late", &["a.txt".to_owned()]).err(),
        Some(BaselineError::NoRecordingSnapshot)
    ));
    let _snap = store_b.create("sess-late", &sandbox.ws(), 10)?;
    store_a.capture("sess-late", &["a.txt".to_owned()])?;
    Ok(())
}

#[test]
fn error_messages_redact_control_chars_and_long_ids() {
    let noisy = format!("wb_{}\n{}", "a".repeat(200), "\x1b[31m");
    let err = BaselineError::SessionHasSnapshot(noisy).to_string();
    assert!(!err.contains('\n'));
    assert!(!err.contains('\x1b'));
    assert!(err.contains("..."));
}

#[cfg(unix)]
#[test]
fn restore_strips_setuid_and_setgid_bits() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new()?;
    sandbox.write("tool.sh", "#!/bin/sh\necho hi\n")?;
    let file = sandbox.ws().join("tool.sh");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o4755))?;
    let store = sandbox.store_with(limits()?)?;
    let snap = store.create("sess-mode", &sandbox.ws(), 10)?;
    store.capture("sess-mode", &["tool.sh".to_owned()])?;
    sandbox.write("tool.sh", "#!/bin/sh\necho changed\n")?;
    store.freeze(&snap.snapshot_id)?;
    let receipt = store.restore(&snap.snapshot_id, &[])?;
    assert!(receipt.is_complete());
    let mode = fs::metadata(&file)?.permissions().mode() & 0o7777;
    assert_eq!(mode, 0o0755);
    Ok(())
}

#[test]
fn create_rejects_at_snapshot_dir_limit_without_leaving_staging_dir() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.write("a.txt", "alpha")?;
    let store_dir = sandbox.root.join("store");
    for i in 0..1_024_usize {
        fs::create_dir(store_dir.join(format!("wb_{i:032x}")))?;
    }
    let store = sandbox.store_with(limits()?)?;
    let err = store
        .create("sess-full", &sandbox.ws(), 10)
        .expect_err("1025th snapshot must be rejected before staging");
    assert!(matches!(err, BaselineError::Record(_)), "got {err:?}");
    let staging_left = fs::read_dir(&store_dir)?
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().starts_with(".staging-"));
    assert!(!staging_left, "no staging dir may be created when full");
    Ok(())
}

#[test]
fn create_freeze_and_restore_enforce_file_max_bytes() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut lim = limits()?;
    lim.file_max_bytes = 64;
    lim.snapshot_max_bytes = 4_096;
    let store = sandbox.store_with(lim)?;

    let oversized = "x".repeat(128);
    sandbox.write("big.txt", &oversized)?;
    let create_err = store
        .create("sess-big", &sandbox.ws(), 10)
        .expect_err("create must reject file over file_max_bytes");
    assert!(matches!(
        create_err,
        BaselineError::FileTooLarge { max: 64, .. }
    ));

    sandbox.write("big.txt", "small")?;
    let snap = store.create("sess-big", &sandbox.ws(), 11)?;
    store.capture("sess-big", &["big.txt".to_owned()])?;
    sandbox.write("big.txt", &oversized)?;
    let freeze_err = store
        .freeze(&snap.snapshot_id)
        .expect_err("freeze must reject file over file_max_bytes");
    assert!(matches!(
        freeze_err,
        BaselineError::FileTooLarge { max: 64, .. }
    ));

    sandbox.write("big.txt", "changed")?;
    store.freeze(&snap.snapshot_id)?;
    sandbox.write("big.txt", &oversized)?;
    let receipt = store.restore(&snap.snapshot_id, &[])?;
    assert_eq!(receipt.not_restorable.len(), 1);
    assert_eq!(
        receipt.not_restorable[0].reason,
        NotRestorableReason::TooLargeToKeep
    );
    Ok(())
}

#[test]
fn scoped_restore_marks_post_freeze_symlink_changed_and_restores_siblings() -> TestResult {
    let sandbox = Sandbox::seeded_for_link()?;
    let store = sandbox.store_with(limits()?)?;
    let snap = store.create("sess-sym-scope", &sandbox.ws(), 10)?;
    store.capture(
        "sess-sym-scope",
        &["a.txt".to_owned(), "sub/b.txt".to_owned()],
    )?;
    sandbox.write("a.txt", "agent edit a")?;
    sandbox.write("sub/b.txt", "agent edit b")?;
    store.freeze(&snap.snapshot_id)?;

    let outside = sandbox.root.join("outside");
    fs::create_dir_all(&outside)?;
    fs::write(outside.join("b.txt"), "outside")?;

    #[cfg(unix)]
    {
        let target = sandbox.ws().join("sub/b.txt");
        fs::remove_file(&target)?;
        std::os::unix::fs::symlink(outside.join("b.txt"), &target)?;
    }
    #[cfg(windows)]
    {
        let sub_dir = sandbox.ws().join("sub");
        fs::remove_dir_all(&sub_dir)?;
        let out = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                sub_dir.to_str().ok_or("non-utf8 link")?,
                outside.to_str().ok_or("non-utf8 target")?,
            ])
            .output()?;
        assert!(
            out.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let receipt = store.restore(
        &snap.snapshot_id,
        &["sub/b.txt".to_owned(), "a.txt".to_owned()],
    )?;
    assert_eq!(receipt.changed_after_freeze, ["sub/b.txt"]);
    assert_eq!(receipt.restored.len(), 1);
    assert_eq!(receipt.restored[0].path, "a.txt");
    assert_eq!(fs::read_to_string(sandbox.ws().join("a.txt"))?, "alpha");
    assert_eq!(fs::read_to_string(outside.join("b.txt"))?, "outside");
    Ok(())
}
