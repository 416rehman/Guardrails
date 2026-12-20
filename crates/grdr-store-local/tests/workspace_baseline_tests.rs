// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![allow(
    clippy::panic_in_result_fn,
    reason = "a failed assertion is how these tests fail"
)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use grdr_ports::{
    BaselineLifecycle, OrgId, SingleCtx, WorkspaceBaselinePort, WorkspaceCapturePort,
};
use grdr_schema::limits::{WorkspaceBaselineLimits, load_embedded_limits};
use grdr_store_local::workspace_baseline::{
    BaselineCopyStrategy, BaselineError, NotRestorableReason, RestoreAction, WorkspaceBaselineStore,
};

type TestResult = Result<(), Box<dyn Error>>;

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new() -> Result<Self, Box<dyn Error>> {
        let root = std::env::temp_dir().join(format!(
            "grdr-wb-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join("ws"))?;
        fs::create_dir_all(root.join("store"))?;
        Ok(Self { root })
    }

    fn seeded() -> Result<Self, Box<dyn Error>> {
        let sandbox = Self::new()?;
        sandbox.write("a.txt", "alpha")?;
        sandbox.write("sub/b.txt", "bravo")?;
        sandbox.write("c.txt", "charlie")?;
        sandbox.write(".git/HEAD", "ref: main")?;
        Ok(sandbox)
    }

    fn workspace(&self) -> PathBuf {
        self.root.join("ws")
    }

    fn store(&self) -> Result<WorkspaceBaselineStore, Box<dyn Error>> {
        self.store_with(limits()?)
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
        let path = self.workspace().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, body)?;
        Ok(())
    }

    fn content(&self, rel: &str) -> Result<Option<String>, Box<dyn Error>> {
        Ok(self.tree()?.remove(rel))
    }

    fn tree(&self) -> Result<BTreeMap<String, String>, Box<dyn Error>> {
        let mut out = BTreeMap::new();
        collect(&self.workspace(), "", &mut out)?;
        Ok(out)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn collect(dir: &Path, prefix: &str, out: &mut BTreeMap<String, String>) -> TestResult {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let name = format!("{prefix}{}", file_name.to_str().ok_or("non-utf8 name")?);
        if entry.file_type()?.is_dir() {
            collect(&entry.path(), &format!("{name}/"), out)?;
        } else {
            out.insert(name, fs::read_to_string(entry.path())?);
        }
    }
    Ok(())
}

fn limits() -> Result<WorkspaceBaselineLimits, Box<dyn Error>> {
    Ok(load_embedded_limits()?.workspace_baseline)
}

fn ctx() -> Result<SingleCtx, Box<dyn Error>> {
    Ok(SingleCtx::new(OrgId::new("org_local_standalone")?))
}

fn names(paths: &[&str]) -> Vec<String> {
    paths.iter().map(|p| (*p).to_owned()).collect()
}

fn root_str(sandbox: &Sandbox) -> Result<String, Box<dyn Error>> {
    Ok(sandbox
        .workspace()
        .to_str()
        .ok_or("non-utf8 root")?
        .to_owned())
}

#[test]
fn restore_puts_the_workspace_back_to_the_snapshot() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let before = sandbox.tree()?;
    let store = sandbox.store()?;
    let snapshot = store.create_snapshot(&ctx()?, "sess-1", &root_str(&sandbox)?, 10)?;
    assert_eq!(snapshot.lifecycle, BaselineLifecycle::Active);
    assert_eq!(snapshot.file_count, 3);

    store.capture_before_write("sess-1", &names(&["a.txt", "sub/b.txt", "new.txt"]))?;
    sandbox.write("a.txt", "agent edit")?;
    fs::remove_file(sandbox.workspace().join("sub/b.txt"))?;
    sandbox.write("new.txt", "agent file")?;
    sandbox.write(".git/HEAD", "ref: agent")?;

    let frozen = store.freeze(&snapshot.snapshot_id)?;
    assert_eq!(frozen.lifecycle, BaselineLifecycle::CircuitBreakerTripped);

    let receipt = store.restore(&snapshot.snapshot_id, &[])?;
    assert!(receipt.is_complete());
    assert_eq!(receipt.restored.len(), 3);
    let removed: Vec<_> = receipt
        .restored
        .iter()
        .filter(|r| r.action == RestoreAction::Removed)
        .map(|r| r.path.as_str())
        .collect();
    assert_eq!(removed, ["new.txt"]);

    let mut expected = before;
    expected.insert(".git/HEAD".to_owned(), "ref: agent".to_owned());
    assert_eq!(sandbox.tree()?, expected);
    assert_eq!(
        store.snapshot_ref(&snapshot.snapshot_id)?.lifecycle,
        BaselineLifecycle::Restored
    );
    Ok(())
}

#[test]
fn restore_through_the_port_reports_the_receipt() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let store = sandbox.store()?;
    let snapshot = store.create_snapshot(&ctx()?, "sess-1", &root_str(&sandbox)?, 10)?;
    store.capture_before_write("sess-1", &names(&["a.txt"]))?;
    sandbox.write("a.txt", "agent edit")?;
    store.freeze(&snapshot.snapshot_id)?;

    let outcome = store.restore_snapshot(&ctx()?, &snapshot, &[])?;
    assert_eq!(outcome.restored_files, 1);
    assert_eq!(outcome.snapshot_id, snapshot.snapshot_id);
    assert!(outcome.pre_restore_backup_id.starts_with("rr_"));
    assert_eq!(outcome.verified_digest_sha256.len(), 64);
    assert_eq!(sandbox.content("a.txt")?.as_deref(), Some("alpha"));
    Ok(())
}

#[test]
fn a_change_made_after_the_freeze_is_never_overwritten() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let store = sandbox.store()?;
    let snapshot = store.create_snapshot(&ctx()?, "sess-1", &root_str(&sandbox)?, 10)?;
    store.capture_before_write("sess-1", &names(&["a.txt", "c.txt"]))?;
    sandbox.write("a.txt", "agent edit")?;
    sandbox.write("c.txt", "agent edit")?;
    store.freeze(&snapshot.snapshot_id)?;
    sandbox.write("a.txt", "person edit after freeze")?;

    let receipt = store.restore(&snapshot.snapshot_id, &[])?;
    assert_eq!(receipt.changed_after_freeze, ["a.txt"]);
    assert!(!receipt.is_complete());
    assert_eq!(
        sandbox.content("a.txt")?.as_deref(),
        Some("person edit after freeze")
    );
    assert_eq!(sandbox.content("c.txt")?.as_deref(), Some("charlie"));

    let incomplete = store.restore_snapshot(&ctx()?, &snapshot, &[]);
    assert_eq!(
        incomplete.err().map(|err| err.code),
        Some("GRDR-LSTORE-0028".to_owned())
    );
    Ok(())
}

#[test]
fn replaced_content_is_kept_before_a_restore_overwrites_it() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let store = sandbox.store()?;
    let snapshot = store.create_snapshot(&ctx()?, "sess-1", &root_str(&sandbox)?, 10)?;
    store.capture_before_write("sess-1", &names(&["a.txt"]))?;
    sandbox.write("a.txt", "agent edit")?;
    store.freeze(&snapshot.snapshot_id)?;

    let receipt = store.restore(&snapshot.snapshot_id, &[])?;
    let kept = receipt
        .restored
        .first()
        .and_then(|done| done.replaced_sha256.as_deref())
        .ok_or("restore kept nothing")?;
    let blob = sandbox
        .root
        .join("store")
        .join(&snapshot.snapshot_id)
        .join("blobs")
        .join(kept);
    assert_eq!(fs::read_to_string(blob)?, "agent edit");
    Ok(())
}

#[test]
fn only_the_first_write_is_copied() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let store = sandbox.store()?;
    let snapshot = store.create("sess-1", &sandbox.workspace(), 10)?;
    store.capture("sess-1", &names(&["a.txt"]))?;
    sandbox.write("a.txt", "first edit")?;
    store.capture("sess-1", &names(&["a.txt"]))?;
    sandbox.write("a.txt", "second edit")?;
    store.freeze(&snapshot.snapshot_id)?;
    store.restore(&snapshot.snapshot_id, &[])?;
    assert_eq!(sandbox.content("a.txt")?.as_deref(), Some("alpha"));
    Ok(())
}

#[test]
fn a_file_changed_without_capture_is_reported_not_restored() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let store = sandbox.store()?;
    let snapshot = store.create("sess-1", &sandbox.workspace(), 10)?;
    let cloned = store.copy_strategy(&snapshot.snapshot_id)? == BaselineCopyStrategy::Clone;
    sandbox.write("c.txt", "shell edit")?;
    store.freeze(&snapshot.snapshot_id)?;

    let receipt = store.restore(&snapshot.snapshot_id, &[])?;
    if cloned {
        assert!(receipt.is_complete());
        assert_eq!(sandbox.content("c.txt")?.as_deref(), Some("charlie"));
    } else {
        let entry = receipt.not_restorable.first().ok_or("nothing reported")?;
        assert_eq!(receipt.not_restorable.len(), 1);
        assert_eq!(entry.path, "c.txt");
        assert_eq!(entry.reason, NotRestorableReason::NoPriorContent);
        assert_eq!(sandbox.content("c.txt")?.as_deref(), Some("shell edit"));
    }
    Ok(())
}

#[test]
fn restore_can_be_limited_to_named_paths() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let store = sandbox.store()?;
    let snapshot = store.create("sess-1", &sandbox.workspace(), 10)?;
    store.capture("sess-1", &names(&["a.txt", "sub/b.txt"]))?;
    sandbox.write("a.txt", "agent edit")?;
    sandbox.write("sub/b.txt", "agent edit")?;
    store.freeze(&snapshot.snapshot_id)?;

    let receipt = store.restore(&snapshot.snapshot_id, &names(&["sub"]))?;
    assert_eq!(receipt.restored.len(), 1);
    assert_eq!(sandbox.content("sub/b.txt")?.as_deref(), Some("bravo"));
    assert_eq!(sandbox.content("a.txt")?.as_deref(), Some("agent edit"));

    let rest = store.restore(&snapshot.snapshot_id, &[])?;
    assert_eq!(rest.restored.len(), 1);
    assert_eq!(rest.unchanged, 1);
    assert_eq!(sandbox.content("a.txt")?.as_deref(), Some("alpha"));
    Ok(())
}

#[test]
fn restore_needs_a_frozen_snapshot_and_a_frozen_snapshot_stops_recording() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let store = sandbox.store()?;
    let snapshot = store.create("sess-1", &sandbox.workspace(), 10)?;
    let early = store.restore(&snapshot.snapshot_id, &[]).err();
    assert!(matches!(early, Some(BaselineError::WrongState { .. })));

    store.freeze(&snapshot.snapshot_id)?;
    let twice = store.freeze(&snapshot.snapshot_id).err();
    assert!(matches!(twice, Some(BaselineError::WrongState { .. })));
    let late = store.capture("sess-1", &names(&["a.txt"])).err();
    assert!(matches!(late, Some(BaselineError::NoRecordingSnapshot)));
    Ok(())
}

#[test]
fn capture_refuses_what_it_cannot_keep() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let mut small = limits()?;
    small.file_max_bytes = 32;
    let store = sandbox.store_with(small)?;
    store.create("sess-1", &sandbox.workspace(), 10)?;
    sandbox.write("big.bin", &"x".repeat(64))?;

    let too_large = store.capture("sess-1", &names(&["big.bin"])).err();
    assert!(matches!(
        too_large,
        Some(BaselineError::FileTooLarge { .. })
    ));
    for outside in ["../ws2/x", "/etc/passwd", "sub/../../x"] {
        let err = store.capture("sess-1", &names(&[outside])).err();
        assert!(matches!(err, Some(BaselineError::BadPath(_))), "{outside}");
    }
    let nothing = store.capture("sess-unknown", &names(&["a.txt"])).err();
    assert!(matches!(nothing, Some(BaselineError::NoRecordingSnapshot)));
    Ok(())
}

#[cfg(unix)]
#[test]
fn capture_refuses_a_symlink() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    std::os::unix::fs::symlink(
        sandbox.workspace().join("a.txt"),
        sandbox.workspace().join("link"),
    )?;
    let store = sandbox.store()?;
    store.create("sess-1", &sandbox.workspace(), 10)?;
    let err = store.capture("sess-1", &names(&["link"])).err();
    // paths::reject_symlink_components_under rejects leaf symlinks early as BadPath.
    assert!(matches!(err, Some(BaselineError::BadPath(_))));
    Ok(())
}

#[test]
fn excluded_names_are_outside_the_snapshot() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let store = sandbox.store()?;
    let snapshot = store.create("sess-1", &sandbox.workspace(), 10)?;
    assert_eq!(snapshot.file_count, 3);
    store.capture("sess-1", &names(&[".git/HEAD"]))?;
    sandbox.write(".git/HEAD", "ref: agent")?;
    store.freeze(&snapshot.snapshot_id)?;
    let receipt = store.restore(&snapshot.snapshot_id, &[])?;
    assert!(receipt.restored.is_empty());
    assert_eq!(sandbox.content(".git/HEAD")?.as_deref(), Some("ref: agent"));
    Ok(())
}

#[test]
fn a_session_has_one_recording_snapshot_and_it_survives_a_restart() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let first = sandbox.store()?;
    let snapshot = first.create("sess-1", &sandbox.workspace(), 10)?;
    let again = first.create("sess-1", &sandbox.workspace(), 11).err();
    assert!(matches!(again, Some(BaselineError::SessionHasSnapshot(_))));

    let restarted = sandbox.store()?;
    let duplicate = restarted.create("sess-1", &sandbox.workspace(), 12).err();
    assert!(matches!(
        duplicate,
        Some(BaselineError::SessionHasSnapshot(_))
    ));
    restarted.capture("sess-1", &names(&["a.txt"]))?;
    sandbox.write("a.txt", "agent edit")?;
    restarted.freeze(&snapshot.snapshot_id)?;
    restarted.restore(&snapshot.snapshot_id, &[])?;
    assert_eq!(sandbox.content("a.txt")?.as_deref(), Some("alpha"));
    Ok(())
}

#[test]
fn a_snapshot_id_that_is_not_ours_is_refused() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let store = sandbox.store()?;
    for id in [
        "../store",
        "wb_zz",
        "",
        "wb_0123456789abcdef0123456789abcdef",
    ] {
        let refused = store.restore(id, &[]).err();
        assert!(matches!(refused, Some(BaselineError::Record(_))), "{id}");
    }
    Ok(())
}
