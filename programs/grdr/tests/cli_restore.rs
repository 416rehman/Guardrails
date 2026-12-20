// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![allow(
    clippy::panic_in_result_fn,
    reason = "assertions are how integration tests fail"
)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use grdr_schema::limits::load_embedded_limits;
use grdr_store_local::workspace_baseline::{
    NotRestorableReason, RestoreAction, RestoreReceipt, WorkspaceBaselineStore,
};
use serde_json::Value;

type TestResult = Result<(), Box<dyn Error>>;

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn seeded() -> Result<Self, Box<dyn Error>> {
        let id = uuid::Uuid::now_v7().simple().to_string();
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("grdr-restore-{}", id.get(20..).unwrap_or(&id)));
        fs::create_dir_all(root.join("ws"))?;
        fs::create_dir_all(root.join("state"))?;
        let sandbox = Self { root };
        sandbox.write("a.txt", "alpha")?;
        sandbox.write("sub/b.txt", "bravo")?;
        sandbox.write("c.txt", "charlie")?;
        sandbox.write(".git/HEAD", "ref: main")?;
        Ok(sandbox)
    }

    fn workspace(&self) -> PathBuf {
        self.root.join("ws")
    }

    fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    fn store_dir(&self) -> PathBuf {
        self.state_dir().join("workspace-baseline")
    }

    fn store(&self) -> Result<WorkspaceBaselineStore, Box<dyn Error>> {
        let limits = load_embedded_limits()?.workspace_baseline;
        Ok(WorkspaceBaselineStore::open(
            &self.store_dir(),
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

    fn read(&self, rel: &str) -> Result<String, Box<dyn Error>> {
        Ok(fs::read_to_string(self.workspace().join(rel))?)
    }

    fn tree(&self) -> Result<BTreeMap<String, String>, Box<dyn Error>> {
        let mut out = BTreeMap::new();
        collect(&self.workspace(), "", &mut out)?;
        Ok(out)
    }

    fn run_grdr(&self, args: &[&str], caller: &str) -> Result<Output, Box<dyn Error>> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_grdr"));
        cmd.args(args)
            .current_dir(&self.root)
            .env("HOME", &self.root)
            .env("USERPROFILE", &self.root)
            .env("LOCALAPPDATA", &self.root)
            .env("GRDR_TEST_CALLER", caller);
        Ok(cmd.output()?)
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
        let name = format!(
            "{prefix}{}",
            entry.file_name().to_str().ok_or("non-utf8 entry")?
        );
        if entry.file_type()?.is_dir() {
            collect(&entry.path(), &format!("{name}/"), out)?;
        } else {
            out.insert(name, fs::read_to_string(entry.path())?);
        }
    }
    Ok(())
}

fn extract_receipt_path(stdout: &str) -> Result<PathBuf, Box<dyn Error>> {
    let line = stdout
        .lines()
        .find_map(|line| line.strip_prefix("Receipt: "))
        .ok_or_else(|| format!("missing Receipt line in stdout:\n{stdout}"))?;
    Ok(PathBuf::from(line.trim()))
}

#[test]
fn restore_freezes_recording_snapshot_and_restores_tree() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let before = sandbox.tree()?;
    let store = sandbox.store()?;
    store.create("sess-a", &sandbox.workspace(), 100)?;
    store.capture(
        "sess-a",
        &[
            "a.txt".to_owned(),
            "sub/b.txt".to_owned(),
            "new.txt".to_owned(),
        ],
    )?;
    sandbox.write("a.txt", "agent edit")?;
    fs::remove_file(sandbox.workspace().join("sub/b.txt"))?;
    sandbox.write("new.txt", "agent created")?;
    sandbox.write(".git/HEAD", "ref: feature")?;

    let state = sandbox.state_dir();
    let state_arg = state.to_str().ok_or("non-utf8 state dir")?;
    let out = sandbox.run_grdr(
        &[
            "restore",
            "--session",
            "sess-a",
            "--state-dir",
            state_arg,
            "--plain",
        ],
        "person",
    )?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={stdout}\nstderr={stderr}"
    );

    let mut expected = before;
    expected.insert(".git/HEAD".to_owned(), "ref: feature".to_owned());
    assert_eq!(sandbox.tree()?, expected);

    assert!(stdout.contains("frozen now"), "{stdout}");
    assert!(stdout.contains("a.txt (rewritten)"), "{stdout}");
    assert!(stdout.contains("sub/b.txt (rewritten)"), "{stdout}");
    assert!(stdout.contains("new.txt (removed)"), "{stdout}");
    assert!(
        !stdout.contains("Rewritten"),
        "should use plain words: {stdout}"
    );

    let receipt_path = extract_receipt_path(&stdout)?;
    let receipt: RestoreReceipt = serde_json::from_str(&fs::read_to_string(receipt_path)?)?;
    assert!(receipt.is_complete());
    assert_eq!(receipt.restored.len(), 3);
    assert!(
        receipt
            .restored
            .iter()
            .any(|item| item.path == "new.txt" && item.action == RestoreAction::Removed)
    );
    Ok(())
}

#[test]
fn restore_leaves_post_freeze_edits_and_uncaptured_files_with_nonzero_exit() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let store = sandbox.store()?;
    let snap = store.create("sess-b", &sandbox.workspace(), 100)?;
    store.capture("sess-b", &["a.txt".to_owned(), "c.txt".to_owned()])?;
    sandbox.write("a.txt", "agent edit")?;
    sandbox.write("c.txt", "agent edit")?;
    store.freeze(&snap.snapshot_id)?;
    sandbox.write("a.txt", "person edit after freeze")?;

    let state = sandbox.state_dir();
    let state_arg = state.to_str().ok_or("non-utf8 state dir")?;
    let out = sandbox.run_grdr(
        &[
            "restore",
            "--session",
            "sess-b",
            "--state-dir",
            state_arg,
            "--plain",
        ],
        "person",
    )?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={stdout}\nstderr={stderr}"
    );
    assert_eq!(sandbox.read("a.txt")?, "person edit after freeze");
    assert_eq!(sandbox.read("c.txt")?, "charlie");
    assert!(
        stdout.contains("a.txt (left in place: changed after freeze)"),
        "{stdout}"
    );
    assert!(stdout.contains("c.txt (rewritten)"), "{stdout}");

    let receipt_path = extract_receipt_path(&stdout)?;
    let receipt: RestoreReceipt = serde_json::from_str(&fs::read_to_string(receipt_path)?)?;
    assert_eq!(receipt.changed_after_freeze, ["a.txt"]);
    assert!(!receipt.is_complete());

    let uncaptured = Sandbox::seeded()?;
    let ustore = uncaptured.store()?;
    let usnap = ustore.create("sess-uncap", &uncaptured.workspace(), 100)?;
    uncaptured.write("c.txt", "shell edit without capture")?;
    ustore.freeze(&usnap.snapshot_id)?;
    let ustate = uncaptured.state_dir();
    let ustate_arg = ustate.to_str().ok_or("non-utf8 state dir")?;
    let uout = uncaptured.run_grdr(
        &[
            "restore",
            "--session",
            "sess-uncap",
            "--state-dir",
            ustate_arg,
            "--plain",
        ],
        "person",
    )?;
    let ustdout = String::from_utf8_lossy(&uout.stdout);
    assert_eq!(uout.status.code(), Some(1), "{ustdout}");
    assert_eq!(uncaptured.read("c.txt")?, "shell edit without capture");
    assert!(
        ustdout.contains("c.txt (no prior copy was saved)"),
        "{ustdout}"
    );
    let ureceipt: RestoreReceipt =
        serde_json::from_str(&fs::read_to_string(extract_receipt_path(&ustdout)?)?)?;
    assert_eq!(
        ureceipt.not_restorable.first().map(|entry| entry.reason),
        Some(NotRestorableReason::NoPriorContent)
    );
    Ok(())
}

#[test]
fn restore_path_glob_tracks_partial_state_and_rejects_bad_patterns_and_agents() -> TestResult {
    let sandbox = Sandbox::seeded()?;
    let store = sandbox.store()?;
    let snap = store.create("sess-c", &sandbox.workspace(), 100)?;
    store.capture("sess-c", &["a.txt".to_owned(), "sub/b.txt".to_owned()])?;
    sandbox.write("a.txt", "agent edit a")?;
    sandbox.write("sub/b.txt", "agent edit b")?;
    store.freeze(&snap.snapshot_id)?;

    let state = sandbox.state_dir();
    let state_arg = state.to_str().ok_or("non-utf8 state dir")?;

    let refused = sandbox.run_grdr(
        &["restore", "--session", "sess-c", "--state-dir", state_arg],
        "agent",
    )?;
    assert_eq!(refused.status.code(), Some(4));

    for bad_glob in ["../outside", "/etc/*", "sub/[abc"] {
        let out = sandbox.run_grdr(
            &[
                "restore",
                "--session",
                "sess-c",
                "--path",
                bad_glob,
                "--state-dir",
                state_arg,
            ],
            "person",
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "bad glob `{bad_glob}`: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let missing = sandbox.run_grdr(
        &[
            "restore",
            "--session",
            "sess-c",
            "--path",
            "missing/**",
            "--state-dir",
            state_arg,
        ],
        "person",
    )?;
    assert_eq!(missing.status.code(), Some(1));
    assert_eq!(sandbox.read("a.txt")?, "agent edit a");
    assert_eq!(sandbox.read("sub/b.txt")?, "agent edit b");

    let scoped = sandbox.run_grdr(
        &[
            "restore",
            "--session",
            "sess-c",
            "--path",
            "sub/**",
            "--state-dir",
            state_arg,
            "--json",
        ],
        "person",
    )?;
    let stdout = String::from_utf8_lossy(&scoped.stdout);
    let stderr = String::from_utf8_lossy(&scoped.stderr);
    assert_eq!(
        scoped.status.code(),
        Some(0),
        "stdout={stdout}\nstderr={stderr}"
    );
    assert_eq!(sandbox.read("sub/b.txt")?, "bravo");
    assert_eq!(sandbox.read("a.txt")?, "agent edit a");

    let env: Value = serde_json::from_str(&stdout)?;
    assert_eq!(env["apiVersion"], "grdr.cli.v1alpha1");
    assert_eq!(env["type"], "restore");
    assert_eq!(env["data"]["snapshotState"], "partially_restored");
    assert_eq!(env["data"]["complete"], true);
    assert_eq!(env["data"]["skippedPaths"], serde_json::json!(["a.txt"]));

    let lifecycle: Value = serde_json::from_str(&fs::read_to_string(
        sandbox
            .store_dir()
            .join(&snap.snapshot_id)
            .join("lifecycle.json"),
    )?)?;
    assert_eq!(lifecycle["state"], "partially_restored");
    Ok(())
}
