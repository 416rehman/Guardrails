// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::write_staged_rel_file;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "grdr_uplink_stage_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_dir_symlink_or_junction(link: &Path, target: &Path) {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).expect("create dir symlink");
    }
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("invoke mklink /J");
        assert!(
            status.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
    }
}

#[test]
fn write_staged_rel_file_rejects_windows_reserved_and_colon_paths() {
    let tmp = TempDir::new("reserved_paths");
    let staging = tmp.path().join("staging");
    std::fs::create_dir_all(&staging).expect("create staging");

    for bad in ["COM1", "nested/CON.txt", "a:b", ".", "trail.", "trail "] {
        let res = write_staged_rel_file(&staging, bad, b"data");
        assert!(
            res.is_err(),
            "unsafe staged relative path `{bad}` must be rejected"
        );
    }
}

#[test]
fn write_staged_rel_file_does_not_create_dirs_through_symlink_parent() {
    let tmp = TempDir::new("symlink_mkdir");
    let staging = tmp.path().join("staging");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&staging).expect("create staging");
    std::fs::create_dir_all(&outside).expect("create outside");

    create_dir_symlink_or_junction(&staging.join("escape"), &outside);

    let res = write_staged_rel_file(&staging, "escape/nested/root.json", b"{}");
    assert!(
        res.is_err(),
        "write through symlinked parent must be rejected"
    );
    assert!(
        !outside.join("nested").exists(),
        "must never create subdirectories outside staging dir via symlink parent"
    );
}
