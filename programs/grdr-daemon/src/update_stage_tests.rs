// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::{
    copy_rel_files_bounded, read_bounded_regular, resolve_consistent_snapshots,
    select_candidate_target_path,
};
use grdr_wire::install_settings::parse_install_toml;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "grdr_daemon_stage_{prefix}_{}_{}",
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
fn copy_rel_files_bounded_rejects_windows_reserved_and_unsafe_paths() {
    let tmp = TempDir::new("reserved_paths");
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).expect("create src");
    std::fs::create_dir_all(&dst).expect("create dst");

    for bad in ["COM1", "nested/nul.txt", "a:b", ".", "trail.", "trail "] {
        let err = copy_rel_files_bounded(&src, &dst, &[bad.to_owned()])
            .expect_err(&format!("unsafe relative path `{bad}` must be rejected"));
        assert!(
            err.contains("unsafe"),
            "expected path validation rejection for `{bad}`, got: {err}"
        );
    }
}

#[test]
fn copy_rel_files_bounded_does_not_create_dirs_through_symlink_parent() {
    let tmp = TempDir::new("symlink_mkdir");
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(src.join("escape/nested")).expect("create src nested");
    std::fs::create_dir_all(&dst).expect("create dst");
    std::fs::create_dir_all(&outside).expect("create outside");
    std::fs::write(src.join("escape/nested/payload.bin"), b"payload").expect("write src");

    create_dir_symlink_or_junction(&dst.join("escape"), &outside);

    let res = copy_rel_files_bounded(&src, &dst, &["escape/nested/payload.bin".to_owned()]);
    assert!(
        res.is_err(),
        "copy through symlinked staging parent must fail"
    );
    assert!(
        !outside.join("nested").exists(),
        "must never create subdirectories outside staging root via symlink parent"
    );
}

#[test]
fn read_bounded_regular_rejects_symlink_or_junction_ancestor() {
    let tmp = TempDir::new("read_ancestor_link");
    let real_dir = tmp.path().join("real");
    let link_dir = tmp.path().join("linkdir");
    std::fs::create_dir_all(&real_dir).expect("create real");
    std::fs::write(real_dir.join("targets.json"), b"{}").expect("write file");
    create_dir_symlink_or_junction(&link_dir, &real_dir);

    let res = read_bounded_regular(&link_dir.join("targets.json"));
    assert!(
        res.is_err(),
        "read_bounded_regular must reject symlink/junction ancestor directory"
    );
}

#[test]
fn select_candidate_target_path_prefers_binaries_json_and_falls_back_cleanly() {
    let tmp = TempDir::new("select_target");
    let stage = tmp.path();

    let targets_doc = serde_json::json!({
        "signed": {
            "role": "targets",
            "version": 1,
            "targets": {
                "packs/content.json": {}
            }
        }
    });
    std::fs::write(
        stage.join("targets.json"),
        serde_json::to_vec(&targets_doc).expect("json"),
    )
    .expect("write targets");

    assert_eq!(
        select_candidate_target_path(stage).expect("fallback to targets.json"),
        "packs/content.json"
    );

    // 0-byte binaries.json falls back to targets.json.
    std::fs::write(stage.join("binaries.json"), b"").expect("write empty binaries");
    assert_eq!(
        select_candidate_target_path(stage).expect("0-byte binaries falls back"),
        "packs/content.json"
    );

    // Empty signed.targets in binaries.json falls back to targets.json.
    std::fs::write(
        stage.join("binaries.json"),
        br#"{"signed":{"role":"binaries","version":1,"targets":{}}}"#,
    )
    .expect("write empty targets map");
    assert_eq!(
        select_candidate_target_path(stage).expect("empty binaries targets falls back"),
        "packs/content.json"
    );

    // Non-empty binaries.json takes precedence over targets.json.
    let bins_doc = serde_json::json!({
        "signed": {
            "role": "binaries",
            "version": 2,
            "targets": {
                "bin/windows-amd64/grdr.zip": {},
                "bin/linux-amd64/grdr.tar.zst": {}
            }
        }
    });
    std::fs::write(
        stage.join("binaries.json"),
        serde_json::to_vec(&bins_doc).expect("bins json"),
    )
    .expect("write binaries");
    let chosen = select_candidate_target_path(stage).expect("prefer binaries.json");
    assert!(
        chosen.starts_with("bin/"),
        "expected binary target from binaries.json, got `{chosen}`"
    );

    // Unsafe target key in binaries.json must fail closed.
    std::fs::write(
        stage.join("binaries.json"),
        br#"{"signed":{"targets":{"../escape.bin":{}}}}"#,
    )
    .expect("write unsafe key");
    assert!(
        select_candidate_target_path(stage).is_err(),
        "unsafe target key in binaries.json must be rejected"
    );

    // Symlinked/junctioned binaries.json must fail closed rather than falling back.
    let outside = tmp.path().join("outside_bins");
    std::fs::create_dir_all(&outside).expect("mkdir outside");
    let _ = std::fs::remove_file(stage.join("binaries.json"));
    #[cfg(unix)]
    {
        std::fs::write(outside.join("bins.json"), b"").expect("write target");
        std::os::unix::fs::symlink(outside.join("bins.json"), stage.join("binaries.json"))
            .expect("symlink");
        assert!(select_candidate_target_path(stage).is_err());
    }
    #[cfg(windows)]
    {
        create_dir_symlink_or_junction(&stage.join("binaries.json"), &outside);
        assert!(select_candidate_target_path(stage).is_err());
    }
}

#[test]
fn resolve_consistent_snapshots_uses_install_settings_or_root_metadata() {
    let tmp = TempDir::new("consistent_snaps");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("mkdir repo");

    let empty_settings = parse_install_toml("");
    assert!(
        !resolve_consistent_snapshots(&empty_settings, &repo_dir, None)
            .expect("unset defaults false")
    );

    let cfg_true = parse_install_toml("[updates]\nconsistent_snapshots = true\n");
    assert_eq!(cfg_true.consistent_snapshots, Some(true));
    assert!(
        resolve_consistent_snapshots(&cfg_true, &repo_dir, None)
            .expect("install.toml true resolves true")
    );

    let root_true = serde_json::json!({
        "signed": {
            "root_kind": "project",
            "version": 1,
            "expires": "2030-01-01T00:00:00Z",
            "keys": {},
            "roles": {},
            "consistent_snapshot": true
        },
        "signatures": []
    });
    std::fs::write(
        repo_dir.join("root.json"),
        serde_json::to_vec(&root_true).expect("root json"),
    )
    .expect("write root.json");
    assert!(
        resolve_consistent_snapshots(&empty_settings, &repo_dir, None)
            .expect("staged root consistent_snapshot=true resolves true")
    );

    let cfg_false = parse_install_toml("[updates]\nconsistent_snapshots = false\n");
    assert!(
        resolve_consistent_snapshots(&cfg_false, &repo_dir, None).is_err(),
        "conflict between install.toml and root metadata must fail closed"
    );

    // Pinned root fallback when repo_dir lacks root.json.
    std::fs::remove_file(repo_dir.join("root.json")).expect("rm root");
    let pinned_path = tmp.path().join("pinned.root.json");
    std::fs::write(
        &pinned_path,
        serde_json::to_vec(&root_true).expect("root json"),
    )
    .expect("write pinned");
    assert!(
        resolve_consistent_snapshots(&empty_settings, &repo_dir, Some(&pinned_path))
            .expect("pinned root consistent_snapshot=true resolves true")
    );
}
