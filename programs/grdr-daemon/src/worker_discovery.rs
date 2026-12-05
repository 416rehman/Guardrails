// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Finds a helper program (`grdr-engine`, `grdr-uplink`, ...) in the directories an install
//! puts helpers in: beside the daemon, and on Unix in the package worker directory
//! `<prefix>/libexec/<namespace>` (`/usr/libexec/grdr` for `/usr/bin/grdr-daemon`), where the
//! deb and rpm packages install `grdr-engine`. A helper runs only after its file and every
//! ancestor pass the ownership checks.

use std::path::{Path, PathBuf};

use grdr_store_local::fs_hardening::redact_path_label;

use crate::child_loop::pinned_binary::verify_binary_ancestors_and_file;

const PACKAGE_WORKER_ROOT: &str = "libexec";

/// Returns the verified helper `base_name`, or why none of the worker directories holds one.
pub(crate) fn discover_trusted_worker(base_name: &str, protected: bool) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("daemon path unavailable: {e}"))?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| "daemon path has no directory".to_string())?;
    let namespace = crate::brand::namespace()?;
    let dirs = worker_search_dirs(exe_dir, namespace, cfg!(unix));
    find_trusted_worker(&dirs, &worker_file_name(base_name), |candidate| {
        verify_binary_ancestors_and_file(candidate, protected).map(|_| ())
    })
}

/// The directories searched for helpers, in order: the daemon's own directory, then the
/// package worker directory beside its `bin` directory when `package_layout` is set.
pub(crate) fn worker_search_dirs(
    exe_dir: &Path,
    namespace: &str,
    package_layout: bool,
) -> Vec<PathBuf> {
    let mut dirs = vec![exe_dir.to_path_buf()];
    if package_layout && let Some(prefix) = exe_dir.parent() {
        dirs.push(prefix.join(PACKAGE_WORKER_ROOT).join(namespace));
    }
    dirs
}

/// The first `file_name` in `dirs` that passes `verify`. A file that fails is skipped, never
/// run; the error lists every directory tried and why it was refused.
pub(crate) fn find_trusted_worker(
    dirs: &[PathBuf],
    file_name: &str,
    verify: impl Fn(&Path) -> Result<(), String>,
) -> Result<PathBuf, String> {
    let mut refusals = Vec::with_capacity(dirs.len());
    for dir in dirs {
        let candidate = dir.join(file_name);
        if !candidate.is_file() {
            refusals.push(format!("{}: not found", redact_path_label(&candidate)));
            continue;
        }
        match verify(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(reason) => {
                tracing::warn!(
                    path = %redact_path_label(&candidate),
                    detail = %reason,
                    "refusing untrusted helper binary"
                );
                refusals.push(reason);
            }
        }
    }
    Err(refusals.join("; "))
}

fn worker_file_name(base_name: &str) -> String {
    if cfg!(windows) && !base_name.ends_with(".exe") {
        format!("{base_name}.exe")
    } else {
        base_name.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn staged_layout(tag: &str) -> PathBuf {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-worker-layout-{tag}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        for dir in [root.join("bin"), root.join("libexec").join("grdr")] {
            grdr_peer_os::fs_open::create_private_dir_all(&dir).unwrap();
        }
        std::fs::write(root.join("bin").join("grdr-daemon"), b"daemon").unwrap();
        root
    }

    #[test]
    fn package_layout_finds_the_engine_in_libexec() {
        let root = staged_layout("libexec");
        let engine = root.join("libexec").join("grdr").join("grdr-engine");
        std::fs::write(&engine, b"engine").unwrap();
        let dirs = worker_search_dirs(&root.join("bin"), "grdr", true);
        assert_eq!(
            find_trusted_worker(&dirs, "grdr-engine", |_| Ok(())).unwrap(),
            engine
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_helper_beside_the_daemon_wins_and_an_untrusted_one_is_skipped() {
        let root = staged_layout("order");
        let beside = root.join("bin").join("grdr-engine");
        let packaged = root.join("libexec").join("grdr").join("grdr-engine");
        std::fs::write(&beside, b"engine").unwrap();
        std::fs::write(&packaged, b"engine").unwrap();
        let dirs = worker_search_dirs(&root.join("bin"), "grdr", true);
        assert_eq!(
            find_trusted_worker(&dirs, "grdr-engine", |_| Ok(())).unwrap(),
            beside
        );
        let skip_beside = |path: &Path| {
            if path == beside {
                Err("untrusted child binary".to_owned())
            } else {
                Ok(())
            }
        };
        assert_eq!(
            find_trusted_worker(&dirs, "grdr-engine", skip_beside).unwrap(),
            packaged
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn no_trusted_helper_reports_every_directory() {
        let root = staged_layout("missing");
        let dirs = worker_search_dirs(&root.join("bin"), "grdr", true);
        let err = find_trusted_worker(&dirs, "grdr-engine", |_| Ok(())).unwrap_err();
        assert_eq!(err.matches("not found").count(), 2, "{err}");
        assert_eq!(
            worker_search_dirs(&root.join("bin"), "grdr", false).len(),
            1
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
