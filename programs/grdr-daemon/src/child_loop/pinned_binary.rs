// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Helper programs are started from the handle that passed the trust check, so the program that
//! runs is the file that was checked. Linux starts it through `/proc/self/fd/<fd>`. Windows keeps
//! the handle open without write or delete sharing until the process exists. macOS compares the
//! device and inode at the path with the checked handle before and after the start.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_file_trust,
};
use grdr_store_local::fs_hardening::redact_path_label;

/// A helper program whose ancestors and file passed the trust check, with the checked handle.
#[derive(Debug)]
pub(crate) struct VerifiedBinary {
    path: PathBuf,
    #[cfg_attr(
        not(unix),
        expect(
            dead_code,
            reason = "held open so writers stay locked out until the start"
        )
    )]
    file: File,
}

impl VerifiedBinary {
    /// The program name to hand to the OS when starting the checked file.
    #[cfg(target_os = "linux")]
    pub(crate) fn launch_program(&self) -> PathBuf {
        use std::os::fd::AsRawFd as _;
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn launch_program(&self) -> PathBuf {
        self.path.clone()
    }

    /// A command that starts the checked file, showing the install path as its name.
    pub(crate) fn command(&self) -> Command {
        let mut cmd = Command::new(self.launch_program());
        self.name_process(&mut cmd);
        cmd
    }

    /// Shows the install path as the process name when the program runs through its descriptor.
    #[cfg(unix)]
    pub(crate) fn name_process(&self, cmd: &mut Command) {
        use std::os::unix::process::CommandExt as _;
        cmd.arg0(&self.path);
    }

    #[cfg(not(unix))]
    pub(crate) fn name_process(&self, _cmd: &mut Command) {}

    /// Starts `cmd` while this handle is held and stops the process again if the path no longer
    /// names the checked file afterwards.
    pub(crate) fn spawn(&self, cmd: &mut Command) -> Result<Child, String> {
        self.confirm_unchanged()?;
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn child binary {}: {e}", redact_path_label(&self.path)))?;
        if let Err(err) = self.confirm_unchanged() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        Ok(child)
    }

    /// Checks that the path still names the checked file.
    #[cfg(all(unix, not(target_os = "linux")))]
    pub(crate) fn confirm_unchanged(&self) -> Result<(), String> {
        use std::os::unix::fs::MetadataExt as _;
        let held = self
            .file
            .metadata()
            .map_err(|e| format!("stat checked binary: {e}"))?;
        let at_path = std::fs::symlink_metadata(&self.path)
            .map_err(|e| format!("stat child binary {}: {e}", redact_path_label(&self.path)))?;
        if held.dev() == at_path.dev() && held.ino() == at_path.ino() {
            Ok(())
        } else {
            Err(format!(
                "child binary {} was replaced after its trust check",
                redact_path_label(&self.path)
            ))
        }
    }

    /// Linux runs the descriptor itself and Windows denies writers while the handle is held, so
    /// the path cannot name a different file.
    #[cfg(not(all(unix, not(target_os = "linux"))))]
    #[allow(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "the same check is a real comparison on macOS"
    )]
    pub(crate) fn confirm_unchanged(&self) -> Result<(), String> {
        Ok(())
    }
}

pub(crate) fn verify_binary_ancestors_and_file(
    bin_path: &Path,
    protected: bool,
) -> Result<VerifiedBinary, String> {
    if !bin_path.is_absolute() {
        return Err(format!(
            "binary path must be absolute: {}",
            redact_path_label(bin_path)
        ));
    }
    check_no_ancestor_symlinks(bin_path).map_err(|e| {
        format!(
            "unsafe binary ancestor {}: {e}",
            redact_path_label(bin_path)
        )
    })?;
    for anc in bin_path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            continue;
        }
        let dir = open_nofollow_dir(anc)
            .map_err(|e| format!("open ancestor {}: {e}", redact_path_label(anc)))?;
        verify_open_dir_trust(&dir, anc, protected)
            .map_err(|e| format!("untrusted ancestor {}: {e}", redact_path_label(anc)))?;
    }
    let file = open_nofollow_file(bin_path, OpenNofollowAccess::ExecuteImage, 0o600)
        .map_err(|e| format!("open child binary {}: {e}", redact_path_label(bin_path)))?;
    verify_open_file_trust(&file, protected).map_err(|e| {
        format!(
            "untrusted child binary {}: {e}",
            redact_path_label(bin_path)
        )
    })?;
    Ok(VerifiedBinary {
        path: bin_path.to_path_buf(),
        file,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_dir(tag: &str) -> PathBuf {
        let dir = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-pinned-{tag}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        grdr_peer_os::fs_open::create_private_dir_all(&dir).expect("private dir");
        dir
    }

    #[test]
    fn relative_and_missing_binaries_are_refused() {
        assert!(verify_binary_ancestors_and_file(Path::new("grdr-engine"), false).is_err());
        let dir = private_dir("missing");
        assert!(verify_binary_ancestors_and_file(&dir.join("absent"), false).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_launches_the_checked_descriptor() {
        use std::os::fd::AsRawFd as _;
        let exe = std::env::current_exe().expect("test exe");
        let Ok(verified) = verify_binary_ancestors_and_file(&exe, false) else {
            return;
        };
        let program = verified.launch_program();
        assert_eq!(
            program,
            PathBuf::from(format!("/proc/self/fd/{}", verified.file.as_raw_fd()))
        );
        let status = verified
            .command()
            .args(["--list", "--format", "terse"])
            .stdout(std::process::Stdio::null())
            .status()
            .expect("start through descriptor");
        assert!(status.success());
    }

    #[cfg(windows)]
    #[test]
    fn windows_handle_blocks_writes_and_renames_until_launch_finishes() {
        let dir = private_dir("share");
        let exe = std::env::current_exe().expect("test exe");
        let copy = dir.join("grdr-pinned-copy.exe");
        std::fs::copy(&exe, &copy).expect("copy test exe");
        let verified = verify_binary_ancestors_and_file(&copy, false).expect("trusted copy");

        assert!(
            std::fs::OpenOptions::new().write(true).open(&copy).is_err(),
            "a writer must not open the checked binary while it is pinned"
        );
        assert!(
            std::fs::rename(&copy, dir.join("swapped.exe")).is_err(),
            "the checked binary must not be renamed while it is pinned"
        );
        let status = verified
            .command()
            .args(["--list", "--format", "terse"])
            .stdout(std::process::Stdio::null())
            .status()
            .expect("start the pinned binary");
        assert!(status.success());
        verified.confirm_unchanged().expect("identity unchanged");

        drop(verified);
        assert!(std::fs::OpenOptions::new().write(true).open(&copy).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    #[test]
    fn replaced_binary_is_detected_by_identity() {
        let dir = private_dir("identity");
        let exe = std::env::current_exe().expect("test exe");
        let copy = dir.join("grdr-pinned-copy");
        std::fs::copy(&exe, &copy).expect("copy test exe");
        let verified = verify_binary_ancestors_and_file(&copy, false).expect("trusted copy");
        verified.confirm_unchanged().expect("identity unchanged");

        std::fs::remove_file(&copy).expect("remove");
        std::fs::copy(&exe, &copy).expect("replace");
        assert!(verified.confirm_unchanged().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
