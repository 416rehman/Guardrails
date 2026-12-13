// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Helper programs are started from the handle that passed the trust check, so the program that
//! runs is the file that was checked. Linux starts it through `/proc/self/fd/<fd>`. Windows keeps
//! the handle open without write or delete sharing until the process exists. macOS compares the
//! device and inode at the path with the checked handle before and after the start. On Unix the
//! started process's own image is then compared with the handle as well.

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
    /// The program name to hand to the OS when starting the checked file. Refused when
    /// `/proc/self/fd` is masked or missing, since the checked handle could not be started.
    #[cfg(target_os = "linux")]
    pub(crate) fn launch_program(&self) -> Result<PathBuf, String> {
        use std::os::fd::AsRawFd as _;
        let program = PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()));
        let held = self.held_metadata()?;
        match std::fs::metadata(&program) {
            Ok(at_fd) if same_file(&held, &at_fd) => Ok(program),
            _ => Err(format!(
                "GRDR-DAEM-0015: /proc/self/fd is unavailable, so {} cannot be started from its \
                 checked handle; mount /proc for the daemon",
                redact_path_label(&self.path)
            )),
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(
        clippy::unnecessary_wraps,
        reason = "starting from the descriptor can fail on Linux"
    )]
    pub(crate) fn launch_program(&self) -> Result<PathBuf, String> {
        Ok(self.path.clone())
    }

    /// A command that starts the checked file, showing the install path as its name.
    pub(crate) fn command(&self) -> Result<Command, String> {
        let mut cmd = Command::new(self.launch_program()?);
        self.name_process(&mut cmd);
        Ok(cmd)
    }

    /// Passes the install path as `argv[0]`; helpers name their process after it on Linux.
    #[cfg(unix)]
    pub(crate) fn name_process(&self, cmd: &mut Command) {
        use std::os::unix::process::CommandExt as _;
        cmd.arg0(&self.path);
    }

    #[cfg(not(unix))]
    pub(crate) fn name_process(&self, _cmd: &mut Command) {}

    /// Passes the install path as `argv[0]` on Unix contained workers.
    pub(crate) fn name_contained(&self, cmd: &mut grdr_sandbox_engine::spawn::ContainedCommand) {
        #[cfg(unix)]
        if let Some(unix_cmd) = cmd.unix_command_mut() {
            self.name_process(unix_cmd);
        }
        #[cfg(not(unix))]
        let _ = cmd;
    }

    /// Starts `cmd` while this handle is held and stops the process again if the path, or the
    /// image the process runs, is no longer the checked file afterwards.
    pub(crate) fn spawn(&self, cmd: &mut Command) -> Result<Child, String> {
        self.confirm_unchanged()?;
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn child binary {}: {e}", redact_path_label(&self.path)))?;
        let confirmed = self.confirm_unchanged().and_then(|()| {
            self.confirm_running_pid(child.id(), || matches!(child.try_wait(), Ok(Some(_))))
        });
        if let Err(err) = confirmed {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        Ok(child)
    }

    /// Starts a contained worker while this handle is held and verifies the running binary.
    pub(crate) fn spawn_contained(
        &self,
        cmd: grdr_sandbox_engine::spawn::ContainedCommand,
        stdio: grdr_sandbox_engine::spawn::ContainedStdio,
    ) -> Result<
        (
            grdr_sandbox_engine::spawn::ContainedChild,
            grdr_sandbox_engine::spawn::ContainedLaunch,
        ),
        String,
    > {
        self.confirm_unchanged()?;
        let (mut child, launch) = cmd
            .spawn_contained(stdio)
            .map_err(|e| format!("spawn child binary {}: {e}", redact_path_label(&self.path)))?;
        let confirmed = self.confirm_unchanged().and_then(|()| {
            self.confirm_running_pid(child.id(), || matches!(child.try_wait(), Ok(Some(_))))
        });
        if let Err(err) = confirmed {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        Ok((child, launch))
    }

    /// Checks that the path still names the checked file.
    #[cfg(all(unix, not(target_os = "linux")))]
    pub(crate) fn confirm_unchanged(&self) -> Result<(), String> {
        let held = self.held_metadata()?;
        let at_path = std::fs::symlink_metadata(&self.path)
            .map_err(|e| format!("stat child binary {}: {e}", redact_path_label(&self.path)))?;
        if same_file(&held, &at_path) {
            Ok(())
        } else {
            Err(self.replaced())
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

    /// Checks that the started process runs the checked file. A process that already exited runs
    /// nothing, and supervision sees the exit. A contained macOS child first runs the Seatbelt
    /// helper, which execs the checked file once it has entered the profile; the check waits for
    /// that exec for at most `endpoint.sandbox.helper_exec_wait_ms`.
    #[cfg(unix)]
    fn confirm_running_pid(
        &self,
        pid: u32,
        has_exited: impl FnOnce() -> bool,
    ) -> Result<(), String> {
        let held = self.held_metadata()?;
        let wait = grdr_sandbox_engine::limits::helper_exec_wait();
        let poll = wait
            .checked_div(100)
            .unwrap_or_default()
            .max(std::time::Duration::from_millis(1));
        let started = std::time::Instant::now();
        loop {
            match running_image(pid) {
                Ok(running) if same_file(&held, &running) => return Ok(()),
                Ok(running) if is_launch_helper(&running) && started.elapsed() < wait => {
                    std::thread::sleep(poll);
                }
                Ok(_) => return Err(self.replaced()),
                Err(_) if has_exited() => return Ok(()),
                Err(e) => {
                    return Err(format!(
                        "GRDR-DAEM-0015: cannot read the image of started {}: {e}",
                        redact_path_label(&self.path)
                    ));
                }
            }
        }
    }

    /// Windows denies writers and renames while the handle is held, so the started image is the
    /// checked file.
    #[cfg(not(unix))]
    #[allow(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "the same check is a real comparison on Unix"
    )]
    fn confirm_running_pid(
        &self,
        _pid: u32,
        _has_exited: impl FnOnce() -> bool,
    ) -> Result<(), String> {
        Ok(())
    }

    #[cfg(unix)]
    fn held_metadata(&self) -> Result<std::fs::Metadata, String> {
        self.file
            .metadata()
            .map_err(|e| format!("stat checked binary: {e}"))
    }

    #[cfg(unix)]
    fn replaced(&self) -> String {
        format!(
            "GRDR-DAEM-0015: child binary {} was replaced after its trust check",
            redact_path_label(&self.path)
        )
    }
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Whether `image` is the system Seatbelt helper a contained macOS child starts through.
#[cfg(target_os = "macos")]
fn is_launch_helper(image: &std::fs::Metadata) -> bool {
    std::fs::metadata(grdr_sandbox_engine::macos::SEATBELT_EXEC_HELPER)
        .is_ok_and(|helper| same_file(&helper, image))
}

/// Linux applies containment in the child before exec, so no helper image runs first.
#[cfg(all(unix, not(target_os = "macos")))]
fn is_launch_helper(_image: &std::fs::Metadata) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn running_image(pid: u32) -> std::io::Result<std::fs::Metadata> {
    std::fs::metadata(format!("/proc/{pid}/exe"))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn running_image(pid: u32) -> std::io::Result<std::fs::Metadata> {
    use grdr_peer_os::PeerReader as _;
    let identity = grdr_peer_os::OsPeerReader
        .read_exe_identity(pid)
        .map_err(std::io::Error::other)?;
    let path = identity
        .exe_path
        .ok_or_else(|| std::io::Error::other("the process has no image path"))?;
    std::fs::metadata(path)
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

    #[cfg(unix)]
    const IDLE_ENV: &str = "GRDR_TEST_PINNED_IDLE";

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

    #[cfg(unix)]
    #[test]
    fn unix_child_runs_the_checked_file() {
        let dir = private_dir("unix");
        let copy = dir.join("grdr-pinned-copy");
        std::fs::copy(std::env::current_exe().expect("test exe"), &copy).expect("copy test exe");
        let verified = verify_binary_ancestors_and_file(&copy, false).expect("trusted copy");
        let program = verified.launch_program().expect("launch program");
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            assert_eq!(
                program,
                PathBuf::from(format!("/proc/self/fd/{}", verified.file.as_raw_fd()))
            );
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(program, copy);
        let mut command = verified.command().expect("command");
        command
            .args([
                "--exact",
                "child_loop::pinned_binary::tests::idle_entry",
                "--ignored",
            ])
            .env(IDLE_ENV, "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = verified
            .spawn(&mut command)
            .expect("start through descriptor");
        let running = running_image(child.id()).expect("child image");
        let held = verified.held_metadata().expect("held");
        assert!(
            same_file(&held, &running),
            "the child must run the checked file"
        );
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "entry point for the idle child started by the launch tests"]
    fn idle_entry() {
        if std::env::var_os(IDLE_ENV).is_some() {
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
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
            .expect("command")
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
