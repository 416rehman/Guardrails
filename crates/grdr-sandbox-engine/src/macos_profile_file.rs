// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]
#![forbid(unsafe_code)]

//! The file a Seatbelt profile is handed to `sandbox-exec -f` through (docs/design/11 EN-S2).
//! A profile on the command line would be readable by every local account through the process
//! table, and its length is bounded by `ARG_MAX`; the file is `0600` inside a fresh `0700`
//! folder, and both are removed when the launch that owns them ends.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::SandboxError;

/// How many folder names [`SeatbeltProfileFile::write`] tries before it gives up: a name only
/// collides when another process created it first.
const CREATE_ATTEMPTS: u32 = 16;
const PROFILE_FILE_NAME: &str = "profile.sb";

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A Seatbelt profile written for one launch.
#[derive(Debug)]
pub struct SeatbeltProfileFile {
    dir: PathBuf,
    path: PathBuf,
}

impl SeatbeltProfileFile {
    /// Writes `sbpl` to a new private file under the temporary folder.
    pub fn write(sbpl: &str) -> Result<Self, SandboxError> {
        Self::write_in(&std::env::temp_dir(), sbpl)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn write_in(base: &Path, sbpl: &str) -> Result<Self, SandboxError> {
        let dir = create_private_dir(base)?;
        let path = dir.join(PROFILE_FILE_NAME);
        let profile = Self { dir, path };
        let mut file =
            new_private_file(&profile.path).map_err(|err| setup_error(&profile.path, &err))?;
        file.write_all(sbpl.as_bytes())
            .and_then(|()| file.flush())
            .map_err(|err| setup_error(&profile.path, &err))?;
        Ok(profile)
    }
}

impl Drop for SeatbeltProfileFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn setup_error(path: &Path, err: &std::io::Error) -> SandboxError {
    SandboxError::ContainmentSetup(format!("Seatbelt profile file `{}`: {err}", path.display()))
}

/// Creates a folder only this account can enter. `mkdir` fails on any existing entry, a link
/// included, so a name another account created first is skipped, never reused.
fn create_private_dir(base: &Path) -> Result<PathBuf, SandboxError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    let mut last_err = None;
    for _ in 0..CREATE_ATTEMPTS {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(
            "grdr-seatbelt-{}-{seq}-{nanos:09}",
            std::process::id()
        ));
        match new_private_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(err),
            Err(err) => return Err(setup_error(&dir, &err)),
        }
    }
    Err(SandboxError::ContainmentSetup(format!(
        "no free Seatbelt profile folder under `{}`: {}",
        base.display(),
        last_err.map_or_else(String::new, |err| err.to_string())
    )))
}

#[cfg(unix)]
fn new_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn new_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new().create(dir)
}

#[cfg(unix)]
fn new_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
fn new_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_is_private_and_removed_with_its_launch() {
        let sbpl = "(version 1)\n(deny default)";
        let profile = SeatbeltProfileFile::write(sbpl).unwrap();
        let path = profile.path().to_path_buf();
        let dir = path.parent().unwrap().to_path_buf();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), sbpl);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&path), 0o600);
        }
        let other = SeatbeltProfileFile::write(sbpl).unwrap();
        assert_ne!(other.path(), path);
        drop(profile);
        assert!(!path.exists());
        assert!(!dir.exists());
    }
}
