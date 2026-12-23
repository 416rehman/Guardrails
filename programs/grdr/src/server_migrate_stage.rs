// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use grdr_crypto::{encode_lower_hex, fill_random};
use grdr_model::CodedError;
use serde::{Deserialize, Serialize};

use crate::fs_safe;
use crate::server_migrate::CODE_MIGRATE_BUCKET_NOT_EMPTY;
use crate::server_migrate::state::io_err;

/// Written into each staged directory so a resumed run can recognise directories an
/// earlier run of the same migration put in place.
const STAMP_FILE: &str = ".grdr-migrate.json";

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Stamp {
    source_fingerprint: String,
}

/// A directory written under a hidden sibling name and renamed into place only after every
/// copy is verified, so a failed run never leaves a half-filled target directory.
pub(super) struct StagedDir {
    pub(super) staging: PathBuf,
    target: PathBuf,
    /// Holds key material, so discarded files are overwritten before removal.
    sensitive: bool,
}

/// Where the lake's objects are staged: a directory renamed into place with the state, or a
/// bucket the migration writes to directly.
enum StagedLake {
    Directory(StagedDir),
    Bucket,
}

/// The lake and state directories, committed together or not at all.
pub(super) struct StagedPair {
    lake: StagedLake,
    pub(super) state: StagedDir,
}

impl StagedDir {
    fn create(target: &Path, fingerprint: &str, sensitive: bool) -> Result<Self, CodedError> {
        let staging = sibling(target, "migrating")?;
        fs_safe::ensure_safe_dir_all(&staging, true)
            .map_err(|e| io_err(format!("Failed creating `{}`: {e}", staging.display())))?;
        let staged = Self {
            staging,
            target: target.to_path_buf(),
            sensitive,
        };
        if let Err(err) = write_stamp(&staged.staging, fingerprint) {
            staged.discard();
            return Err(err);
        }
        Ok(staged)
    }

    /// Moves the staging directory into place, setting aside what an earlier run left there.
    fn commit(&self) -> Result<Option<PathBuf>, CodedError> {
        let aside = match fs::remove_dir(&self.target) {
            Ok(()) => None,
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(_) => {
                let aside = sibling(&self.target, "replaced")?;
                fs::rename(&self.target, &aside).map_err(|e| {
                    io_err(format!(
                        "Target `{}` could not be set aside: {e}",
                        self.target.display()
                    ))
                })?;
                Some(aside)
            }
        };
        match fs::rename(&self.staging, &self.target) {
            Ok(()) => Ok(aside),
            Err(err) => {
                if let Some(old) = &aside {
                    let _ = fs::rename(old, &self.target);
                }
                Err(io_err(format!(
                    "Failed moving `{}` into place: {err}",
                    self.staging.display()
                )))
            }
        }
    }

    /// Undoes a successful `commit`: the target returns to staging and the earlier
    /// directory, if any, returns to the target.
    fn roll_back(&self, aside: Option<&Path>) -> Result<(), CodedError> {
        fs::rename(&self.target, &self.staging).map_err(|e| {
            io_err(format!(
                "Failed moving `{}` back out of place: {e}",
                self.target.display()
            ))
        })?;
        if let Some(old) = aside {
            fs::rename(old, &self.target).map_err(|e| {
                io_err(format!("Failed restoring `{}`: {e}", self.target.display()))
            })?;
        }
        Ok(())
    }

    pub(super) fn discard(&self) {
        remove_tree(&self.staging, self.sensitive);
    }
}

impl StagedPair {
    /// `lake_dir` is `None` when the lake is a bucket.
    pub(super) fn create(
        lake_dir: Option<&Path>,
        state: &Path,
        fingerprint: &str,
    ) -> Result<Self, CodedError> {
        let lake = match lake_dir {
            Some(dir) => StagedLake::Directory(StagedDir::create(dir, fingerprint, false)?),
            None => StagedLake::Bucket,
        };
        match StagedDir::create(state, fingerprint, true) {
            Ok(state) => Ok(Self { lake, state }),
            Err(err) => {
                if let StagedLake::Directory(objects) = &lake {
                    objects.discard();
                }
                Err(err)
            }
        }
    }

    /// The directory the lake's objects are copied into; `None` when they go to a bucket.
    pub(super) fn lake_staging(&self) -> Option<&Path> {
        match &self.lake {
            StagedLake::Directory(objects) => Some(objects.staging.as_path()),
            StagedLake::Bucket => None,
        }
    }

    pub(super) fn discard(&self) {
        if let StagedLake::Directory(objects) = &self.lake {
            objects.discard();
        }
        self.state.discard();
    }

    /// Puts the directories in place. On failure neither target changed and every staging
    /// directory is gone.
    pub(super) fn commit(self) -> Result<(), CodedError> {
        let StagedLake::Directory(objects) = &self.lake else {
            let aside = self.state.commit().inspect_err(|_| self.state.discard())?;
            if let Some(old) = aside {
                remove_tree(&old, true);
            }
            return Ok(());
        };
        let objects_aside = match objects.commit() {
            Ok(aside) => aside,
            Err(err) => {
                self.discard();
                return Err(err);
            }
        };
        let state_aside = match self.state.commit() {
            Ok(aside) => aside,
            Err(err) => {
                if let Err(undo) = objects.roll_back(objects_aside.as_deref()) {
                    self.state.discard();
                    return Err(io_err(format!(
                        "{} Undoing the object-store move also failed: {}",
                        err.message, undo.message
                    )));
                }
                self.discard();
                return Err(err);
            }
        };
        if let Some(old) = objects_aside {
            remove_tree(&old, false);
        }
        if let Some(old) = state_aside {
            remove_tree(&old, true);
        }
        Ok(())
    }
}

/// Checks a target directory is missing, empty, or left by an earlier run of this very
/// migration (only with `--resume`).
pub(super) fn target_dir_state(
    dir: &Path,
    label: &str,
    resume: bool,
    fingerprint: &str,
) -> Result<(), CodedError> {
    let refuse = |detail: String| {
        CodedError::new(
            CODE_MIGRATE_BUCKET_NOT_EMPTY,
            detail,
            format!("Point the {label} at a missing or empty, symlink-free directory."),
        )
    };
    fs_safe::reject_symlinks_on_existing_prefixes(dir)
        .map_err(|e| refuse(format!("Refused {label} `{}`: {e}", dir.display())))?;
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(refuse(format!(
            "Target {label} `{}` is a symlink or not a directory.",
            dir.display()
        ))),
        Ok(_) => {
            let mut entries = fs::read_dir(dir)
                .map_err(|e| refuse(format!("Failed reading `{}`: {e}", dir.display())))?;
            let from_earlier_run = resume && read_stamp(dir).as_deref() == Some(fingerprint);
            if entries.next().is_none() || from_earlier_run {
                return Ok(());
            }
            Err(refuse(format!(
                "Target {label} `{}` is not empty; refusing migration.",
                dir.display()
            )))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(refuse(format!(
            "Failed inspecting `{}`: {err}",
            dir.display()
        ))),
    }
}

/// Creates `target` if missing and writes or checks the stamp for `fingerprint`. Returns `true`
/// when this call created `target`.
pub(super) fn prepare_stamped_target(target: &Path, fingerprint: &str) -> Result<bool, CodedError> {
    let created = match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(io_err(format!(
                "Target `{}` is a symlink or not a directory.",
                target.display()
            )));
        }
        Ok(_) => false,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs_safe::ensure_safe_dir_all(target, true)
                .map_err(|e| io_err(format!("Failed creating `{}`: {e}", target.display())))?;
            true
        }
        Err(err) => {
            return Err(io_err(format!(
                "Failed inspecting `{}`: {err}",
                target.display()
            )));
        }
    };
    match read_stamp(target) {
        Some(existing) if existing == fingerprint => Ok(created),
        Some(_) => Err(io_err(format!(
            "Target `{}` belongs to another migration.",
            target.display()
        ))),
        None => {
            if !created {
                let mut entries = fs::read_dir(target)
                    .map_err(|e| io_err(format!("Failed reading `{}`: {e}", target.display())))?;
                if entries.next().is_some() {
                    return Err(io_err(format!(
                        "Target `{}` is not empty and carries no matching migration stamp.",
                        target.display()
                    )));
                }
            }
            if let Err(err) = write_stamp(target, fingerprint) {
                if created {
                    remove_tree(target, false);
                }
                return Err(err);
            }
            Ok(created)
        }
    }
}

/// Removes the stamp once the migration is complete; a leftover stamp is harmless.
pub(super) fn clear_stamp(dir: &Path) {
    let _ = fs::remove_file(dir.join(STAMP_FILE));
}

fn write_stamp(dir: &Path, fingerprint: &str) -> Result<(), CodedError> {
    let stamp = serde_json::to_vec(&Stamp {
        source_fingerprint: fingerprint.to_string(),
    })
    .map_err(|e| io_err(format!("Failed encoding the migration stamp: {e}")))?;
    fs::write(dir.join(STAMP_FILE), stamp)
        .map_err(|e| io_err(format!("Failed writing the migration stamp: {e}")))
}

fn read_stamp(dir: &Path) -> Option<String> {
    let bytes = fs::read(dir.join(STAMP_FILE)).ok()?;
    serde_json::from_slice::<Stamp>(&bytes)
        .ok()
        .map(|s| s.source_fingerprint)
}

fn sibling(target: &Path, purpose: &str) -> Result<PathBuf, CodedError> {
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            io_err(format!(
                "Target `{}` has no directory name.",
                target.display()
            ))
        })?;
    let mut suffix = [0u8; 8];
    fill_random(&mut suffix).map_err(|e| io_err(format!("No entropy for a staging name: {e}")))?;
    Ok(target.with_file_name(format!(".{name}.{purpose}-{}", encode_lower_hex(&suffix))))
}

fn remove_tree(dir: &Path, sensitive: bool) {
    let _ = if sensitive {
        fs_safe::secure_remove_dir_tree_nofollow(dir)
    } else {
        fs_safe::remove_dir_tree_nofollow(dir)
    };
}
