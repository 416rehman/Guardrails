// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use grdr_crypto::{AeadKey, load_or_create_keypair};
use grdr_model::{CodedError, error::CODE_CONFLICT};
use grdr_ports::CODE_LAKE_IO;

const KEY_FILE: &str = "lake.kek";
const LOCK_FILE: &str = "lake.kek.lock";
const INIT_FILE: &str = "lake.kek.init";
const DESTROYED_FILE: &str = "lake.kek.destroyed";

/// Local lake key storage for a directory dedicated to one organisation.
pub struct LocalLakeKek {
    directory: PathBuf,
}

impl LocalLakeKek {
    pub fn open(directory: &Path) -> Result<Self, CodedError> {
        fs::create_dir_all(directory).map_err(key_io)?;
        Ok(Self {
            directory: dunce::canonicalize(directory).map_err(key_io)?,
        })
    }

    pub(crate) fn load(&self) -> Result<(AeadKey, File), CodedError> {
        let lock = self.lock_file(LOCK_FILE)?;
        lock.lock_shared().map_err(key_io)?;
        self.refuse_destroyed()?;
        let path = self.directory.join(KEY_FILE);
        let initializer = self.lock_file(INIT_FILE)?;
        initializer.lock().map_err(key_io)?;
        let key = load_or_create_keypair(&path)
            .map_err(key_io)?
            .derive_aead_key("lake.kek.v1");
        Ok((key, lock))
    }

    /// Permanently retires the local key after all stores using it have closed.
    ///
    /// Repeated calls finish the same destruction when a previous attempt could
    /// write the tombstone but could not remove the file.
    pub fn destroy(&self) -> Result<(), CodedError> {
        let lock = self.lock_file(LOCK_FILE)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(CodedError::new(
                    CODE_CONFLICT,
                    "The organisation lake key is still in use.",
                    "Drain every store using this key before destroying it.",
                ));
            }
            Err(TryLockError::Error(error)) => return Err(key_io(error)),
        }
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.directory.join(DESTROYED_FILE))
            .and_then(|marker| marker.sync_all())
            .map_err(key_io)?;
        #[cfg(unix)]
        File::open(&self.directory)
            .and_then(|dir| dir.sync_all())
            .map_err(key_io)?;
        let path = self.directory.join(KEY_FILE);
        for file in [&path, &path.with_extension("key.tmp")] {
            match fs::remove_file(file) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(key_io(error)),
            }
        }
        let entries = fs::read_dir(&self.directory).map_err(key_io)?;
        for entry in entries {
            let entry = entry.map_err(key_io)?;
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(|s| s.starts_with(".lake.kek.tmp."))
            {
                match fs::remove_file(entry.path()) {
                    Ok(()) => {}
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(key_io(error)),
                }
            }
        }
        #[cfg(unix)]
        File::open(&self.directory)
            .and_then(|dir| dir.sync_all())
            .map_err(key_io)?;
        Ok(())
    }

    fn lock_file(&self, name: &str) -> Result<File, CodedError> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.directory.join(name))
            .map_err(key_io)
    }

    /// Removes the prior organisation's retired-key marker once a replacement embedded
    /// organisation has been created.
    pub fn clear_destroyed_marker_for_new_organisation(&self) -> Result<(), CodedError> {
        match fs::remove_file(self.directory.join(DESTROYED_FILE)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(key_io(error)),
        }
    }

    fn refuse_destroyed(&self) -> Result<(), CodedError> {
        match fs::symlink_metadata(self.directory.join(DESTROYED_FILE)) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(key_io(error)),
            Ok(_) => Err(CodedError::new(
                CODE_CONFLICT,
                "The organisation lake key has been retired.",
                "Check the organisation lifecycle before opening its lake.",
            )),
        }
    }
}

fn key_io(error: impl std::fmt::Display) -> CodedError {
    CodedError::new(
        CODE_LAKE_IO,
        format!("Organisation lake key storage failed: {error}"),
        "Check permissions and availability of the organisation key directory.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destruction_refuses_a_live_lease_and_prevents_regeneration() {
        let directory = std::env::temp_dir().join(format!("grdr-key-{}", uuid::Uuid::now_v7()));
        let primary = LocalLakeKek::open(&directory.join("org-a")).unwrap();
        let neighbour = LocalLakeKek::open(&directory.join("org-b")).unwrap();
        let (_, lease) = primary.load().unwrap();
        let (_, second_lease) = primary.load().unwrap();
        let neighbour_lease = neighbour.load().unwrap();
        let stale_tmp = primary.directory.join(".lake.kek.tmp.9999.abcd");
        let sibling = primary.directory.join("unrelated.tmp");
        fs::write(&stale_tmp, b"partial").unwrap();
        fs::write(&sibling, b"keep").unwrap();
        assert_eq!(primary.destroy().unwrap_err().code, CODE_CONFLICT);
        drop((lease, second_lease));
        primary.destroy().unwrap();
        primary.destroy().unwrap();
        assert!(!primary.directory.join(KEY_FILE).exists());
        assert!(!stale_tmp.exists());
        assert!(sibling.exists());
        assert!(primary.load().is_err());
        assert!(neighbour.load().is_ok());
        drop(neighbour_lease);
        fs::remove_dir_all(directory).unwrap();
    }
}
