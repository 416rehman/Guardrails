// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator audit anchor: the most entries the ledger has ever counted, signed with the
//! audit key and kept in the server's state directory, outside the database that holds the
//! ledger. Someone who can write every `operator_kv` row can roll the ledger row and its archive
//! back together, but not this file, so the rollback fails verification. Each server anchors what
//! it has appended and what it has verified, so a replica that only reads still notices.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use grdr_crypto::{SigningKeypair, verify_bytes};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_server_config::state_layout::OPERATOR_AUDIT_ANCHOR_FILE;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::ledger_ops::tampered;

const ANCHOR_DOMAIN: &str = "grdr.operator.audit-anchor.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AnchorMark {
    entry_count: u64,
    signature_b64: String,
}

/// Where the mark lives. A server with no state directory (memory storage) keeps it for the life
/// of the process, like every other record it holds.
enum AnchorHome {
    File(PathBuf),
    Process(Option<AnchorMark>),
}

/// The signed high-water mark of the operator audit ledger. One lock covers each read, compare
/// and write, so two raises never lower the mark.
pub(crate) struct AuditAnchor {
    home: Mutex<AnchorHome>,
}

impl AuditAnchor {
    /// The anchor of a server whose state directory is `state_dir`, or of a process-only one.
    pub(crate) fn in_state_dir(state_dir: Option<&Path>) -> Self {
        let home = match state_dir {
            Some(dir) => AnchorHome::File(dir.join(OPERATOR_AUDIT_ANCHOR_FILE)),
            None => AnchorHome::Process(None),
        };
        Self {
            home: Mutex::new(home),
        }
    }

    /// The entry count the anchor holds, or 0 before anything was anchored. A mark that does not
    /// decode or verify fails as tampering.
    pub(super) fn entry_count(&self, public_key_b64: &str) -> Result<u64, CodedError> {
        let home = self.lock();
        Ok(home
            .read()?
            .map(|mark| mark.verified_count(public_key_b64))
            .transpose()?
            .unwrap_or_default())
    }

    /// Raises the mark to `entry_count`. A lower count leaves it as it is. Failing here fails the
    /// append, so the caller never acts on an entry whose rollback could go unnoticed.
    pub(super) fn raise(&self, key: &SigningKeypair, entry_count: u64) -> Result<(), CodedError> {
        let mut home = self.lock();
        let held = home
            .read()?
            .map(|mark| mark.verified_count(&key.public_key_b64()))
            .transpose()?
            .unwrap_or_default();
        if held >= entry_count {
            return Ok(());
        }
        home.write(AnchorMark {
            entry_count,
            signature_b64: key.sign_bytes(ANCHOR_DOMAIN, &entry_count.to_be_bytes()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, AnchorHome> {
        self.home.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl AnchorMark {
    fn verified_count(&self, public_key_b64: &str) -> Result<u64, CodedError> {
        verify_bytes(
            public_key_b64,
            ANCHOR_DOMAIN,
            &self.entry_count.to_be_bytes(),
            &self.signature_b64,
        )
        .map_err(|_| tampered("the operator audit anchor does not verify"))?;
        Ok(self.entry_count)
    }
}

impl AnchorHome {
    fn read(&self) -> Result<Option<AnchorMark>, CodedError> {
        match self {
            Self::Process(mark) => Ok(mark.clone()),
            Self::File(path) => match fs::read(path) {
                Ok(raw) => serde_json::from_slice(&raw)
                    .map(Some)
                    .map_err(|_| tampered("the operator audit anchor could not be decoded")),
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
                Err(err) => Err(anchor_io("read", path, &err)),
            },
        }
    }

    fn write(&mut self, mark: AnchorMark) -> Result<(), CodedError> {
        match self {
            Self::Process(held) => {
                *held = Some(mark);
                Ok(())
            }
            Self::File(path) => replace_file(path, &mark),
        }
    }
}

/// Writes the mark beside the file and renames it into place, so a crash leaves the old mark or
/// the new one, never half of one.
fn replace_file(path: &Path, mark: &AnchorMark) -> Result<(), CodedError> {
    let encoded = serde_json::to_vec(mark).map_err(|err| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Encoding the operator audit anchor failed: {err}"),
            "Report this to the maintainers.",
        )
    })?;
    let staged = path.with_extension(format!("{}.tmp", Uuid::now_v7().simple()));
    let written = stage(&staged, &encoded).and_then(|()| fs::rename(&staged, path));
    if let Err(err) = written {
        let _ = fs::remove_file(&staged);
        return Err(anchor_io("written", path, &err));
    }
    Ok(())
}

fn stage(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn anchor_io(action: &str, path: &Path, err: &std::io::Error) -> CodedError {
    tracing::error!(action, path = %path.display(), %err, "operator audit anchor access failed");
    CodedError::new(
        CODE_STORE_IO,
        format!("The operator audit anchor could not be {action}."),
        "Check that the server can read and write its state directory.",
    )
}

#[cfg(test)]
#[path = "operator_realm_anchor_tests.rs"]
mod tests;
