// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator audit anchor: the highest ledger entry count and its chain head digest, signed
//! with the audit key and kept in the server's state directory, outside the database that holds
//! the ledger. Someone who can write every `operator_kv` row can roll the ledger row and its
//! archive back or fork at an earlier sequence number, but cannot match this file, so rollback
//! and same-count forks fail verification. Each replica keeps its own anchor for what it has
//! appended and verified, so `ha` and `distributed` replicas need persistent per-replica state
//! storage and an external Keys back end in production (keeping `root.key` outside this directory).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use grdr_crypto::{
    KeyFileScope, SigningKeypair, public_key_id_b64, read_verified_key_bytes, verify_bytes,
    write_private_key_bytes,
};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_peer_os::fs_open::sync_parent_dir;
use grdr_server_config::state_layout::OPERATOR_AUDIT_ANCHOR_FILE;
use serde::{Deserialize, Serialize};

use super::ledger_ops::tampered;

const ANCHOR_DOMAIN: &str = "grdr.operator.audit-anchor.v2";
const MAX_ANCHOR_BYTES: usize = 16 * 1024;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Verified contents of the external audit anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VerifiedAnchor {
    pub entry_count: u64,
    pub head_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AnchorMark {
    entry_count: u64,
    head_digest: String,
    key_id: String,
    signature_b64: String,
}

#[derive(Serialize)]
struct AnchorPayload<'a> {
    entry_count: u64,
    head_digest: &'a str,
    key_id: &'a str,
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

    /// Reads and verifies the anchor mark, returning `None` before anything was anchored.
    /// A mark that cannot decode or fails key or signature checks fails as tampering.
    pub(super) fn read_verified(
        &self,
        public_key_b64: &str,
    ) -> Result<Option<VerifiedAnchor>, CodedError> {
        let home = self.lock();
        home.read()?
            .map(|mark| mark.verify(public_key_b64))
            .transpose()
    }

    /// Raises the mark to `(entry_count, head_digest)`. A lower count leaves it unchanged; a
    /// conflicting digest at the same count fails as tampering. Raising happens after the ledger
    /// compare-and-swap commits, so returning an error here notifies the caller to abort/log.
    pub(super) fn raise(
        &self,
        key: &SigningKeypair,
        entry_count: u64,
        head_digest: &str,
    ) -> Result<(), CodedError> {
        let mut home = self.lock();
        let held = home
            .read()?
            .map(|mark| mark.verify(&key.public_key_b64()))
            .transpose()?;
        if let Some(held) = &held {
            if held.entry_count > entry_count {
                return Ok(());
            }
            if held.entry_count == entry_count {
                return if held.head_digest == head_digest {
                    Ok(())
                } else {
                    Err(tampered(
                        "the operator audit anchor conflicts with the ledger head digest",
                    ))
                };
            }
        } else if entry_count == 0 {
            return Ok(());
        }
        let key_id = key.key_id().to_owned();
        let payload = encode_payload(entry_count, head_digest, &key_id)?;
        home.write(AnchorMark {
            entry_count,
            head_digest: head_digest.to_owned(),
            key_id,
            signature_b64: key.sign_bytes(ANCHOR_DOMAIN, &payload),
        })
    }

    fn lock(&self) -> MutexGuard<'_, AnchorHome> {
        self.home.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl AnchorMark {
    fn verify(&self, public_key_b64: &str) -> Result<VerifiedAnchor, CodedError> {
        let expected_key_id = public_key_id_b64(public_key_b64)
            .map_err(|_| tampered("the operator audit signing key could not be identified"))?;
        if self.key_id != expected_key_id {
            tracing::error!(
                anchor_key_id = %self.key_id,
                expected_key_id = %expected_key_id,
                "operator audit anchor key id mismatch"
            );
            return Err(tampered(&format!(
                "the operator audit anchor was signed by a different key (expected {expected_key_id})"
            )));
        }
        let payload = encode_payload(self.entry_count, &self.head_digest, &self.key_id)?;
        verify_bytes(public_key_b64, ANCHOR_DOMAIN, &payload, &self.signature_b64)
            .map_err(|_| tampered("the operator audit anchor does not verify"))?;
        Ok(VerifiedAnchor {
            entry_count: self.entry_count,
            head_digest: self.head_digest.clone(),
        })
    }
}

impl AnchorHome {
    fn read(&self) -> Result<Option<AnchorMark>, CodedError> {
        match self {
            Self::Process(mark) => Ok(mark.clone()),
            Self::File(path) => {
                match read_verified_key_bytes(path, MAX_ANCHOR_BYTES, KeyFileScope::User) {
                    Ok(Some(raw)) => serde_json::from_slice(&raw)
                        .map(Some)
                        .map_err(|_| tampered("the operator audit anchor could not be decoded")),
                    Ok(None) => Ok(None),
                    Err(err) => Err(anchor_io("read", path, &err.to_string())),
                }
            }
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

fn encode_payload(
    entry_count: u64,
    head_digest: &str,
    key_id: &str,
) -> Result<Vec<u8>, CodedError> {
    serde_json::to_vec(&AnchorPayload {
        entry_count,
        head_digest,
        key_id,
    })
    .map_err(|err| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Encoding the operator audit anchor failed: {err}"),
            "Report this to the maintainers.",
        )
    })
}

/// Writes the mark atomically with private permissions, never creating a missing state directory,
/// and syncs the parent directory on Unix so the rename survives power loss.
fn replace_file(path: &Path, mark: &AnchorMark) -> Result<(), CodedError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    verify_existing_parent_dir(parent, path)?;
    let encoded = serde_json::to_vec(mark).map_err(|err| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Encoding the operator audit anchor failed: {err}"),
            "Report this to the maintainers.",
        )
    })?;
    write_private_key_bytes(path, &encoded, KeyFileScope::User, true)
        .map_err(|err| anchor_io("written", path, &err.to_string()))?;
    sync_parent_dir(parent).map_err(|err| anchor_io("synced", path, &err.to_string()))
}

fn verify_existing_parent_dir(parent: &Path, anchor_path: &Path) -> Result<(), CodedError> {
    let meta = fs::symlink_metadata(parent)
        .map_err(|err| anchor_io("written", anchor_path, &err.to_string()))?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) || !meta.is_dir() {
        return Err(anchor_io(
            "written",
            anchor_path,
            "state directory is not a regular directory",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn anchor_io(action: &str, path: &Path, err: &str) -> CodedError {
    tracing::error!(action, path = %path.display(), detail = %err, "operator audit anchor access failed");
    CodedError::new(
        CODE_STORE_IO,
        format!("The operator audit anchor could not be {action}."),
        "Check that the server can read and write its state directory.",
    )
}

#[cfg(test)]
#[path = "operator_realm_anchor_tests.rs"]
mod tests;
