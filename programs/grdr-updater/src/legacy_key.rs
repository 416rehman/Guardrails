// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pre-GA installs kept the journal key beside the journals. It is deleted, never migrated.

use std::path::Path;

use grdr_crypto::{SigningKeypair, Zeroizing, delete_private_key_file};

use crate::error::UpdaterError;
use crate::fs_safe::{path_exists_nofollow, read_bounded_bytes};
use crate::journal_key::{JournalKeyLocation, custody_error, read_key_file};
use crate::signed_state::{SLOT_BINARY_FILES, SignedJournal, all_sealed_by, present_journals};

const LEGACY_KEY_FILE: &str = "slot-journal.key";
const MAX_LEGACY_KEY_BYTES: u64 = 4_096;

/// Retire a legacy key beside the journals.
///
/// Journals sealed by the current key keep running. Journals sealed by the legacy key are
/// deleted with their slot binaries, so the updater starts over. Anything else is refused with
/// `GRDR-UPDATER-0016`, because the state can no longer be trusted.
pub(crate) fn retire_legacy_key(
    state_root: &Path,
    current: &JournalKeyLocation,
) -> Result<(), UpdaterError> {
    let legacy_path = state_root.join(LEGACY_KEY_FILE);
    if !path_exists_nofollow(&legacy_path)? {
        return Ok(());
    }
    let journals = present_journals(state_root)?;
    if !journals.is_empty() && !sealed_by_current(state_root, &journals, current)? {
        let legacy = read_legacy_signer(&legacy_path, state_root)?;
        if !all_sealed_by(state_root, &journals, &legacy) {
            return Err(unverified(
                state_root,
                "its journals verify under neither the legacy key nor the current key",
            ));
        }
        reset_signed_state(state_root, &journals)?;
    }
    delete_private_key_file(&legacy_path)
        .map_err(|e| custody_error(format!("remove legacy journal key: {e}")))
}

fn sealed_by_current(
    state_root: &Path,
    journals: &[&SignedJournal],
    current: &JournalKeyLocation,
) -> Result<bool, UpdaterError> {
    Ok(read_key_file(current)?.is_some_and(|signer| all_sealed_by(state_root, journals, &signer)))
}

fn read_legacy_signer(path: &Path, state_root: &Path) -> Result<SigningKeypair, UpdaterError> {
    let raw = Zeroizing::new(read_bounded_bytes(path, MAX_LEGACY_KEY_BYTES)?);
    let seed = std::str::from_utf8(&raw)
        .map_err(|_| unverified(state_root, "the legacy journal key is not readable"))?;
    SigningKeypair::from_seed_b64(seed)
        .map_err(|_| unverified(state_root, "the legacy journal key is not readable"))
}

/// Slot binaries go first and the legacy key last, so a crash part-way resumes the reset.
fn reset_signed_state(state_root: &Path, journals: &[&SignedJournal]) -> Result<(), UpdaterError> {
    let files = SLOT_BINARY_FILES
        .iter()
        .copied()
        .chain(journals.iter().map(|journal| journal.file));
    for file in files {
        let path = state_root.join(file);
        if path_exists_nofollow(&path)? {
            std::fs::remove_file(&path).map_err(|e| UpdaterError::Io {
                detail: format!("remove pre-GA updater state {}: {e}", path.display()),
            })?;
        }
    }
    let slots_dir = state_root.join(crate::slot_store::SLOTS_DIR);
    if path_exists_nofollow(&slots_dir)? {
        std::fs::remove_dir_all(&slots_dir).map_err(|e| UpdaterError::Io {
            detail: format!("remove pre-GA slot directory {}: {e}", slots_dir.display()),
        })?;
    }
    tracing::warn!(
        state_root = %state_root.display(),
        "retired pre-GA updater state signed by the legacy journal key; starting over"
    );
    Ok(())
}

fn unverified(state_root: &Path, reason: &str) -> UpdaterError {
    UpdaterError::LegacyStateUnverified {
        detail: format!(
            "{reason}. Stop the Guardrails service, delete {}, and start the service again",
            state_root.display()
        ),
    }
}
