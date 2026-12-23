// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pre-GA installs kept the journal key beside the journals. It is deleted, never migrated.

use std::path::Path;

use grdr_crypto::{SigningKeypair, Zeroizing, delete_private_key_file};

use crate::error::UpdaterError;
use crate::fs_safe::{path_exists_nofollow, read_bounded_bytes};
use crate::journal_key::custody_error;
use crate::journal_signer::JournalSigner;
use crate::signed_state::{SignedJournal, all_sealed_by, present_journals, remove_signed_state};

const LEGACY_KEY_FILE: &str = "slot-journal.key";
const MAX_LEGACY_KEY_BYTES: u64 = 4_096;

/// Retire a legacy key beside the journals.
///
/// Journals sealed by the current key keep running. Journals sealed by the legacy key are
/// deleted with their slot binaries, so the updater starts over. Anything else is refused with
/// `GRDR-UPDATER-0016`, because the state can no longer be trusted.
pub(crate) fn retire_legacy_key(
    state_root: &Path,
    current: Option<&JournalSigner>,
) -> Result<(), UpdaterError> {
    let legacy_path = state_root.join(LEGACY_KEY_FILE);
    if !path_exists_nofollow(&legacy_path)? {
        return Ok(());
    }
    let journals = present_journals(state_root)?;
    let sealed_by_current =
        current.is_some_and(|signer| all_sealed_by(state_root, &journals, signer));
    if !journals.is_empty() && !sealed_by_current {
        let legacy = JournalSigner::from(read_legacy_signer(&legacy_path, state_root)?);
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

fn read_legacy_signer(path: &Path, state_root: &Path) -> Result<SigningKeypair, UpdaterError> {
    let raw = Zeroizing::new(read_bounded_bytes(path, MAX_LEGACY_KEY_BYTES)?);
    let seed = std::str::from_utf8(&raw)
        .map_err(|_| unverified(state_root, "the legacy journal key is not readable"))?;
    SigningKeypair::from_seed_b64(seed)
        .map_err(|_| unverified(state_root, "the legacy journal key is not readable"))
}

/// Slot binaries go first and the legacy key last, so a crash part-way resumes the reset.
fn reset_signed_state(state_root: &Path, journals: &[&SignedJournal]) -> Result<(), UpdaterError> {
    remove_signed_state(state_root, journals)?;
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
