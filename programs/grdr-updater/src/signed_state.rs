// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The updater state sealed by the journal key: one list of signed journals and one seal check
//! (`docs/design/22` section 7.4, `D-11`).

use std::path::Path;

use serde::Serialize;

use crate::error::UpdaterError;
use crate::fs_safe::path_exists_nofollow;
use crate::journal_signer::JournalSigner;

pub(crate) const SLOT_JOURNAL_FILE: &str = "slots.journal.json";
pub(crate) const SLOT_A_BINARY_FILE: &str = "slot_a.bin";
pub(crate) const SLOT_B_BINARY_FILE: &str = "slot_b.bin";
pub(crate) const SLOT_BINARY_FILES: [&str; 2] = [SLOT_A_BINARY_FILE, SLOT_B_BINARY_FILE];
pub(crate) const SLOTS_DIR_FILES: [&str; 3] = ["slots/a", "slots/b", "slots/active-slot.json"];

/// A journal the updater signs with its journal key.
pub(crate) struct SignedJournal {
    pub(crate) file: &'static str,
    verify: fn(&Path, &JournalSigner) -> Result<(), UpdaterError>,
}

/// Every journal bound to the journal key. A new signed journal is added here, nowhere else.
pub(crate) const SIGNED_JOURNALS: [SignedJournal; 3] = [
    SignedJournal {
        file: SLOT_JOURNAL_FILE,
        verify: crate::slot_journal::verify_slot_journal_file,
    },
    SignedJournal {
        file: crate::tuf_journal::TUF_JOURNAL_FILE,
        verify: crate::tuf_journal::verify_tuf_journal_file,
    },
    SignedJournal {
        file: crate::cohort_fips::AGENT_CFG_JOURNAL_FILE,
        verify: crate::cohort_fips::verify_agent_config_journal_file,
    },
];

impl SignedJournal {
    /// Check the journal at `state_root` against `signer`.
    pub(crate) fn verify(
        &self,
        state_root: &Path,
        signer: &JournalSigner,
    ) -> Result<(), UpdaterError> {
        (self.verify)(&state_root.join(self.file), signer)
    }
}

/// The signed journals present in `state_root`.
pub(crate) fn present_journals(
    state_root: &Path,
) -> Result<Vec<&'static SignedJournal>, UpdaterError> {
    let mut present = Vec::new();
    for journal in &SIGNED_JOURNALS {
        if path_exists_nofollow(&state_root.join(journal.file))? {
            present.push(journal);
        }
    }
    Ok(present)
}

/// Whether either legacy or versioned slot artifacts exist in `state_root`.
pub(crate) fn slot_binary_exists(state_root: &Path) -> Result<bool, UpdaterError> {
    for file in SLOT_BINARY_FILES.iter().chain(SLOTS_DIR_FILES.iter()) {
        if path_exists_nofollow(&state_root.join(file))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Delete the slot binaries and directories, then the listed journals, from `state_root`.
pub(crate) fn remove_signed_state(
    state_root: &Path,
    journals: &[&SignedJournal],
) -> Result<(), UpdaterError> {
    let files = SLOT_BINARY_FILES
        .iter()
        .copied()
        .chain(journals.iter().map(|journal| journal.file));
    for file in files {
        let path = state_root.join(file);
        if path_exists_nofollow(&path)? {
            std::fs::remove_file(&path).map_err(|e| UpdaterError::Io {
                detail: format!("remove updater state {}: {e}", path.display()),
            })?;
        }
    }
    let slots_dir = state_root.join(crate::slot_store::SLOTS_DIR);
    if path_exists_nofollow(&slots_dir)? {
        std::fs::remove_dir_all(&slots_dir).map_err(|e| UpdaterError::Io {
            detail: format!("remove updater slot directory {}: {e}", slots_dir.display()),
        })?;
    }
    Ok(())
}

/// Whether every listed journal carries a valid seal from `signer`.
pub(crate) fn all_sealed_by(
    state_root: &Path,
    journals: &[&SignedJournal],
    signer: &JournalSigner,
) -> bool {
    journals
        .iter()
        .all(|journal| journal.verify(state_root, signer).is_ok())
}

/// Check one journal's seal: a foreign key or a bad signature is `GRDR-UPDATER-0015`.
pub(crate) fn verify_seal<T: Serialize>(
    journal: &str,
    domain: &str,
    payload: &T,
    key_id: &str,
    signature_b64: &str,
    signer: &JournalSigner,
) -> Result<(), UpdaterError> {
    if key_id != signer.key_id() {
        return Err(UpdaterError::JournalUntrusted {
            detail: format!("{journal} is signed by another key"),
        });
    }
    let canonical = serde_json::to_vec(payload).map_err(|e| UpdaterError::Io {
        detail: format!("canonical {journal} encode failed: {e}"),
    })?;
    if signer.verifies(domain, &canonical, signature_b64) {
        return Ok(());
    }
    Err(UpdaterError::JournalUntrusted {
        detail: format!("{journal} signature does not verify (tamper detected)"),
    })
}

#[cfg(test)]
mod tests {
    use grdr_crypto::SigningKeypair;

    use super::*;
    use crate::slots::{SlotActivationManager, UpdateAuthority};

    fn sealed_state(owner: &JournalSigner) -> std::path::PathBuf {
        let root = crate::fs_safe::private_test_base_dir().join(format!(
            "grdr-signed-state-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&root).unwrap();
        SlotActivationManager::init_new(
            root.clone(),
            UpdateAuthority::SelfManaged,
            owner.clone(),
            "0.1.0",
            1,
            b"slot-a",
        )
        .unwrap();
        let tuf_key = SigningKeypair::generate().unwrap();
        crate::tuf_journal::load_or_init_tuf_state(
            &root,
            owner,
            crate::tuf_journal::project_root(&tuf_key, 1, 86_400),
            None,
        )
        .unwrap();
        crate::cohort_fips::commit_agent_config_generation(&root, owner, 1, b"{}").unwrap();
        root
    }

    fn forge_signature(path: &Path, forger: &JournalSigner) {
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let fields = envelope.as_object_mut().unwrap();
        let forged = serde_json::Value::String(forger.sign_bytes("forged", b"forged").unwrap());
        let field = ["signature_b64", "signature"]
            .into_iter()
            .find(|name| fields.contains_key(*name))
            .unwrap();
        fields.insert(field.to_owned(), forged);
        std::fs::write(path, serde_json::to_vec(&envelope).unwrap()).unwrap();
    }

    #[test]
    fn every_signed_journal_refuses_a_foreign_key_and_a_forged_signature() {
        let owner = JournalSigner::from(SigningKeypair::generate().unwrap());
        let intruder = JournalSigner::from(SigningKeypair::generate().unwrap());
        let root = sealed_state(&owner);

        let present = present_journals(&root).unwrap();
        assert_eq!(
            present.len(),
            SIGNED_JOURNALS.len(),
            "every journal is listed"
        );
        assert!(all_sealed_by(&root, &present, &owner));
        for journal in &SIGNED_JOURNALS {
            let code = journal.verify(&root, &intruder).unwrap_err().code();
            assert_eq!(code, "GRDR-UPDATER-0015", "{} foreign key", journal.file);
        }
        for journal in &SIGNED_JOURNALS {
            forge_signature(&root.join(journal.file), &owner);
            let code = journal.verify(&root, &owner).unwrap_err().code();
            assert_eq!(
                code, "GRDR-UPDATER-0015",
                "{} forged signature",
                journal.file
            );
        }
        assert!(!all_sealed_by(&root, &present, &owner));
        let _ = std::fs::remove_dir_all(&root);
    }
}
