// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Slot journal signer custody: one resolver maps the install profile to the owner-only key file
//! in the updater's private `keys` folder (`docs/design/22` section 7.4, `D-22`, `D-48`).

use std::path::{Component, Path, PathBuf, Prefix};

use grdr_crypto::{
    KeyFileScope, SigningKeypair, Zeroizing, read_existing_keypair_with_scope,
    write_private_key_bytes_no_clobber,
};
use grdr_model::InstallProfile;

use crate::error::UpdaterError;
use crate::signed_state::present_journals;

const KEY_DIR: &str = "keys";
const KEY_FILE: &str = "slot-journal.key";

/// Where the slot journal signer is held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalKeyLocation {
    /// Owner-only key file, never beside the journals it signs.
    pub path: PathBuf,
    /// Who may own and read the file: the signed-in user, or SYSTEM/root.
    pub scope: KeyFileScope,
}

/// When a missing journal key may be created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalKeyCreation {
    /// Create the key on first start, while no signed journal exists yet.
    FirstStart,
    /// The key must already exist; a missing key is a custody failure.
    ExistingOnly,
}

/// Map the install profile to the one place the slot journal key lives.
#[must_use]
pub fn resolve_journal_key_location(
    profile: InstallProfile,
    state_root: &Path,
) -> JournalKeyLocation {
    let scope = match profile {
        InstallProfile::User => KeyFileScope::User,
        InstallProfile::Protected => KeyFileScope::Protected,
    };
    JournalKeyLocation {
        path: plain_path(state_root).join(KEY_DIR).join(KEY_FILE),
        scope,
    }
}

/// Load the slot journal signer for this install, creating it only on a first start.
pub fn load_journal_signer(
    profile: InstallProfile,
    state_root: &Path,
    creation: JournalKeyCreation,
) -> Result<SigningKeypair, UpdaterError> {
    let location = resolve_journal_key_location(profile, state_root);
    crate::legacy_key::retire_legacy_key(&plain_path(state_root), &location)?;
    let creation = match creation {
        JournalKeyCreation::FirstStart if present_journals(state_root)?.is_empty() => {
            JournalKeyCreation::FirstStart
        }
        JournalKeyCreation::FirstStart | JournalKeyCreation::ExistingOnly => {
            JournalKeyCreation::ExistingOnly
        }
    };
    load_file_signer(&location, creation)
}

/// Load or create the signer in an owner-only key file, refusing wider permissions.
pub fn load_file_signer(
    location: &JournalKeyLocation,
    creation: JournalKeyCreation,
) -> Result<SigningKeypair, UpdaterError> {
    if let Some(signer) = read_key_file(location)? {
        return Ok(signer);
    }
    if creation == JournalKeyCreation::ExistingOnly {
        return Err(custody_error(
            "journal key missing while a signed journal exists; refusing to start over".to_string(),
        ));
    }
    let signer = SigningKeypair::generate()
        .map_err(|e| custody_error(format!("generate journal key: {e}")))?;
    let seed_b64 = Zeroizing::new(signer.seed_b64());
    let written =
        write_private_key_bytes_no_clobber(&location.path, seed_b64.as_bytes(), location.scope)
            .map_err(|e| custody_error(format!("write journal key: {e}")))?;
    if written {
        return Ok(signer);
    }
    read_key_file(location)?
        .ok_or_else(|| custody_error("journal key vanished after concurrent create".to_string()))
}

/// Read the key file if it exists, refusing one anyone else can read or replace.
pub(crate) fn read_key_file(
    location: &JournalKeyLocation,
) -> Result<Option<SigningKeypair>, UpdaterError> {
    read_existing_keypair_with_scope(&location.path, location.scope)
        .map_err(|e| custody_error(format!("verify journal key file: {e}")))
}

/// `\\?\C:\x` names the same file as `C:\x`, but key files refuse verbatim paths.
fn plain_path(path: &Path) -> PathBuf {
    let mut components = path.components();
    if let Some(Component::Prefix(prefix)) = components.next()
        && let Prefix::VerbatimDisk(letter) = prefix.kind()
    {
        let mut plain = PathBuf::from(format!("{}:", char::from(letter)));
        plain.extend(components);
        return plain;
    }
    path.to_path_buf()
}

pub(crate) fn custody_error(detail: String) -> UpdaterError {
    UpdaterError::JournalKeyCustody { detail }
}
