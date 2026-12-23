// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::{AeadKey, Zeroizing, encode_lower_hex, fill_random, pbkdf2_hmac_sha256};
use grdr_model::CodedError;
use grdr_schema::limits::ServerBackupLimits;

use super::error::CODE_BACKUP_PASSPHRASE;

const GENERATED_SECRET_BYTES: usize = 32;
const PART_KEY_DOMAIN: &str = "grdr.server-backup.part-key.v1";

/// What opens a backup: the operator's passphrase, or a random secret for a drill that
/// restores the backup it just wrote and discards both.
pub struct BackupSecret(Zeroizing<Vec<u8>>);

impl BackupSecret {
    /// Takes a passphrase as typed or read from a file, dropping the trailing line break.
    pub fn from_passphrase(
        passphrase: &str,
        limits: &ServerBackupLimits,
    ) -> Result<Self, CodedError> {
        let trimmed = passphrase.trim_end_matches(['\r', '\n']);
        if trimmed.len() < limits.passphrase_min_bytes {
            return Err(CodedError::new(
                CODE_BACKUP_PASSPHRASE,
                format!(
                    "The passphrase is shorter than {} bytes.",
                    limits.passphrase_min_bytes
                ),
                "Use a longer passphrase, kept apart from the backup.",
            ));
        }
        Ok(Self(Zeroizing::new(trimmed.as_bytes().to_vec())))
    }

    pub fn generate() -> Result<Self, CodedError> {
        let mut raw = Zeroizing::new([0u8; GENERATED_SECRET_BYTES]);
        fill_random(raw.as_mut_slice()).map_err(|err| {
            CodedError::new(
                CODE_BACKUP_PASSPHRASE,
                format!("No random secret could be drawn: {err}"),
                "Check the operating system's random number source.",
            )
        })?;
        Ok(Self(Zeroizing::new(
            encode_lower_hex(raw.as_slice()).into_bytes(),
        )))
    }

    pub(super) fn part_key(&self, salt: &[u8], iterations: u32) -> Result<AeadKey, CodedError> {
        let root = pbkdf2_hmac_sha256(&self.0, salt, iterations).map_err(|err| {
            CodedError::new(
                CODE_BACKUP_PASSPHRASE,
                format!("The passphrase could not be turned into a key: {err}"),
                "Check the backup manifest's key settings.",
            )
        })?;
        let key = AeadKey::try_from_slice(root.as_slice()).map_err(|err| {
            CodedError::new(
                CODE_BACKUP_PASSPHRASE,
                format!("The derived key is unusable: {err}"),
                "Check the backup manifest's key settings.",
            )
        })?;
        Ok(key.derive_subkey(PART_KEY_DOMAIN))
    }
}

impl std::fmt::Debug for BackupSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupSecret([REDACTED])")
    }
}
