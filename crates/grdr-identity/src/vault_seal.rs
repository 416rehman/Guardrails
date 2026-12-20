// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::{open_token, seal_token};

use crate::IdentityError;
use crate::vault::{IdentityVault, VAULT_DOMAIN};
use crate::vault_types::VaultSubjectRecord;

impl IdentityVault {
    pub fn seal_subject_token(
        &self,
        org_pseudonym: &str,
        raw_subject: &str,
        display_hint: &str,
    ) -> Result<String, IdentityError> {
        let record = VaultSubjectRecord {
            raw_subject: raw_subject.to_owned(),
            display_hint: display_hint.to_owned(),
            device_pseudonym: raw_subject.to_owned(),
            org_pseudonym: org_pseudonym.to_owned(),
        };
        let bytes = serde_json::to_vec(&record)
            .map_err(|e| IdentityError::VaultState(format!("vault serialize failed: {e}")))?;
        let aad = self.vault_aad(org_pseudonym);
        seal_token(&self.vault_aead_key, VAULT_DOMAIN, &aad, &bytes)
            .map_err(|e| IdentityError::VaultState(format!("vault seal failed: {e}")))
    }

    pub fn open_subject_token(
        &self,
        org_pseudonym: &str,
        sealed: &str,
        named_mode: bool,
        has_approved_reid: bool,
    ) -> Result<VaultSubjectRecord, IdentityError> {
        if !named_mode && !has_approved_reid {
            return Err(IdentityError::VaultState(
                "unsealing requires named mode or an approved re-identification grant".into(),
            ));
        }
        self.open_sealed_subject(org_pseudonym, sealed)
    }

    pub(crate) fn open_sealed_subject(
        &self,
        org_pseudonym: &str,
        sealed: &str,
    ) -> Result<VaultSubjectRecord, IdentityError> {
        let aad = self.vault_aad(org_pseudonym);
        let bytes = open_token(&self.vault_aead_key, VAULT_DOMAIN, &aad, sealed)
            .map_err(|e| IdentityError::VaultState(format!("vault unseal failed: {e}")))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| IdentityError::VaultState(format!("vault deserialize failed: {e}")))
    }
}
