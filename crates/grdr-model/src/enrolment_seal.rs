// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The enrolment record as the service keeps it on disk: the record and the service's signature
//! over it. The service signs every record it writes with its own key and checks the signature on
//! every load, so a record edited by hand is refused rather than followed.

use grdr_crypto::SigningKeypair;
use serde::{Deserialize, Serialize};

use crate::enrolment::DeviceLifecycleState;

/// Separates enrolment record signatures from every other signature the service key makes.
const RECORD_SIGNATURE_DOMAIN: &str = "grdr.enrolment-record.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEnrolmentRecord {
    pub record: DeviceLifecycleState,
    /// The id of the service key that signed `record`.
    pub key_id: String,
    /// Base64 Ed25519 signature over the record's JSON encoding.
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordSealError {
    #[error("the record could not be encoded: {0}")]
    Encode(String),
    #[error("the record was signed by another key than this service's")]
    OtherKey,
    #[error("the record's signature does not match its contents")]
    Signature,
}

impl SignedEnrolmentRecord {
    pub fn sign(
        record: DeviceLifecycleState,
        key: &SigningKeypair,
    ) -> Result<Self, RecordSealError> {
        let signature = key.sign_bytes(RECORD_SIGNATURE_DOMAIN, &signed_bytes(&record)?);
        Ok(Self {
            record,
            key_id: key.key_id().to_owned(),
            signature,
        })
    }

    /// The record, once `key` is shown to have signed exactly these contents.
    pub fn verify(self, key: &SigningKeypair) -> Result<DeviceLifecycleState, RecordSealError> {
        if self.key_id != key.key_id() {
            return Err(RecordSealError::OtherKey);
        }
        grdr_crypto::verify_bytes(
            &key.public_key_b64(),
            RECORD_SIGNATURE_DOMAIN,
            &signed_bytes(&self.record)?,
            &self.signature,
        )
        .map_err(|_| RecordSealError::Signature)?;
        Ok(self.record)
    }

    /// Reads the inner record from a signed envelope without the service's private key.
    /// Rejects bare unsigned records, missing signature metadata, and invalid fields.
    pub fn extract_record(raw: &[u8]) -> Result<DeviceLifecycleState, String> {
        let signed: Self = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
        if signed.key_id.trim().is_empty() || signed.signature.trim().is_empty() {
            return Err("the enrolment record is missing signature metadata".into());
        }
        signed.record.validate().map_err(|e| e.to_string())?;
        Ok(signed.record)
    }
}

/// The record's own encoding, so whitespace or field order in the file never changes what was
/// signed, while any change to a value does.
fn signed_bytes(record: &DeviceLifecycleState) -> Result<Vec<u8>, RecordSealError> {
    serde_json::to_vec(record).map_err(|e| RecordSealError::Encode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InstallProfile;
    use crate::enrolment::{CaptureLevel, DeviceAdmission, FleetTrust, LOCAL_ORG_ID};
    use jiff::Timestamp;

    fn enrolled(locked_rules: Vec<String>) -> DeviceLifecycleState {
        DeviceLifecycleState::Enrolled {
            server_url: "https://fleet.example.test".to_owned(),
            profile: InstallProfile::Protected,
            capture_level: CaptureLevel::Metadata,
            local_org_alias: LOCAL_ORG_ID.to_owned(),
            server_org_id: "org_test".to_owned(),
            readers: Vec::new(),
            locked_rules,
            admission: DeviceAdmission::Admitted,
            backfill_audit: false,
            history_preserved_entries: 0,
            joined_at: Timestamp::UNIX_EPOCH,
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
            fleet_trust: Box::new(FleetTrust::default()),
        }
    }

    #[test]
    fn a_signed_record_verifies_after_a_round_trip_through_its_file_text() {
        let key = SigningKeypair::generate().expect("key");
        let signed =
            SignedEnrolmentRecord::sign(enrolled(vec!["rule-a".into()]), &key).expect("sign");
        let text = serde_json::to_string_pretty(&signed).expect("encode");
        let back: SignedEnrolmentRecord = serde_json::from_str(&text).expect("decode");
        assert_eq!(back.verify(&key), Ok(enrolled(vec!["rule-a".into()])));
    }

    #[test]
    fn a_changed_record_or_another_key_is_refused() {
        let key = SigningKeypair::generate().expect("key");
        let original =
            SignedEnrolmentRecord::sign(enrolled(vec!["rule-a".into()]), &key).expect("sign");
        let mut changed = original.clone();
        changed.record = enrolled(Vec::new());
        assert_eq!(changed.verify(&key), Err(RecordSealError::Signature));
        let other = SigningKeypair::generate().expect("key");
        assert_eq!(original.verify(&other), Err(RecordSealError::OtherKey));
    }
}
