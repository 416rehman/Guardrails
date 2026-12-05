// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Organisation KEK versions and the in-process level of the hierarchy: data keys, content
//! keys, pseudonym keys, signing keys and integration secrets are wrapped under an unwrapped
//! KEK with AES-256-GCM, never by the root back end.

use jiff::Timestamp;
use jiff::civil::Date;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use grdr_ports::{KeyError, OrgId, WrappedRootSecret};

use crate::cipher::{AesKey, bound_aad};

const KEK_AAD_DOMAIN: &[u8] = b"grdr.keys.kek.v1";
const SECRET_AAD_DOMAIN: &[u8] = b"grdr.keys.secret.v1";

/// Which root holds an organisation's KEK (key modes 1 and 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyMode {
    /// The operator's Keys back end wraps the KEK.
    OperatorKms,
    /// The organisation's own key wraps the KEK; revoking it makes the data unreadable.
    CustomerManaged,
}

/// One KEK version as stored in the relational store: only ever root-wrapped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KekVersionRecord {
    pub organisation_id: OrgId,
    pub version: u32,
    pub mode: KeyMode,
    pub wrapped: WrappedRootSecret,
    pub created_at: Timestamp,
}

/// A secret wrapped in process under a KEK version, bound to its organisation and purpose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KekWrappedSecret {
    pub kek_version: u32,
    pub purpose: String,
    pub token: String,
}

/// Purpose label for the data key of one data class and one day.
pub fn data_key_purpose(class: &str, day: Date) -> Result<String, KeyError> {
    if class.is_empty()
        || !class
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.'))
    {
        return Err(KeyError::invalid(
            format!("Data class `{class}` is not a lowercase identifier."),
            "Use the data class name from the event schema.",
        ));
    }
    Ok(format!("data-key/{class}/{day}"))
}

pub(crate) fn kek_aad(org: &OrgId, version: u32) -> Vec<u8> {
    bound_aad(&[
        KEK_AAD_DOMAIN,
        org.as_str().as_bytes(),
        &version.to_be_bytes(),
    ])
}

pub(crate) fn generate_kek() -> Result<AesKey, KeyError> {
    AesKey::generate().map_err(|_| entropy())
}

pub(crate) fn wrap_under_kek(
    kek: &AesKey,
    org: &OrgId,
    kek_version: u32,
    purpose: &str,
    secret: &[u8],
) -> Result<KekWrappedSecret, KeyError> {
    let aad = secret_aad(org, kek_version, purpose);
    let token = kek
        .seal(&aad, secret)
        .map_err(|_| KeyError::unavailable("Wrap under KEK failed.", "Retry the operation."))?;
    Ok(KekWrappedSecret {
        kek_version,
        purpose: purpose.into(),
        token,
    })
}

/// Opens a secret for the purpose the caller expects. The AAD is built from
/// `expected_purpose`, never from the stored record, so a blob wrapped for one purpose cannot
/// be substituted into another purpose's slot.
pub(crate) fn unwrap_under_kek(
    kek: &AesKey,
    org: &OrgId,
    expected_purpose: &str,
    wrapped: &KekWrappedSecret,
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    if wrapped.purpose != expected_purpose {
        return Err(KeyError::integrity(
            "Wrapped secret was made for a different purpose.",
            "Check that the record belongs to the slot it was read from.",
        ));
    }
    let aad = secret_aad(org, wrapped.kek_version, expected_purpose);
    kek.open(&aad, &wrapped.token).map_err(|_| {
        KeyError::integrity(
            "Wrapped secret did not authenticate under the organisation KEK.",
            "Check that the record belongs to this organisation, version and purpose.",
        )
    })
}

fn secret_aad(org: &OrgId, kek_version: u32, purpose: &str) -> Vec<u8> {
    bound_aad(&[
        SECRET_AAD_DOMAIN,
        org.as_str().as_bytes(),
        &kek_version.to_be_bytes(),
        purpose.as_bytes(),
    ])
}

fn entropy() -> KeyError {
    KeyError::unavailable("No entropy for a key.", "Retry the operation.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_key_purpose_rejects_separators() {
        let day = Date::constant(2026, 12, 5);
        assert_eq!(
            data_key_purpose("decision", day).unwrap(),
            "data-key/decision/2026-12-05"
        );
        assert!(data_key_purpose("decision/../x", day).is_err());
        assert!(data_key_purpose("", day).is_err());
    }

    #[test]
    fn a_blob_for_one_purpose_never_opens_for_another() {
        let kek = generate_kek().unwrap();
        let org = OrgId::new("org-a").unwrap();
        let blob = wrap_under_kek(&kek, &org, 1, "integration-secret/psa", b"s").unwrap();
        assert!(unwrap_under_kek(&kek, &org, "integration-secret/psa", &blob).is_ok());
        let mut relabelled = blob.clone();
        relabelled.purpose = "data-key/decision/2026-12-05".into();
        let err = unwrap_under_kek(&kek, &org, "data-key/decision/2026-12-05", &relabelled);
        assert!(err.is_err());
        assert!(unwrap_under_kek(&kek, &org, "data-key/decision/2026-12-05", &blob).is_err());
    }
}
