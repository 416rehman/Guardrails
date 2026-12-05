// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Organisation KEK versions and the in-process level of the hierarchy: data keys, content
//! keys, pseudonym keys, signing keys and integration secrets are wrapped under an unwrapped
//! KEK, never by the root back end.

use jiff::Timestamp;
use jiff::civil::Date;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use grdr_crypto::{AeadKey, fill_random, open_token, seal_token};
use grdr_ports::{KeyError, OrgId, WrappedRootSecret};

const KEK_AAD_DOMAIN: &[u8] = b"grdr.keys.kek.v1";
const SECRET_AAD_DOMAIN: &[u8] = b"grdr.keys.secret.v1";
const SECRET_SEAL_DOMAIN: &str = "grdr.keys.secret.v1";
pub(crate) const KEY_LEN: usize = 32;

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

pub(crate) fn generate_secret() -> Result<Zeroizing<[u8; KEY_LEN]>, KeyError> {
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    fill_random(bytes.as_mut_slice()).map_err(|e| {
        KeyError::unavailable(format!("No entropy for a key: {e}"), "Retry the operation.")
    })?;
    Ok(bytes)
}

pub(crate) fn wrap_under_kek(
    kek: &AeadKey,
    org: &OrgId,
    kek_version: u32,
    purpose: &str,
    secret: &[u8],
) -> Result<KekWrappedSecret, KeyError> {
    let aad = secret_aad(org, kek_version, purpose);
    let token = seal_token(kek, SECRET_SEAL_DOMAIN, &aad, secret).map_err(|e| {
        KeyError::unavailable(
            format!("Wrap under KEK failed: {e}"),
            "Retry the operation.",
        )
    })?;
    Ok(KekWrappedSecret {
        kek_version,
        purpose: purpose.into(),
        token,
    })
}

pub(crate) fn unwrap_under_kek(
    kek: &AeadKey,
    org: &OrgId,
    wrapped: &KekWrappedSecret,
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let aad = secret_aad(org, wrapped.kek_version, &wrapped.purpose);
    open_token(kek, SECRET_SEAL_DOMAIN, &aad, &wrapped.token)
        .map(Zeroizing::new)
        .map_err(|_| {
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

/// Length-prefixed concatenation, so no two part lists encode to the same bytes.
fn bound_aad(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aad_parts_cannot_be_shifted() {
        assert_ne!(bound_aad(&[b"ab", b"c"]), bound_aad(&[b"a", b"bc"]));
    }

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
}
