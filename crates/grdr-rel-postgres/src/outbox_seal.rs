// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How the shared outbox seals what it keeps in PostgreSQL: destination endpoints, queued
//! jobs and dead letters, each under the cluster's outbox key and bound to its organisation
//! and identifier. The server and `grdr server migrate` both write through this codec.

use grdr_crypto::{AeadKey, SigningKeypair, open_token, seal_token};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::OrgId;
use serde_json::Value;
use zeroize::Zeroizing;

const SIGNING_SEED_DOMAIN: &str = "grdr.outbox.signing-seed.v1";
const ENDPOINT_FIELD: &str = "endpoint_url";
const DESTINATION_ID_FIELD: &str = "destination_id";

/// What a sealed value is, so a value sealed as one kind never opens as another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxSealDomain {
    Endpoint,
    Job,
    DeadLetter,
}

/// A dead letter as the shared outbox stores it: identifiers in the clear for lookups, the
/// entry sealed.
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredDeadLetter {
    item_id: String,
    destination_id: String,
    sealed: String,
}

/// A dead letter opened from its stored form.
pub struct OpenedDeadLetter {
    pub item_id: String,
    pub destination_id: String,
    pub entry_json: Zeroizing<Vec<u8>>,
}

#[derive(Clone)]
pub struct OutboxSeal {
    key: AeadKey,
}

impl OutboxSealDomain {
    const fn label(self) -> &'static str {
        match self {
            Self::Endpoint => "grdr.outbox.endpoint.v1",
            Self::Job => "grdr.outbox.job.v1",
            Self::DeadLetter => "grdr.outbox.dead-letter.v1",
        }
    }
}

impl OutboxSeal {
    #[must_use]
    pub fn new(key: AeadKey) -> Self {
        Self { key }
    }

    pub fn seal(
        &self,
        domain: OutboxSealDomain,
        org: &OrgId,
        id: &str,
        bytes: &[u8],
    ) -> Result<String, CodedError> {
        seal_token(
            &self.key,
            domain.label(),
            scoped_aad(org, id).as_bytes(),
            bytes,
        )
        .map_err(|_| protected_data_error())
    }

    pub fn open(
        &self,
        domain: OutboxSealDomain,
        org: &OrgId,
        id: &str,
        token: &str,
    ) -> Result<Zeroizing<Vec<u8>>, CodedError> {
        open_token(
            &self.key,
            domain.label(),
            scoped_aad(org, id).as_bytes(),
            token,
        )
        .map(Zeroizing::new)
        .map_err(|_| protected_data_error())
    }

    /// A new delivery signing key, sealed as `grdr_delivery_key` keeps it.
    pub fn seal_new_signer(&self) -> Result<String, CodedError> {
        let candidate = SigningKeypair::generate().map_err(|_| protected_data_error())?;
        self.seal_signer(&candidate)
    }

    /// Seals `signer` as `grdr_delivery_key` keeps it.
    pub fn seal_signer(&self, signer: &SigningKeypair) -> Result<String, CodedError> {
        let seed = Zeroizing::new(signer.seed_b64());
        seal_token(&self.key, SIGNING_SEED_DOMAIN, &[], seed.as_bytes())
            .map_err(|_| protected_data_error())
    }

    /// The delivery signing key sealed in `grdr_delivery_key`; any other outbox key fails.
    pub fn open_signer(&self, sealed: &str) -> Result<SigningKeypair, CodedError> {
        let seed = Zeroizing::new(
            open_token(&self.key, SIGNING_SEED_DOMAIN, &[], sealed)
                .map_err(|_| delivery_key_error())?,
        );
        let decoded = std::str::from_utf8(&seed).map_err(|_| delivery_key_error())?;
        SigningKeypair::from_seed_b64(decoded).map_err(|_| delivery_key_error())
    }

    /// Replaces a destination's endpoint with its sealed form, returning the stored JSON.
    pub fn seal_destination(&self, org: &OrgId, mut spec: Value) -> Result<String, CodedError> {
        let id = destination_id(&spec)?;
        let endpoint = endpoint_mut(&mut spec)?;
        let sealed = self.seal(OutboxSealDomain::Endpoint, org, &id, endpoint.as_bytes())?;
        *endpoint = sealed;
        serde_json::to_string(&spec).map_err(|_| endpoint_error())
    }

    /// The destination's settings with the endpoint opened.
    pub fn open_destination(&self, org: &OrgId, stored: &str) -> Result<Value, CodedError> {
        let mut spec: Value = serde_json::from_str(stored).map_err(|_| endpoint_error())?;
        let id = destination_id(&spec)?;
        let endpoint = endpoint_mut(&mut spec)?;
        let opened = self
            .open(OutboxSealDomain::Endpoint, org, &id, endpoint)
            .map_err(|_| endpoint_error())?;
        *endpoint = std::str::from_utf8(&opened)
            .map_err(|_| endpoint_error())?
            .to_owned();
        Ok(spec)
    }

    pub fn seal_dead_letter(
        &self,
        org: &OrgId,
        item_id: &str,
        destination_id: &str,
        entry_json: &[u8],
    ) -> Result<String, CodedError> {
        serde_json::to_string(&StoredDeadLetter {
            item_id: item_id.to_owned(),
            destination_id: destination_id.to_owned(),
            sealed: self.seal(OutboxSealDomain::DeadLetter, org, item_id, entry_json)?,
        })
        .map_err(|_| protected_data_error())
    }

    pub fn open_dead_letter(
        &self,
        org: &OrgId,
        stored: &str,
    ) -> Result<OpenedDeadLetter, CodedError> {
        let stored: StoredDeadLetter =
            serde_json::from_str(stored).map_err(|_| protected_data_error())?;
        let entry_json = self.open(
            OutboxSealDomain::DeadLetter,
            org,
            &stored.item_id,
            &stored.sealed,
        )?;
        Ok(OpenedDeadLetter {
            item_id: stored.item_id,
            destination_id: stored.destination_id,
            entry_json,
        })
    }
}

fn destination_id(spec: &Value) -> Result<String, CodedError> {
    spec.get(DESTINATION_ID_FIELD)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(endpoint_error)
}

fn endpoint_mut(spec: &mut Value) -> Result<&mut String, CodedError> {
    match spec.get_mut(ENDPOINT_FIELD) {
        Some(Value::String(endpoint)) => Ok(endpoint),
        _ => Err(endpoint_error()),
    }
}

fn scoped_aad(org: &OrgId, id: &str) -> String {
    format!("{}\0{id}", org.as_str())
}

pub fn protected_data_error() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "Could not protect or read shared delivery data.",
        "Check the shared outbox key and relational store.",
    )
}

/// The outbox key does not open the database's delivery signing key, so it is not the key
/// the cluster's servers share.
pub fn delivery_key_error() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The shared outbox key does not open this database's delivery signing key.",
        "Give every cluster server and `grdr server migrate` the same storage.outbox.key_file.",
    )
}

pub fn endpoint_error() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The shared delivery endpoint could not be protected or read.",
        "Check the shared outbox key and destination settings.",
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn seal() -> OutboxSeal {
        OutboxSeal::new(AeadKey::from_bytes([7; 32]))
    }

    fn org(id: &str) -> OrgId {
        OrgId::new(id).unwrap()
    }

    #[test]
    fn a_sealed_endpoint_opens_only_for_its_organisation_and_destination() {
        let spec = json!({"destination_id": "splunk", "endpoint_url": "https://hec.example/t0k", "paused": false});
        let stored = seal()
            .seal_destination(&org("org-a"), spec.clone())
            .unwrap();
        assert!(!stored.contains("t0k"));
        assert_eq!(
            seal().open_destination(&org("org-a"), &stored).unwrap(),
            spec
        );
        assert!(seal().open_destination(&org("org-b"), &stored).is_err());
        let moved = stored.replace("\"splunk\"", "\"other\"");
        assert!(seal().open_destination(&org("org-a"), &moved).is_err());
        let other_key = OutboxSeal::new(AeadKey::from_bytes([8; 32]));
        assert!(other_key.open_destination(&org("org-a"), &stored).is_err());
    }

    #[test]
    fn a_delivery_signer_opens_only_under_the_key_that_sealed_it() {
        let sealed = seal().seal_new_signer().unwrap();
        let signer = seal().open_signer(&sealed).unwrap();
        assert_eq!(
            seal().open_signer(&sealed).unwrap().key_id(),
            signer.key_id()
        );
        let other_key = OutboxSeal::new(AeadKey::from_bytes([8; 32]));
        let Err(err) = other_key.open_signer(&sealed) else {
            panic!("another outbox key opened the delivery signer");
        };
        assert_eq!(err.message, delivery_key_error().message);
    }

    #[test]
    fn a_destination_without_an_endpoint_is_refused() {
        let err = seal()
            .seal_destination(&org("org-a"), json!({"destination_id": "x"}))
            .unwrap_err();
        assert_eq!(err.code, CODE_STORE_IO);
    }

    #[test]
    fn a_dead_letter_opens_with_its_identifiers_and_not_as_another_kind() {
        let stored = seal()
            .seal_dead_letter(&org("org-a"), "item-1", "splunk", b"{\"secret\":1}")
            .unwrap();
        assert!(!stored.contains("secret"));
        let opened = seal().open_dead_letter(&org("org-a"), &stored).unwrap();
        assert_eq!(opened.item_id, "item-1");
        assert_eq!(opened.destination_id, "splunk");
        assert_eq!(opened.entry_json.as_slice(), b"{\"secret\":1}");
        let sealed: StoredDeadLetter = serde_json::from_str(&stored).unwrap();
        assert!(
            seal()
                .open(
                    OutboxSealDomain::Job,
                    &org("org-a"),
                    "item-1",
                    &sealed.sealed
                )
                .is_err()
        );
    }
}
