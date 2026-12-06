// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The console-signed uninstall authorisation an enrolled Protected machine needs before it
//! may be removed (D-31, docs/design/24 section 3).

use grdr_crypto::verify_bytes;
use grdr_model::enrolment::FleetTrust;
use grdr_model::key_purpose::KeyPurpose;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

const AUTHORISATION_DOMAIN: &str = "grdr.uninstall.authorisation.v1";
const AUTHORISATION_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AuthorisationError {
    #[error(
        "GRDR-UNINSTALL-0001: this machine is enrolled and Protected, so removing it needs an uninstall authorisation signed for this device by your console; pass it with --authorisation <file>"
    )]
    Missing,
    #[error("GRDR-UNINSTALL-0001: the uninstall authorisation is not valid: {0}")]
    Invalid(&'static str),
    #[error("GRDR-UNINSTALL-0002: the enrolment record cannot be read, so removal is refused: {0}")]
    RecordUnreadable(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorisationFile {
    version: u32,
    deployment_id: String,
    device_key_id: String,
    issued_at: String,
    not_after: String,
    key_id: String,
    signature_b64: String,
}

#[derive(Serialize)]
struct SignedPayload<'a> {
    version: u32,
    deployment_id: &'a str,
    device_key_id: &'a str,
    issued_at: &'a str,
    not_after: &'a str,
    key_id: &'a str,
}

/// Accepts the authorisation only when a key the deployment pinned for grants signed it for this
/// device and `now` falls inside its validity window.
pub(crate) fn verify_authorisation(
    raw: &[u8],
    trust: &FleetTrust,
    local_device_key_id: &str,
    now: Timestamp,
) -> Result<(), AuthorisationError> {
    let file: AuthorisationFile = serde_json::from_slice(raw)
        .map_err(|_| AuthorisationError::Invalid("it is not an authorisation document"))?;
    if file.version != AUTHORISATION_VERSION {
        return Err(AuthorisationError::Invalid("unsupported version"));
    }
    match trust.deployment_id.as_deref() {
        Some(id) if id == file.deployment_id => {}
        _ => return Err(AuthorisationError::Invalid("it is for another deployment")),
    }
    if file.device_key_id != local_device_key_id {
        return Err(AuthorisationError::Invalid("it is for another device"));
    }
    let issued_at = parse_time(&file.issued_at)?;
    let not_after = parse_time(&file.not_after)?;
    if now < issued_at {
        return Err(AuthorisationError::Invalid("it is not valid yet"));
    }
    if now >= not_after {
        return Err(AuthorisationError::Invalid("it has expired"));
    }
    let key = trust
        .pinned_keys
        .iter()
        .find(|key| key.key_id == file.key_id && key.purposes.contains(&KeyPurpose::Grant))
        .ok_or(AuthorisationError::Invalid(
            "it is signed by a key this device does not trust for grants",
        ))?;
    let payload = serde_json::to_vec(&SignedPayload {
        version: file.version,
        deployment_id: &file.deployment_id,
        device_key_id: &file.device_key_id,
        issued_at: &file.issued_at,
        not_after: &file.not_after,
        key_id: &file.key_id,
    })
    .map_err(|_| AuthorisationError::Invalid("it cannot be checked"))?;
    verify_bytes(
        &key.public_key_b64,
        AUTHORISATION_DOMAIN,
        &payload,
        &file.signature_b64,
    )
    .map_err(|_| AuthorisationError::Invalid("the signature does not match"))
}

fn parse_time(text: &str) -> Result<Timestamp, AuthorisationError> {
    text.parse()
        .map_err(|_| AuthorisationError::Invalid("a time in it is not a valid timestamp"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use grdr_crypto::SigningKeypair;
    use grdr_model::api::TrustedKeyInfo;

    pub(crate) const DEVICE: &str = "kid_0011223344556677";
    const WINDOW: (&str, &str) = ("2026-12-01T00:00:00Z", "2026-12-10T00:00:00Z");

    pub(crate) fn signed(
        keypair: &SigningKeypair,
        key_id: &str,
        deployment: &str,
        device: &str,
        window: (&str, &str),
    ) -> Vec<u8> {
        let payload = serde_json::to_vec(&SignedPayload {
            version: 1,
            deployment_id: deployment,
            device_key_id: device,
            issued_at: window.0,
            not_after: window.1,
            key_id,
        })
        .expect("payload");
        let signature = keypair.sign_bytes(AUTHORISATION_DOMAIN, &payload);
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "deployment_id": deployment,
            "device_key_id": device,
            "issued_at": window.0,
            "not_after": window.1,
            "key_id": key_id,
            "signature_b64": signature,
        }))
        .expect("document")
    }

    pub(crate) fn trust(keypair: &SigningKeypair, purposes: Vec<KeyPurpose>) -> FleetTrust {
        FleetTrust {
            deployment_id: Some("dep-1".into()),
            pinned_keys: vec![TrustedKeyInfo {
                key_id: "console-1".into(),
                public_key_b64: keypair.public_key_b64(),
                purposes,
            }],
            ..FleetTrust::default()
        }
    }

    pub(crate) fn valid_document(keypair: &SigningKeypair) -> Vec<u8> {
        signed(keypair, "console-1", "dep-1", DEVICE, WINDOW)
    }

    pub(crate) fn now() -> Timestamp {
        "2026-12-05T00:00:00Z".parse().expect("time")
    }

    fn keypair() -> SigningKeypair {
        SigningKeypair::generate().expect("keypair")
    }

    #[test]
    fn accepts_a_grant_key_signature_for_this_device_inside_its_window() {
        let key = keypair();
        let pinned = trust(&key, vec![KeyPurpose::Grant]);
        assert_eq!(
            verify_authorisation(&valid_document(&key), &pinned, DEVICE, now()),
            Ok(())
        );
    }

    #[test]
    fn refuses_another_device_deployment_expiry_and_future_issue() {
        let key = keypair();
        let pinned = trust(&key, vec![KeyPurpose::Grant]);
        let past = ("2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z");
        let future = ("2026-12-06T00:00:00Z", "2026-12-07T00:00:00Z");
        for raw in [
            signed(&key, "console-1", "dep-1", "kid_other", WINDOW),
            signed(&key, "console-1", "dep-2", DEVICE, WINDOW),
            signed(&key, "console-1", "dep-1", DEVICE, past),
            signed(&key, "console-1", "dep-1", DEVICE, future),
        ] {
            assert!(matches!(
                verify_authorisation(&raw, &pinned, DEVICE, now()),
                Err(AuthorisationError::Invalid(_))
            ));
        }
    }

    #[test]
    fn refuses_a_key_without_the_grant_purpose_and_a_forged_signature() {
        let key = keypair();
        let raw = valid_document(&key);
        let wrong_purpose = trust(&key, vec![KeyPurpose::OrgIntel]);
        assert!(verify_authorisation(&raw, &wrong_purpose, DEVICE, now()).is_err());

        let forged = valid_document(&keypair());
        let pinned = trust(&key, vec![KeyPurpose::Grant]);
        assert!(verify_authorisation(&forged, &pinned, DEVICE, now()).is_err());
    }

    #[test]
    fn refuses_a_tampered_window_unknown_fields_and_non_documents() {
        let key = keypair();
        let pinned = trust(&key, vec![KeyPurpose::Grant]);
        let text = String::from_utf8(valid_document(&key))
            .expect("utf8")
            .replace("2026-12-10", "2027-12-10");
        assert!(verify_authorisation(text.as_bytes(), &pinned, DEVICE, now()).is_err());
        assert!(
            verify_authorisation(br#"{"version":1,"extra":1}"#, &pinned, DEVICE, now()).is_err()
        );
        assert!(verify_authorisation(b"not json", &pinned, DEVICE, now()).is_err());
    }
}
