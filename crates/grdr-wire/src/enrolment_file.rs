// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! What a joining machine trusts before it trusts the server: the enrolment file the server signs
//! with its fleet key, and the enrolment offer the server signs when an enrolment key verifies.
//! A machine never takes a key to trust from the same document that the key signs unless that
//! document reached it over a channel the administrator controls (an enrolment file) or the key
//! matches a fingerprint pinned some other way.

use grdr_crypto::{SigningKeypair, sha256_digest, verify_bytes};
use grdr_model::enrolment::{CaptureLevel, is_spki_pin, validate_server_fields};
use grdr_model::{KeyPurpose, TrustedKeyInfo};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::WireError;

pub const ENROLMENT_VERIFY_PATH: &str = "/v1/enrolment/verify";
pub const ENROLMENT_CREDENTIAL_HEADER: &str = "x-guardrails-enroll-token";
pub const ENROLMENT_FILE_VERSION: u32 = 2;
/// The prefix of a fleet key fingerprint, the SHA-256 of its raw public key.
pub const FINGERPRINT_PREFIX: &str = "sha256:";
/// The prefix of a TUF root metadata fingerprint, the SHA-256 of its canonical root JSON.
pub const ROOT_FINGERPRINT_PREFIX: &str = "fp_";
const ROOT_FINGERPRINT_HEX_LEN: usize = 64;

const FILE_SIGNATURE_DOMAIN: &str = "grdr.enrol.file.v2";
const OFFER_SIGNATURE_DOMAIN: &str = "grdr.enrol.offer.v1";

/// What the server says about itself in an enrolment file. The fleet key signs all of it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerIdentity {
    pub server_origin: String,
    pub deployment_id: String,
    pub fleet_key: TrustedKeyInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_tls_anchors: Option<String>,
    /// SHA-256 hashes of the server certificate's public key, enforced in every handshake.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_spki_pins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_root_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_root_fingerprint: Option<String>,
}

/// `enrol.toml`: the enrolment key and the server identity its fleet key signed. The key itself is
/// not signed, so a deployment tool can render the identity once and add a key per wave.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentFile {
    pub version: u32,
    pub token: String,
    pub signature: String,
    pub server: ServerIdentity,
}

/// The terms a server offers a machine that holds an active enrolment key, signed by a fleet key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentOffer {
    pub deployment_id: String,
    pub org_id: String,
    pub fleet_keys: Vec<TrustedKeyInfo>,
    pub capture_level: CaptureLevel,
    pub readers: Vec<String>,
    pub locked_rules: Vec<String>,
    /// An administrator approves the machine before organisation packs apply.
    pub requires_approval: bool,
}

/// An [`EnrolmentOffer`] and the fleet key signature over it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEnrolmentOffer {
    pub offer: EnrolmentOffer,
    pub signing_key_id: String,
    pub signature: String,
}

impl Drop for EnrolmentFile {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl ServerIdentity {
    fn canonical(&self) -> Result<Vec<u8>, WireError> {
        serde_json::to_vec(self).map_err(|e| WireError::Codec(e.to_string()))
    }

    /// Signs the identity with the server's fleet key.
    pub fn sign(&self, fleet_key: &SigningKeypair) -> Result<String, WireError> {
        Ok(fleet_key.sign_bytes(FILE_SIGNATURE_DOMAIN, &self.canonical()?))
    }
}

impl EnrolmentFile {
    /// The server identity, once the file is a known version, well formed and signed by the
    /// fleet key it names. An unsigned file or one signed by any other key is refused. The file
    /// itself is the trust root, delivered over a channel the administrator trusts: its signature
    /// shows it is whole, not who wrote it.
    pub fn verified_identity(&self) -> Result<&ServerIdentity, WireError> {
        if self.version != ENROLMENT_FILE_VERSION {
            return Err(refused("unsupported enrolment file version"));
        }
        let identity = &self.server;
        if !identity.fleet_key.allows(KeyPurpose::CheckinReply) {
            return Err(refused("the enrolment file names no fleet key"));
        }
        if identity
            .server_spki_pins
            .iter()
            .any(|pin| !is_spki_pin(pin))
        {
            return Err(refused(
                "the enrolment file holds a malformed certificate pin",
            ));
        }
        if identity
            .deployment_root_fingerprint
            .as_deref()
            .is_some_and(|fp| !is_root_fingerprint(fp))
        {
            return Err(refused(
                "the enrolment file holds a malformed deployment root fingerprint",
            ));
        }
        if self.signature.trim().is_empty() {
            return Err(refused("the enrolment file is not signed"));
        }
        verify_bytes(
            &identity.fleet_key.public_key_b64,
            FILE_SIGNATURE_DOMAIN,
            &identity.canonical()?,
            &self.signature,
        )
        .map_err(|_| refused("the enrolment file signature does not match its fleet key"))?;
        Ok(identity)
    }
}

impl EnrolmentOffer {
    fn canonical(&self) -> Result<Vec<u8>, WireError> {
        serde_json::to_vec(self).map_err(|e| WireError::Codec(e.to_string()))
    }

    /// Signs the offer with the fleet key, which must be one of the offered keys.
    pub fn sign(self, fleet_key: &SigningKeypair) -> Result<SignedEnrolmentOffer, WireError> {
        let signature = fleet_key.sign_bytes(OFFER_SIGNATURE_DOMAIN, &self.canonical()?);
        Ok(SignedEnrolmentOffer {
            offer: self,
            signing_key_id: fleet_key.key_id().to_owned(),
            signature,
        })
    }
}

impl SignedEnrolmentOffer {
    /// The key that signed the offer, as the offer lists it.
    #[must_use]
    pub fn signing_key(&self) -> Option<&TrustedKeyInfo> {
        self.offer
            .fleet_keys
            .iter()
            .find(|key| key.key_id == self.signing_key_id)
    }

    /// The offer, once `root` (a fleet key the machine pinned before it asked) signed it and the
    /// offer lists `root` itself among the fleet keys to pin. Keys that do not come with the
    /// pinned root's signature never reach the machine.
    pub fn verify(&self, root: &TrustedKeyInfo) -> Result<&EnrolmentOffer, WireError> {
        let offered = self
            .signing_key()
            .ok_or_else(|| refused("the offer is not signed by a key it lists"))?;
        if offered.key_id != root.key_id
            || offered.public_key_b64 != root.public_key_b64
            || !offered.allows(KeyPurpose::CheckinReply)
        {
            return Err(refused(
                "the offer is not signed by the fleet key this machine pinned",
            ));
        }
        verify_bytes(
            &root.public_key_b64,
            OFFER_SIGNATURE_DOMAIN,
            &self.offer.canonical()?,
            &self.signature,
        )
        .map_err(|_| refused("the offer signature does not verify"))?;
        let offer = &self.offer;
        if offer.deployment_id.trim().is_empty()
            || offer
                .deployment_id
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(refused("the offer names no deployment"));
        }
        validate_server_fields(&offer.org_id, &offer.readers, &offer.locked_rules)
            .map_err(|e| refused(&e.to_string()))?;
        Ok(offer)
    }
}

/// True when `value` is `fp_` followed by 64 lowercase hexadecimal digits.
#[must_use]
pub fn is_root_fingerprint(value: &str) -> bool {
    value
        .strip_prefix(ROOT_FINGERPRINT_PREFIX)
        .is_some_and(|hex| {
            hex.len() == ROOT_FINGERPRINT_HEX_LEN
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
}

/// `sha256:<hex>` of a fleet key's raw public key, the form a person compares and pins.
pub fn key_fingerprint(public_key_b64: &str) -> Result<String, WireError> {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64.trim())
        .map_err(|_| WireError::Codec("fleet key is not base64".into()))?;
    let digest = sha256_digest(&raw);
    let mut hex = String::with_capacity(FINGERPRINT_PREFIX.len().saturating_add(64));
    hex.push_str(FINGERPRINT_PREFIX);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(hex)
}

fn refused(reason: &str) -> WireError {
    WireError::Crypto(format!("GRDR-ENROL-0003: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fleet() -> SigningKeypair {
        SigningKeypair::generate().expect("fleet key")
    }

    fn fleet_info(key: &SigningKeypair) -> TrustedKeyInfo {
        TrustedKeyInfo::new(
            key.key_id(),
            key.public_key_b64(),
            &[KeyPurpose::CheckinReply],
        )
    }

    fn identity(key: &SigningKeypair) -> ServerIdentity {
        ServerIdentity {
            server_origin: "https://fleet.example.test".into(),
            deployment_id: "dep-1".into(),
            fleet_key: fleet_info(key),
            server_tls_anchors: None,
            server_spki_pins: vec!["ab".repeat(32)],
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
        }
    }

    fn file(identity: ServerIdentity, signature: String) -> EnrolmentFile {
        EnrolmentFile {
            version: ENROLMENT_FILE_VERSION,
            token: "grdr_wk_key".into(),
            signature,
            server: identity,
        }
    }

    #[test]
    fn an_enrolment_file_needs_the_signature_of_the_fleet_key_it_names() {
        let key = fleet();
        let id = identity(&key);
        let signed = file(id.clone(), id.sign(&key).expect("sign"));
        assert_eq!(signed.verified_identity().expect("verifies"), &id);

        assert!(file(id.clone(), String::new()).verified_identity().is_err());

        let other = fleet();
        let by_other = file(id.clone(), id.sign(&other).expect("sign"));
        assert!(by_other.verified_identity().is_err());

        let mut swapped = id.clone();
        swapped.fleet_key = fleet_info(&other);
        let swapped_file = file(swapped, id.sign(&key).expect("sign"));
        assert!(swapped_file.verified_identity().is_err());

        let mut moved = id.clone();
        moved.server_origin = "https://evil.example.test".into();
        assert!(
            file(moved, id.sign(&key).expect("sign"))
                .verified_identity()
                .is_err()
        );
    }

    #[test]
    fn an_offer_opens_only_under_the_pinned_root() {
        let key = fleet();
        let offer = EnrolmentOffer {
            deployment_id: "dep-1".into(),
            org_id: "org_b".into(),
            fleet_keys: vec![fleet_info(&key)],
            capture_level: CaptureLevel::Metadata,
            readers: vec!["Security team".into()],
            locked_rules: vec!["essentials.no-secret-exfil".into()],
            requires_approval: true,
        };
        let signed = offer.clone().sign(&key).expect("sign");
        assert_eq!(signed.verify(&fleet_info(&key)).expect("opens"), &offer);

        let proxy = fleet();
        let forged = offer.clone().sign(&proxy).expect("sign");
        assert!(forged.verify(&fleet_info(&key)).is_err());

        let mut swapped = offer.clone();
        swapped.fleet_keys = vec![fleet_info(&proxy)];
        let swapped = swapped.sign(&proxy).expect("sign");
        assert!(swapped.verify(&fleet_info(&key)).is_err());

        let mut tampered = signed.clone();
        tampered.offer.readers.push("Everyone".into());
        assert!(tampered.verify(&fleet_info(&key)).is_err());
    }

    #[test]
    fn a_fingerprint_is_the_hash_of_the_raw_key() {
        let key = fleet();
        let fp = key_fingerprint(&key.public_key_b64()).expect("fingerprint");
        assert!(fp.starts_with(FINGERPRINT_PREFIX));
        assert_eq!(fp.len(), FINGERPRINT_PREFIX.len() + 64);
        assert!(key_fingerprint("not base64!").is_err());
    }

    #[test]
    fn deployment_root_fingerprint_must_be_canonical_fp_hex() {
        let key = fleet();
        let valid_fp = format!("{ROOT_FINGERPRINT_PREFIX}{}", "0a".repeat(32));
        assert!(is_root_fingerprint(&valid_fp));
        for bad in [
            "",
            "fp_",
            "sha256:00",
            &format!("fp_{}", "0A".repeat(32)),
            &format!("fp_{}", "0a".repeat(31)),
            &format!(" fp_{}", "0a".repeat(32)),
        ] {
            assert!(!is_root_fingerprint(bad), "{bad:?}");
            let mut id = identity(&key);
            id.deployment_root_fingerprint = Some(bad.to_owned());
            let signed = file(id.clone(), id.sign(&key).expect("sign"));
            assert!(signed.verified_identity().is_err(), "{bad:?}");
        }
        let mut id = identity(&key);
        id.deployment_root_fingerprint = Some(valid_fp);
        let signed = file(id.clone(), id.sign(&key).expect("sign"));
        assert_eq!(signed.verified_identity().expect("verifies"), &id);
    }
}
