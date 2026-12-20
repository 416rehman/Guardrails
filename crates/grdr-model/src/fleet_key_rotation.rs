// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The statement a fleet key signs to hand its place to a successor (design 22 section 4.4). A
//! check-in reply is vouched for by a short-lived response key, which cannot change who is trusted
//! for check-in replies; this statement, signed by the fleet key itself, can.

use grdr_crypto::{SigningKeypair, public_key_id_b64, verify_bytes};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{KeyPurpose, TrustedKeyInfo};

/// Domain of the old key's signature over a statement.
pub const FLEET_KEY_ROTATION_DOMAIN: &str = "grdr.fleet-key-rotation.v1\0";

const STATEMENT_VERSION: u32 = 1;

/// A successor fleet key, named and signed by the key it replaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetKeyRotation {
    pub deployment_id: String,
    pub old_key_id: String,
    pub new_key_id: String,
    pub new_public_key_b64: String,
    pub not_before: Timestamp,
    pub expires: Timestamp,
    pub signature_b64: String,
}

/// Why a statement does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RotationError {
    #[error("the statement names a key that is not trusted for check-in replies")]
    UnknownOldKey,
    #[error("the statement's timestamps are invalid")]
    BadTimestamp,
    #[error("the statement's validity is empty or longer than the limit")]
    BadValidity,
    #[error("the statement is not valid yet")]
    NotYetValid,
    #[error("the statement has expired")]
    Expired,
    #[error("the successor is not a usable Ed25519 public key")]
    BadPublicKey,
    #[error("the statement was not signed by the key it names")]
    BadSignature,
    #[error("the statement cannot be encoded")]
    Unencodable,
}

#[derive(Serialize)]
struct Signable<'a> {
    version: u32,
    deployment_id: &'a str,
    old_key_id: &'a str,
    new_key_id: &'a str,
    new_public_key_b64: &'a str,
    not_before_unix_s: i64,
    expires_unix_s: i64,
}

impl FleetKeyRotation {
    /// A statement signed by `old_key`, naming it as the key that hands on.
    pub fn issue(
        old_key: &SigningKeypair,
        deployment_id: impl Into<String>,
        new_key_id: impl Into<String>,
        new_public_key_b64: impl Into<String>,
        not_before: Timestamp,
        expires: Timestamp,
    ) -> Result<Self, RotationError> {
        let mut statement = Self {
            deployment_id: deployment_id.into(),
            old_key_id: old_key.key_id().to_owned(),
            new_key_id: new_key_id.into(),
            new_public_key_b64: new_public_key_b64.into(),
            not_before,
            expires,
            signature_b64: String::new(),
        };
        let payload = statement.canonical_payload()?;
        statement.signature_b64 = old_key.sign_bytes(FLEET_KEY_ROTATION_DOMAIN, &payload);
        Ok(statement)
    }

    /// The bytes the old key signs: every field but the signature.
    pub fn canonical_payload(&self) -> Result<Vec<u8>, RotationError> {
        serde_json::to_vec(&Signable {
            version: STATEMENT_VERSION,
            deployment_id: &self.deployment_id,
            old_key_id: &self.old_key_id,
            new_key_id: &self.new_key_id,
            new_public_key_b64: &self.new_public_key_b64,
            not_before_unix_s: self.not_before.as_second(),
            expires_unix_s: self.expires.as_second(),
        })
        .map_err(|_| RotationError::Unencodable)
    }

    /// Checks the statement against `old_key`, the key it must be signed by, at `now`. It says
    /// nothing about the deployment or which keys the device already holds: the caller owns both.
    pub fn verify(
        &self,
        old_key: &TrustedKeyInfo,
        now: Timestamp,
        max_validity_s: i64,
    ) -> Result<(), RotationError> {
        if old_key.key_id != self.old_key_id || !old_key.allows(KeyPurpose::CheckinReply) {
            return Err(RotationError::UnknownOldKey);
        }
        if self.not_before.subsec_nanosecond() != 0 || self.expires.subsec_nanosecond() != 0 {
            return Err(RotationError::BadTimestamp);
        }
        let validity_s = self
            .expires
            .as_second()
            .saturating_sub(self.not_before.as_second());
        if validity_s <= 0 || validity_s > max_validity_s {
            return Err(RotationError::BadValidity);
        }
        public_key_id_b64(&self.new_public_key_b64).map_err(|_| RotationError::BadPublicKey)?;
        let payload = self.canonical_payload()?;
        verify_bytes(
            &old_key.public_key_b64,
            FLEET_KEY_ROTATION_DOMAIN,
            &payload,
            &self.signature_b64,
        )
        .map_err(|_| RotationError::BadSignature)?;
        let now_s = now.as_second();
        if now_s < self.not_before.as_second() {
            return Err(RotationError::NotYetValid);
        }
        if now_s > self.expires.as_second() {
            return Err(RotationError::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKeypairExt as _;

    const MAX_VALIDITY_S: i64 = 3_600;

    struct Fixture {
        old: SigningKeypair,
        new: SigningKeypair,
        now: Timestamp,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                old: SigningKeypair::generate().expect("old key"),
                new: SigningKeypair::generate().expect("new key"),
                now: Timestamp::from_second(1_760_000_000).expect("time"),
            }
        }

        fn at(&self, offset_s: i64) -> Timestamp {
            Timestamp::from_second(self.now.as_second().saturating_add(offset_s)).expect("time")
        }

        fn statement(&self, not_before_s: i64, expires_s: i64) -> FleetKeyRotation {
            FleetKeyRotation::issue(
                &self.old,
                "dep-1",
                self.new.key_id(),
                self.new.public_key_b64(),
                self.at(not_before_s),
                self.at(expires_s),
            )
            .expect("issue")
        }

        fn old_info(&self) -> TrustedKeyInfo {
            self.old.public_info_for(&[KeyPurpose::CheckinReply])
        }
    }

    #[test]
    fn a_statement_signed_by_the_old_key_inside_its_validity_holds() {
        let f = Fixture::new();
        let statement = f.statement(-60, 600);
        assert_eq!(
            statement.verify(&f.old_info(), f.now, MAX_VALIDITY_S),
            Ok(())
        );
    }

    #[test]
    fn a_statement_outside_its_validity_is_refused() {
        let f = Fixture::new();
        assert_eq!(
            f.statement(-600, -60)
                .verify(&f.old_info(), f.now, MAX_VALIDITY_S),
            Err(RotationError::Expired)
        );
        assert_eq!(
            f.statement(60, 600)
                .verify(&f.old_info(), f.now, MAX_VALIDITY_S),
            Err(RotationError::NotYetValid)
        );
        assert_eq!(
            f.statement(0, 0)
                .verify(&f.old_info(), f.now, MAX_VALIDITY_S),
            Err(RotationError::BadValidity)
        );
        assert_eq!(
            f.statement(-60, MAX_VALIDITY_S)
                .verify(&f.old_info(), f.now, MAX_VALIDITY_S),
            Err(RotationError::BadValidity),
            "a statement longer than the limit is refused whatever its signature"
        );
    }

    #[test]
    fn a_statement_signed_by_another_key_is_refused() {
        let f = Fixture::new();
        let other = SigningKeypair::generate().expect("other key");
        let mut forged = f.statement(-60, 600);
        forged.signature_b64 = other.sign_bytes(
            FLEET_KEY_ROTATION_DOMAIN,
            &forged.canonical_payload().expect("payload"),
        );
        assert_eq!(
            forged.verify(&f.old_info(), f.now, MAX_VALIDITY_S),
            Err(RotationError::BadSignature)
        );
    }

    #[test]
    fn a_statement_that_names_another_key_or_a_key_without_the_purpose_is_refused() {
        let f = Fixture::new();
        let statement = f.statement(-60, 600);
        let other = SigningKeypair::generate().expect("other key");
        assert_eq!(
            statement.verify(&other.public_info(), f.now, MAX_VALIDITY_S),
            Err(RotationError::UnknownOldKey)
        );
        let grant_only = f.old.public_info_for(&[KeyPurpose::Grant]);
        assert_eq!(
            statement.verify(&grant_only, f.now, MAX_VALIDITY_S),
            Err(RotationError::UnknownOldKey)
        );
    }

    #[test]
    fn changing_any_signed_field_breaks_the_signature() {
        let f = Fixture::new();
        let intruder = SigningKeypair::generate().expect("intruder key");
        let signed = f.statement(-60, 600);
        let edits: [fn(&mut FleetKeyRotation, &SigningKeypair); 4] = [
            |s, _| s.deployment_id = "dep-2".to_owned(),
            |s, _| s.new_key_id = "renamed".to_owned(),
            |s, intruder| s.new_public_key_b64 = intruder.public_key_b64(),
            |s, _| {
                s.expires =
                    Timestamp::from_second(s.expires.as_second().saturating_add(1)).expect("time")
            },
        ];
        for edit in edits {
            let mut tampered = signed.clone();
            edit(&mut tampered, &intruder);
            assert_eq!(
                tampered.verify(&f.old_info(), f.now, MAX_VALIDITY_S),
                Err(RotationError::BadSignature)
            );
        }
    }

    #[test]
    fn a_successor_that_is_not_a_public_key_is_refused() {
        let f = Fixture::new();
        let statement =
            FleetKeyRotation::issue(&f.old, "dep-1", "next", "not-a-key", f.at(-60), f.at(600))
                .expect("issue");
        assert_eq!(
            statement.verify(&f.old_info(), f.now, MAX_VALIDITY_S),
            Err(RotationError::BadPublicKey)
        );
    }

    #[test]
    fn subsecond_statement_timestamps_are_refused_and_now_compares_by_second() {
        let f = Fixture::new();
        let subsec = Timestamp::new(f.now.as_second(), 500_000_000).expect("subsec time");
        let with_subsec_start = FleetKeyRotation::issue(
            &f.old,
            "dep-1",
            f.new.key_id(),
            f.new.public_key_b64(),
            subsec,
            f.at(600),
        )
        .expect("issue");
        assert_eq!(
            with_subsec_start.verify(&f.old_info(), f.now, MAX_VALIDITY_S),
            Err(RotationError::BadTimestamp)
        );
        let with_subsec_end = FleetKeyRotation::issue(
            &f.old,
            "dep-1",
            f.new.key_id(),
            f.new.public_key_b64(),
            f.at(-60),
            Timestamp::new(f.at(600).as_second(), 1).expect("subsec time"),
        )
        .expect("issue");
        assert_eq!(
            with_subsec_end.verify(&f.old_info(), f.now, MAX_VALIDITY_S),
            Err(RotationError::BadTimestamp)
        );

        let whole_second = f.statement(-60, 0);
        let late_same_second =
            Timestamp::new(f.now.as_second(), 999_999_999).expect("late same second");
        assert_eq!(
            whole_second.verify(&f.old_info(), late_same_second, MAX_VALIDITY_S),
            Ok(())
        );
    }
}
