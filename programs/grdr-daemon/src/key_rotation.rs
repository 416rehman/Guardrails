// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! A fleet key handing on to its successor (design 22 section 4.4). A signed check-in reply is
//! vouched for by a response key, which cannot change who is trusted for check-in replies, so a
//! reply may carry a statement signed by the pinned fleet key itself. The daemon takes the
//! successor only when the statement holds; anything else is dropped and the reply is applied as
//! if it had carried none, so a stale statement never stops a kill switch from arriving.

use grdr_model::{FleetKeyRotation, KeyPurpose, RotationError, TrustedKeyInfo};
use grdr_wire::limits::EmbeddedLimits;
use jiff::Timestamp;

const CODE_DAEMON_KEY_ROTATION: &str = "GRDR-DAEM-0027";

/// What a statement that holds does to the keys the device trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Rotation {
    /// Trust this key for check-in replies from now on.
    Pin(TrustedKeyInfo),
    /// The device already trusts the successor for check-in replies, as after an earlier reply.
    AlreadyPinned,
}

/// Why a statement was dropped. The text is fixed: statement fields come from the server and
/// never reach a log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Refusal {
    #[error("the statement is for another deployment")]
    OtherDeployment,
    #[error("{0}")]
    Statement(#[from] RotationError),
    #[error("the successor's key id is empty, too long or has characters a key id never has")]
    KeyId,
    #[error("the successor is held under another id, or its id names another key")]
    HeldElsewhere,
}

/// Judges `statement` against the keys the device trusts, on behalf of the deployment that the
/// reply's verified response certificate names.
pub(crate) fn review(
    statement: &FleetKeyRotation,
    deployment_id: &str,
    held: &[TrustedKeyInfo],
    now: Timestamp,
    expiry_now: Timestamp,
    limits: &EmbeddedLimits,
) -> Result<Rotation, Refusal> {
    if statement.deployment_id != deployment_id {
        return Err(Refusal::OtherDeployment);
    }
    let old_key = held
        .iter()
        .find(|key| key.key_id == statement.old_key_id)
        .ok_or(RotationError::UnknownOldKey)?;
    let max_validity_s = i64::try_from(limits.fleet_key_rotation_max_validity_s).unwrap_or(0);
    statement.verify(old_key, now, max_validity_s)?;
    if expiry_now.as_second() > statement.expires.as_second() {
        return Err(Refusal::Statement(RotationError::Expired));
    }
    let key_id_max_chars = usize::try_from(limits.checkin_key_id_max_chars).unwrap_or(0);
    if !is_plain_key_id(&statement.new_key_id, key_id_max_chars) {
        return Err(Refusal::KeyId);
    }
    let names_either = |key: &TrustedKeyInfo| {
        (key.key_id == statement.new_key_id) != (key.public_key_b64 == statement.new_public_key_b64)
    };
    if held.iter().any(names_either) {
        return Err(Refusal::HeldElsewhere);
    }
    let already_trusted = held
        .iter()
        .any(|key| key.key_id == statement.new_key_id && key.allows(KeyPurpose::CheckinReply));
    if already_trusted {
        return Ok(Rotation::AlreadyPinned);
    }
    old_key
        .successor(&statement.new_key_id, &statement.new_public_key_b64)
        .map(Rotation::Pin)
        .ok_or(Refusal::Statement(RotationError::UnknownOldKey))
}

/// The key to pin for check-in replies after this reply, if its statement holds. A statement that
/// does not hold or could not be decoded is logged under its code and ignored.
pub(crate) fn successor_to_pin(
    statement: Option<Result<&FleetKeyRotation, RotationError>>,
    deployment_id: &str,
    held: &[TrustedKeyInfo],
    now: Timestamp,
    expiry_now: Timestamp,
    limits: &EmbeddedLimits,
) -> Option<TrustedKeyInfo> {
    let result = statement?
        .map_err(Refusal::Statement)
        .and_then(|s| review(s, deployment_id, held, now, expiry_now, limits));
    match result {
        Ok(Rotation::Pin(successor)) => Some(successor),
        Ok(Rotation::AlreadyPinned) => None,
        Err(refusal) => {
            tracing::warn!(
                code = CODE_DAEMON_KEY_ROTATION,
                reason = %refusal,
                "ignoring a fleet key rotation statement"
            );
            None
        }
    }
}

/// `keys` with `successor` merged in by id, keeping every purpose an existing entry for the same
/// public key already holds.
pub(crate) fn with_successor(
    keys: &[TrustedKeyInfo],
    successor: Option<&TrustedKeyInfo>,
) -> Vec<TrustedKeyInfo> {
    let mut keys = keys.to_vec();
    let Some(successor) = successor else {
        return keys;
    };
    let mut matched = false;
    for key in &mut keys {
        if key.key_id != successor.key_id {
            continue;
        }
        matched = true;
        if key.public_key_b64 == successor.public_key_b64 {
            merge_purposes(&mut key.purposes, &successor.purposes);
        }
    }
    if !matched {
        keys.push(successor.clone());
    }
    keys
}

fn merge_purposes(target: &mut Vec<KeyPurpose>, added: &[KeyPurpose]) {
    target.extend_from_slice(added);
    target.sort();
    target.dedup();
}

fn is_plain_key_id(id: &str, max_chars: usize) -> bool {
    !id.is_empty()
        && id.chars().count() <= max_chars
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[cfg(test)]
mod tests {
    use grdr_crypto::SigningKeypair;
    use grdr_model::SigningKeypairExt as _;
    use grdr_wire::limits::embedded_limits;

    use super::*;

    const DEPLOYMENT: &str = "dep-test";

    struct Setup {
        old: SigningKeypair,
        new: SigningKeypair,
        now: Timestamp,
        limits: EmbeddedLimits,
    }

    impl Setup {
        fn new() -> Self {
            Self {
                old: SigningKeypair::generate().expect("old key"),
                new: SigningKeypair::generate().expect("new key"),
                now: Timestamp::from_second(1_760_000_000).expect("time"),
                limits: embedded_limits().expect("limits"),
            }
        }

        fn held(&self) -> Vec<TrustedKeyInfo> {
            vec![self.old.public_info_for(&KeyPurpose::fleet_delegable())]
        }

        fn at(&self, offset_s: i64) -> Timestamp {
            Timestamp::from_second(self.now.as_second().saturating_add(offset_s)).expect("time")
        }

        fn statement(&self) -> FleetKeyRotation {
            self.signed_by(&self.old, DEPLOYMENT, -60, 600)
        }

        fn signed_by(
            &self,
            signer: &SigningKeypair,
            deployment_id: &str,
            not_before_s: i64,
            expires_s: i64,
        ) -> FleetKeyRotation {
            let mut statement = FleetKeyRotation::issue(
                signer,
                deployment_id,
                self.new.key_id(),
                self.new.public_key_b64(),
                self.at(not_before_s),
                self.at(expires_s),
            )
            .expect("issue");
            statement.old_key_id = self.old.key_id().to_owned();
            statement
        }

        fn review(
            &self,
            statement: &FleetKeyRotation,
            held: &[TrustedKeyInfo],
        ) -> Result<Rotation, Refusal> {
            review(
                statement,
                DEPLOYMENT,
                held,
                self.now,
                self.now,
                &self.limits,
            )
        }
    }

    fn pinned(rotation: Result<Rotation, Refusal>) -> TrustedKeyInfo {
        let key = match rotation {
            Ok(Rotation::Pin(key)) => Some(key),
            _ => None,
        };
        key.expect("the statement pins a successor")
    }

    #[test]
    fn a_statement_that_holds_pins_a_successor_with_what_the_old_key_signs() {
        let setup = Setup::new();
        let successor = pinned(setup.review(&setup.statement(), &setup.held()));
        assert_eq!(successor.key_id, setup.new.key_id());
        assert_eq!(successor.public_key_b64, setup.new.public_key_b64());
        assert_eq!(successor.purposes, KeyPurpose::fleet_delegable());
    }

    #[test]
    fn the_successor_never_holds_more_than_the_old_key() {
        let setup = Setup::new();
        let narrow = vec![setup.old.public_info_for(&[KeyPurpose::CheckinReply])];
        let successor = pinned(setup.review(&setup.statement(), &narrow));
        assert_eq!(successor.purposes, [KeyPurpose::CheckinReply]);
    }

    #[test]
    fn an_expired_or_not_yet_valid_statement_is_refused() {
        let setup = Setup::new();
        for (not_before_s, expires_s, error) in [
            (-600, -60, RotationError::Expired),
            (60, 600, RotationError::NotYetValid),
        ] {
            let statement = setup.signed_by(&setup.old, DEPLOYMENT, not_before_s, expires_s);
            assert_eq!(
                setup.review(&statement, &setup.held()),
                Err(Refusal::Statement(error))
            );
        }
    }

    #[test]
    fn a_statement_longer_than_the_limit_is_refused() {
        let setup = Setup::new();
        let too_long = i64::try_from(setup.limits.fleet_key_rotation_max_validity_s)
            .expect("limit")
            .saturating_add(1);
        let statement = setup.signed_by(&setup.old, DEPLOYMENT, 0, too_long);
        assert_eq!(
            setup.review(&statement, &setup.held()),
            Err(Refusal::Statement(RotationError::BadValidity))
        );
    }

    #[test]
    fn a_statement_for_another_deployment_is_refused() {
        let setup = Setup::new();
        let statement = setup.signed_by(&setup.old, "dep-other", -60, 600);
        assert_eq!(
            setup.review(&statement, &setup.held()),
            Err(Refusal::OtherDeployment)
        );
    }

    #[test]
    fn a_statement_signed_by_a_key_that_is_not_the_old_key_is_refused() {
        let setup = Setup::new();
        let response_key = SigningKeypair::generate().expect("response key");
        let statement = setup.signed_by(&response_key, DEPLOYMENT, -60, 600);
        assert_eq!(
            setup.review(&statement, &setup.held()),
            Err(Refusal::Statement(RotationError::BadSignature))
        );
    }

    #[test]
    fn a_statement_naming_a_key_the_device_does_not_trust_for_check_in_replies_is_refused() {
        let setup = Setup::new();
        let statement = setup.statement();
        let unknown = SigningKeypair::generate().expect("unknown key");
        let grant_only = vec![setup.old.public_info_for(&[KeyPurpose::Grant])];
        for held in [vec![unknown.public_info()], grant_only, Vec::new()] {
            assert_eq!(
                setup.review(&statement, &held),
                Err(Refusal::Statement(RotationError::UnknownOldKey))
            );
        }
    }

    #[test]
    fn a_replayed_statement_changes_nothing() {
        let setup = Setup::new();
        let statement = setup.statement();
        let successor = pinned(setup.review(&statement, &setup.held()));
        let held = with_successor(&setup.held(), Some(&successor));
        assert_eq!(setup.review(&statement, &held), Ok(Rotation::AlreadyPinned));
        assert_eq!(
            successor_to_pin(
                Some(Ok(&statement)),
                DEPLOYMENT,
                &held,
                setup.now,
                setup.now,
                &setup.limits
            ),
            None
        );
    }

    #[test]
    fn a_successor_held_under_another_id_or_an_id_held_for_another_key_is_refused() {
        let setup = Setup::new();
        let statement = setup.statement();
        let under_another_id = {
            let mut held = setup.held();
            held.push(TrustedKeyInfo::new(
                "operator-name",
                setup.new.public_key_b64(),
                &[KeyPurpose::CheckinReply],
            ));
            held
        };
        let id_of_another_key = {
            let mut held = setup.held();
            held.push(TrustedKeyInfo::new(
                setup.new.key_id(),
                SigningKeypair::generate().expect("other").public_key_b64(),
                &[KeyPurpose::CheckinReply],
            ));
            held
        };
        for held in [under_another_id, id_of_another_key] {
            assert_eq!(setup.review(&statement, &held), Err(Refusal::HeldElsewhere));
        }
    }

    #[test]
    fn a_successor_the_device_holds_for_other_purposes_gains_check_in_replies() {
        let setup = Setup::new();
        let mut held = setup.held();
        let prior = [
            KeyPurpose::Grant,
            KeyPurpose::KernelObject,
            KeyPurpose::Envelope,
        ];
        held.push(setup.new.public_info_for(&prior));
        let successor = pinned(setup.review(&setup.statement(), &held));
        let merged = with_successor(&held, Some(&successor));
        assert_eq!(
            merged.len(),
            held.len(),
            "the key is updated in place, not added twice"
        );
        let entry = merged
            .iter()
            .find(|key| key.key_id == setup.new.key_id())
            .expect("merged entry");
        for purpose in prior {
            assert!(
                entry.allows(purpose),
                "prior purpose `{}` must be kept",
                purpose.name()
            );
        }
        for purpose in &successor.purposes {
            assert!(
                entry.allows(*purpose),
                "successor purpose `{}` must be added",
                purpose.name()
            );
        }
        let mut unique = entry.purposes.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(
            entry.purposes, unique,
            "purposes must stay sorted and unique"
        );
    }

    #[test]
    fn with_successor_does_not_overwrite_a_different_public_key_with_the_same_id() {
        let setup = Setup::new();
        let existing = TrustedKeyInfo::new(
            setup.new.key_id(),
            setup.old.public_key_b64(),
            &[KeyPurpose::KernelObject],
        );
        let incoming = setup.new.public_info_for(&[KeyPurpose::CheckinReply]);
        let merged = with_successor(std::slice::from_ref(&existing), Some(&incoming));
        assert_eq!(merged, vec![existing]);
    }

    #[test]
    fn a_key_id_with_unusual_characters_or_the_wrong_length_is_refused() {
        let limit = usize::try_from(embedded_limits().expect("limits").checkin_key_id_max_chars)
            .expect("limit");
        assert!(is_plain_key_id("kid_0123.abc-DEF", limit));
        for bad in [
            "",
            "a b",
            "a=b",
            "a:b",
            "a,b",
            "new\nline",
            &"k".repeat(limit + 1),
        ] {
            assert!(!is_plain_key_id(bad, limit), "{bad:?}");
        }
    }

    #[test]
    fn a_dropped_statement_pins_nothing() {
        let setup = Setup::new();
        let expired = setup.signed_by(&setup.old, DEPLOYMENT, -600, -60);
        assert_eq!(
            successor_to_pin(
                Some(Ok(&expired)),
                DEPLOYMENT,
                &setup.held(),
                setup.now,
                setup.now,
                &setup.limits
            ),
            None
        );
        assert_eq!(
            successor_to_pin(
                Some(Err(RotationError::BadTimestamp)),
                DEPLOYMENT,
                &setup.held(),
                setup.now,
                setup.now,
                &setup.limits
            ),
            None
        );
        assert_eq!(
            successor_to_pin(
                None,
                DEPLOYMENT,
                &setup.held(),
                setup.now,
                setup.now,
                &setup.limits
            ),
            None
        );
    }

    #[test]
    fn a_statement_expired_against_the_expiry_floor_is_refused() {
        let setup = Setup::new();
        let statement = setup.signed_by(&setup.old, DEPLOYMENT, -60, 100);
        assert_eq!(
            review(
                &statement,
                DEPLOYMENT,
                &setup.held(),
                setup.now,
                setup.at(200),
                &setup.limits
            ),
            Err(Refusal::Statement(RotationError::Expired))
        );
        let future = setup.signed_by(&setup.old, DEPLOYMENT, 60, 600);
        assert_eq!(
            review(
                &future,
                DEPLOYMENT,
                &setup.held(),
                setup.now,
                setup.at(200),
                &setup.limits
            ),
            Err(Refusal::Statement(RotationError::NotYetValid))
        );
    }
}
