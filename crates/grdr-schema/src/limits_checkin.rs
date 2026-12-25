// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Invariants of the check-in reply limits in `[uplink.schedule]`: how long a response signature
//! lives, the longest life a device accepts, and how far a reply's server time may sit from the
//! device clock. A fleet key rotation statement is valid for a positive span.

use crate::limits_types::{LimitsError, UplinkScheduleLimits};

pub(crate) fn validate_checkin(s: &UplinkScheduleLimits) -> Result<(), LimitsError> {
    if s.fleet_response_signature_ttl_s == 0 {
        return Err(bound(
            "uplink.schedule.fleet_response_signature_ttl_s",
            "must be > 0",
        ));
    }
    if s.fleet_response_signature_ttl_s > s.fleet_response_signature_max_ttl_s {
        return Err(bound(
            "uplink.schedule.fleet_response_signature_ttl_s",
            "must not exceed fleet_response_signature_max_ttl_s",
        ));
    }
    if s.checkin_reply_max_skew_s == 0 {
        return Err(bound(
            "uplink.schedule.checkin_reply_max_skew_s",
            "must be > 0",
        ));
    }
    if s.checkin_key_id_max_chars == 0 {
        return Err(bound(
            "uplink.schedule.checkin_key_id_max_chars",
            "must be > 0",
        ));
    }
    if s.fleet_key_rotation_max_validity_s == 0 {
        return Err(bound(
            "uplink.schedule.fleet_key_rotation_max_validity_s",
            "must be > 0",
        ));
    }
    Ok(())
}

fn bound(key: &str, reason: &str) -> LimitsError {
    LimitsError::InvalidBound {
        key: key.to_string(),
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::load_embedded_limits;

    fn shipped() -> UplinkScheduleLimits {
        load_embedded_limits()
            .expect("embedded limits")
            .uplink
            .schedule
    }

    #[test]
    fn shipped_values_hold_the_invariants() {
        assert!(validate_checkin(&shipped()).is_ok());
    }

    #[test]
    fn each_broken_invariant_is_named_in_the_error() {
        let zero_ttl = UplinkScheduleLimits {
            fleet_response_signature_ttl_s: 0,
            ..shipped()
        };
        let long_ttl = UplinkScheduleLimits {
            fleet_response_signature_ttl_s: shipped().fleet_response_signature_max_ttl_s + 1,
            ..shipped()
        };
        let zero_skew = UplinkScheduleLimits {
            checkin_reply_max_skew_s: 0,
            ..shipped()
        };
        let zero_key_id = UplinkScheduleLimits {
            checkin_key_id_max_chars: 0,
            ..shipped()
        };
        let zero_rotation = UplinkScheduleLimits {
            fleet_key_rotation_max_validity_s: 0,
            ..shipped()
        };
        for (broken, key) in [
            (zero_rotation, "fleet_key_rotation_max_validity_s"),
            (zero_key_id, "checkin_key_id_max_chars"),
            (zero_ttl, "fleet_response_signature_ttl_s"),
            (long_ttl, "fleet_response_signature_ttl_s"),
            (zero_skew, "checkin_reply_max_skew_s"),
        ] {
            let err = validate_checkin(&broken).expect_err(key);
            assert!(err.to_string().contains(key), "{err}");
        }
    }
}
