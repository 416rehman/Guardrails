// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[endpoint.local_identity]` limits: how the daemon tracks which local account owns an agent
//! session, how it retries the administrator-account lookup, and what a Windows host does when it
//! cannot reach a certificate revocation list (GRDR-LIMITS-0001).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_str, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const LOCAL_IDENTITY_SECTION: &str = "endpoint.local_identity";
pub(crate) const LOCAL_IDENTITY_KEYS: &[&str] = &[
    "session_owners_max",
    "session_owners_per_principal_max",
    "admin_sids_retry_s",
    "tcb_revocation_offline",
];

/// What a Windows trust check does when the revocation list of a Microsoft signing chain is not
/// cached on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcbRevocationOffline {
    /// Refuse the binary: revocation is unknown, so the signature is not trusted.
    #[default]
    Deny,
    /// Trust a valid Microsoft signature without the revocation check and report it in health.
    AllowSignatureOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointLocalIdentityLimits {
    /// Agent sessions the daemon remembers an owner for, across all local accounts.
    pub session_owners_max: usize,
    /// Agent sessions one local account may own at once; its oldest idle claim makes room.
    pub session_owners_per_principal_max: usize,
    /// Seconds before a failed lookup of the machine's administrator accounts is tried again.
    pub admin_sids_retry_s: u64,
    pub tcb_revocation_offline: TcbRevocationOffline,
}

impl TcbRevocationOffline {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "deny" => Some(Self::Deny),
            "allow_signature_only" => Some(Self::AllowSignatureOnly),
            _ => None,
        }
    }
}

pub(crate) fn parse_local_identity(
    sections: &SectionMap<'_>,
) -> Result<EndpointLocalIdentityLimits, LimitsError> {
    let s = LOCAL_IDENTITY_SECTION;
    let raw_policy = req_str(sections, s, "tcb_revocation_offline")?;
    let tcb_revocation_offline =
        TcbRevocationOffline::parse(raw_policy).ok_or_else(|| LimitsError::InvalidBound {
            key: format!("{s}.tcb_revocation_offline"),
            reason: "must be \"deny\" or \"allow_signature_only\"".to_owned(),
        })?;
    Ok(EndpointLocalIdentityLimits {
        session_owners_max: req_usize(sections, s, "session_owners_max")?,
        session_owners_per_principal_max: req_usize(
            sections,
            s,
            "session_owners_per_principal_max",
        )?,
        admin_sids_retry_s: req_u64(sections, s, "admin_sids_retry_s")?,
        tcb_revocation_offline,
    })
}

pub(crate) fn validate_local_identity(
    limits: &EndpointLocalIdentityLimits,
) -> Result<(), LimitsError> {
    let as_u64 = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    for (key, value, min, max) in [
        (
            "session_owners_max",
            as_u64(limits.session_owners_max),
            16,
            1_048_576,
        ),
        (
            "session_owners_per_principal_max",
            as_u64(limits.session_owners_per_principal_max),
            1,
            as_u64(limits.session_owners_max),
        ),
        ("admin_sids_retry_s", limits.admin_sids_retry_s, 1, 3_600),
    ] {
        if !(min..=max).contains(&value) {
            return Err(LimitsError::InvalidBound {
                key: format!("{LOCAL_IDENTITY_SECTION}.{key}"),
                reason: format!("must be in {min}..={max}"),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_policy_parses_only_known_values_and_defaults_to_deny() {
        assert_eq!(
            TcbRevocationOffline::parse("deny"),
            Some(TcbRevocationOffline::Deny)
        );
        assert_eq!(
            TcbRevocationOffline::parse("allow_signature_only"),
            Some(TcbRevocationOffline::AllowSignatureOnly)
        );
        assert_eq!(TcbRevocationOffline::parse("allow"), None);
        assert_eq!(TcbRevocationOffline::default(), TcbRevocationOffline::Deny);
        let limits = crate::limits::load_embedded_limits().expect("embedded limits");
        assert_eq!(
            limits.endpoint.local_identity.tcb_revocation_offline,
            TcbRevocationOffline::Deny
        );
    }

    #[test]
    fn per_principal_quota_cannot_exceed_the_table() {
        let mut limits = crate::limits::load_embedded_limits()
            .expect("embedded limits")
            .endpoint
            .local_identity;
        assert!(validate_local_identity(&limits).is_ok());
        limits.session_owners_per_principal_max = limits.session_owners_max.saturating_add(1);
        assert!(validate_local_identity(&limits).is_err());
    }
}
