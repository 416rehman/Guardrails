// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[server.federation]` limits: typed loading and bound validation (GRDR-LIMITS-0001).

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_str, req_u32, req_usize};
use crate::limits_types::LimitsError;
use crate::limits_validate::bound_err;

pub(crate) const FEDERATION_SECTION: &str = "server.federation";
pub(crate) const FEDERATION_KEYS: &[&str] = &[
    "allowed_oidc_scopes",
    "default_oidc_scopes",
    "ssf_events_requested",
    "max_snapshot_bytes",
    "device_expires_secs",
    "device_poll_interval_secs",
    "max_device_codes",
    "max_ssf_events",
    "max_leases",
    "max_workload_issuers",
    "jwks_cache_secs",
    "token_use_prune_secs",
    "token_uses_per_org_per_min",
    "token_uses_per_principal_per_min",
    "token_use_timeout_ms",
    "max_enrolment_rules",
    "max_rule_matchers",
    "max_rule_joins_kept",
    "max_rule_text_chars",
    "enrol_challenge_ttl_secs",
    "max_hardware_roots",
    "max_attestation_chain",
    "max_attestation_bytes",
    "max_host_trusts",
    "host_assertion_max_secs",
    "host_session_ttl_secs",
    "host_subject_max_chars",
    "max_host_id_chars",
];

/// Token service bounds and defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerFederationLimits {
    pub allowed_oidc_scopes: Vec<String>,
    pub default_oidc_scopes: Vec<String>,
    pub ssf_events_requested: Vec<String>,
    pub max_snapshot_bytes: usize,
    pub device_expires_secs: u32,
    pub device_poll_interval_secs: u32,
    pub max_device_codes: usize,
    pub max_ssf_events: usize,
    pub max_leases: usize,
    pub max_workload_issuers: usize,
    pub jwks_cache_secs: u32,
    pub token_use_prune_secs: u32,
    pub token_uses_per_org_per_min: u32,
    pub token_uses_per_principal_per_min: u32,
    pub token_use_timeout_ms: u32,
    pub max_enrolment_rules: usize,
    pub max_rule_matchers: usize,
    pub max_rule_joins_kept: usize,
    pub max_rule_text_chars: usize,
    pub enrol_challenge_ttl_secs: u32,
    pub max_hardware_roots: usize,
    pub max_attestation_chain: usize,
    pub max_attestation_bytes: usize,
    pub max_host_trusts: usize,
    pub host_assertion_max_secs: u32,
    pub host_session_ttl_secs: u32,
    pub host_subject_max_chars: usize,
    pub max_host_id_chars: usize,
}

pub(crate) fn parse_federation(
    sections: &SectionMap<'_>,
) -> Result<ServerFederationLimits, LimitsError> {
    let s = FEDERATION_SECTION;
    Ok(ServerFederationLimits {
        allowed_oidc_scopes: req_str(sections, s, "allowed_oidc_scopes")?
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
        default_oidc_scopes: req_str(sections, s, "default_oidc_scopes")?
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
        ssf_events_requested: req_str(sections, s, "ssf_events_requested")?
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
        max_snapshot_bytes: req_usize(sections, s, "max_snapshot_bytes")?,
        device_expires_secs: req_u32(sections, s, "device_expires_secs")?,
        device_poll_interval_secs: req_u32(sections, s, "device_poll_interval_secs")?,
        max_device_codes: req_usize(sections, s, "max_device_codes")?,
        max_ssf_events: req_usize(sections, s, "max_ssf_events")?,
        max_leases: req_usize(sections, s, "max_leases")?,
        max_workload_issuers: req_usize(sections, s, "max_workload_issuers")?,
        jwks_cache_secs: req_u32(sections, s, "jwks_cache_secs")?,
        token_use_prune_secs: req_u32(sections, s, "token_use_prune_secs")?,
        token_uses_per_org_per_min: req_u32(sections, s, "token_uses_per_org_per_min")?,
        token_uses_per_principal_per_min: req_u32(sections, s, "token_uses_per_principal_per_min")?,
        token_use_timeout_ms: req_u32(sections, s, "token_use_timeout_ms")?,
        max_enrolment_rules: req_usize(sections, s, "max_enrolment_rules")?,
        max_rule_matchers: req_usize(sections, s, "max_rule_matchers")?,
        max_rule_joins_kept: req_usize(sections, s, "max_rule_joins_kept")?,
        max_rule_text_chars: req_usize(sections, s, "max_rule_text_chars")?,
        enrol_challenge_ttl_secs: req_u32(sections, s, "enrol_challenge_ttl_secs")?,
        max_hardware_roots: req_usize(sections, s, "max_hardware_roots")?,
        max_attestation_chain: req_usize(sections, s, "max_attestation_chain")?,
        max_attestation_bytes: req_usize(sections, s, "max_attestation_bytes")?,
        max_host_trusts: req_usize(sections, s, "max_host_trusts")?,
        host_assertion_max_secs: req_u32(sections, s, "host_assertion_max_secs")?,
        host_session_ttl_secs: req_u32(sections, s, "host_session_ttl_secs")?,
        host_subject_max_chars: req_usize(sections, s, "host_subject_max_chars")?,
        max_host_id_chars: req_usize(sections, s, "max_host_id_chars")?,
    })
}

pub(crate) fn validate_federation(federation: &ServerFederationLimits) -> Result<(), LimitsError> {
    if federation.default_oidc_scopes.is_empty()
        || federation
            .default_oidc_scopes
            .iter()
            .any(|scope| !federation.allowed_oidc_scopes.contains(scope))
        || federation.max_snapshot_bytes == 0
        || federation.device_poll_interval_secs == 0
        || federation.device_poll_interval_secs >= federation.device_expires_secs
        || federation.max_device_codes == 0
        || federation.max_ssf_events == 0
        || federation.max_leases == 0
        || federation.max_workload_issuers == 0
        || federation.jwks_cache_secs == 0
        || federation.token_use_prune_secs == 0
        || federation.token_uses_per_org_per_min == 0
        || federation.token_uses_per_principal_per_min == 0
        || federation.token_uses_per_principal_per_min > federation.token_uses_per_org_per_min
        || federation.token_use_timeout_ms == 0
        || federation.max_enrolment_rules == 0
        || federation.max_rule_matchers == 0
        || federation.max_rule_joins_kept == 0
        || federation.max_rule_text_chars == 0
        || federation.enrol_challenge_ttl_secs == 0
        || federation.max_hardware_roots == 0
        || federation.max_attestation_chain == 0
        || federation.max_attestation_bytes == 0
        || federation.max_host_trusts == 0
        || federation.host_assertion_max_secs == 0
        || federation.host_session_ttl_secs == 0
        || federation.host_subject_max_chars == 0
        || federation.max_host_id_chars == 0
    {
        return Err(bound_err(FEDERATION_SECTION, "invalid federation limits"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::load_embedded_limits;

    fn shipped() -> ServerFederationLimits {
        load_embedded_limits()
            .expect("embedded limits")
            .server
            .federation
    }

    #[test]
    fn shipped_federation_limits_are_valid() {
        assert!(validate_federation(&shipped()).is_ok());
    }

    #[test]
    fn rejects_invalid_federation_bounds() {
        let mut principal_over_org = shipped();
        principal_over_org.token_uses_per_principal_per_min = principal_over_org
            .token_uses_per_org_per_min
            .saturating_add(1);
        assert!(validate_federation(&principal_over_org).is_err());

        let mut zero_timeout = shipped();
        zero_timeout.token_use_timeout_ms = 0;
        assert!(validate_federation(&zero_timeout).is_err());

        let mut no_host_lifetime = shipped();
        no_host_lifetime.host_assertion_max_secs = 0;
        assert!(validate_federation(&no_host_lifetime).is_err());

        let mut poll_ge_expiry = shipped();
        poll_ge_expiry.device_poll_interval_secs = poll_ge_expiry.device_expires_secs;
        assert!(validate_federation(&poll_ge_expiry).is_err());
    }
}
