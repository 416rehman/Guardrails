// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Organisation enrolment rules: which pipelines, clusters and hardware an organisation accepts
//! without an administrator, and the recent joins each rule admitted.

use std::collections::BTreeMap;

use grdr_identity::attest::FederatedWorkloadSource;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::attestation::{self, HardwareTrustRoot};
use super::enrol_claims::ClaimView;
use super::runtime::api_bad_request;
use super::types::{FedError, TenantFederationState};

const RESERVED_OIDC_CLAIMS: &[&str] = &["iss", "aud", "iat", "exp", "nbf", "jti", "azp"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchOperator {
    Exact,
    Prefix,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimMatcher {
    pub claim: String,
    pub value: String,
    pub operator: MatchOperator,
}

/// What a rule admits. Every field is checked against proof the machine already holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleSpec {
    WorkloadOidc {
        source: FederatedWorkloadSource,
        issuer: String,
        claim_matchers: Vec<ClaimMatcher>,
    },
    AttestedHardware {
        hardware_vendor: String,
        /// Pinned roots the evidence may end at; empty accepts any root pinned for the vendor.
        #[serde(default)]
        accepted_root_ids: Vec<String>,
        /// Hardware models the evidence may name; empty accepts any model.
        #[serde(default)]
        accepted_models: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleJoin {
    pub device_id: String,
    pub hostname: String,
    pub identity_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub key_id: String,
    pub joined_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolmentRule {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(flatten)]
    pub spec: RuleSpec,
    pub created_at: Timestamp,
    pub created_by: String,
    pub total_joins: u64,
    pub last_joins: Vec<RuleJoin>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CreateEnrolmentRuleRequest {
    WorkloadOidc {
        name: String,
        #[serde(default)]
        description: String,
        source: FederatedWorkloadSource,
        issuer: String,
        claim_matchers: Vec<ClaimMatcher>,
    },
    AttestedHardware {
        name: String,
        #[serde(default)]
        description: String,
        hardware_vendor: String,
        #[serde(default)]
        accepted_root_ids: Vec<String>,
        #[serde(default)]
        accepted_models: Vec<String>,
    },
}

/// The bounds a rule is checked against, from `[server.federation]` limits.
pub(super) struct RuleBounds {
    pub(super) max_rules: usize,
    pub(super) max_matchers: usize,
    pub(super) max_text_chars: usize,
}

impl MatchOperator {
    pub(super) fn holds(self, actual: &str, expected: &str) -> bool {
        match self {
            Self::Exact => actual == expected,
            Self::Prefix => {
                actual.starts_with(expected)
                    && (expected.ends_with(['/', ':'])
                        || actual
                            .as_bytes()
                            .get(expected.len())
                            .is_some_and(|b| matches!(b, b'/' | b':')))
            }
        }
    }
}

impl ClaimMatcher {
    fn holds(&self, claims: &ClaimView) -> bool {
        claims
            .get(&self.claim)
            .is_some_and(|actual| self.operator.holds(actual, &self.value))
    }
}

impl RuleSpec {
    fn admits_oidc(
        &self,
        source: FederatedWorkloadSource,
        issuer: &str,
        claims: &ClaimView,
    ) -> bool {
        match self {
            Self::WorkloadOidc {
                source: rule_source,
                issuer: rule_issuer,
                claim_matchers,
            } => {
                *rule_source == source
                    && rule_issuer == issuer
                    && claim_matchers.iter().all(|m| m.holds(claims))
            }
            Self::AttestedHardware { .. } => false,
        }
    }

    fn admits_hardware(&self, vendor: &str, root_id: &str, model: Option<&str>) -> bool {
        match self {
            Self::AttestedHardware {
                hardware_vendor,
                accepted_root_ids,
                accepted_models,
            } => {
                hardware_vendor == vendor
                    && (accepted_root_ids.is_empty()
                        || accepted_root_ids.iter().any(|r| r == root_id))
                    && (accepted_models.is_empty()
                        || model.is_some_and(|m| accepted_models.iter().any(|a| a == m)))
            }
            Self::WorkloadOidc { .. } => false,
        }
    }
}

impl EnrolmentRule {
    pub(super) fn from_request(
        request: CreateEnrolmentRuleRequest,
        id: String,
        created_by: &str,
        now: Timestamp,
    ) -> Self {
        let (name, description, spec) = match request {
            CreateEnrolmentRuleRequest::WorkloadOidc {
                name,
                description,
                source,
                issuer,
                claim_matchers,
            } => (
                name,
                description,
                RuleSpec::WorkloadOidc {
                    source,
                    issuer,
                    claim_matchers,
                },
            ),
            CreateEnrolmentRuleRequest::AttestedHardware {
                name,
                description,
                hardware_vendor,
                accepted_root_ids,
                accepted_models,
            } => (
                name,
                description,
                RuleSpec::AttestedHardware {
                    hardware_vendor,
                    accepted_root_ids,
                    accepted_models,
                },
            ),
        };
        Self {
            id,
            name: name.trim().to_owned(),
            description: description.trim().to_owned(),
            spec,
            created_at: now,
            created_by: created_by.to_owned(),
            total_joins: 0,
            last_joins: Vec::new(),
        }
    }

    /// Records an admitted join, newest first, keeping `keep` of them.
    pub(super) fn record_join(&mut self, join: RuleJoin, keep: usize) {
        self.total_joins = self.total_joins.saturating_add(1);
        self.last_joins.insert(0, join);
        self.last_joins.truncate(keep);
    }
}

pub(super) fn matching_oidc_rule<'a>(
    tenant: &'a TenantFederationState,
    source: FederatedWorkloadSource,
    issuer: &str,
    claims: &ClaimView,
) -> Option<&'a EnrolmentRule> {
    rules_by_recency(&tenant.enrolment_rules)
        .into_iter()
        .find(|rule| rule.spec.admits_oidc(source, issuer, claims))
}

pub(super) fn matching_hardware_rule<'a>(
    tenant: &'a TenantFederationState,
    vendor: &str,
    root_id: &str,
    model: Option<&str>,
) -> Option<&'a EnrolmentRule> {
    rules_by_recency(&tenant.enrolment_rules)
        .into_iter()
        .find(|rule| rule.spec.admits_hardware(vendor, root_id, model))
}

/// Refuses a rule that would admit more than its author can have meant, or that names trust the
/// organisation has not set up.
pub(super) fn validate_rule(
    tenant: &TenantFederationState,
    rule: &EnrolmentRule,
    bounds: &RuleBounds,
) -> Result<(), FedError> {
    if tenant.enrolment_rules.len() >= bounds.max_rules {
        return Err(api_bad_request(
            "the organisation holds the most enrolment rules allowed",
        ));
    }
    check_text("name", &rule.name, bounds, false)?;
    check_text("description", &rule.description, bounds, true)?;
    match &rule.spec {
        RuleSpec::WorkloadOidc {
            source: _,
            issuer,
            claim_matchers,
        } => validate_oidc_spec(tenant, issuer, claim_matchers, bounds),
        RuleSpec::AttestedHardware {
            hardware_vendor,
            accepted_root_ids,
            accepted_models,
        } => validate_hardware_spec(
            tenant,
            hardware_vendor,
            accepted_root_ids,
            accepted_models,
            bounds,
        ),
    }
}

fn validate_oidc_spec(
    tenant: &TenantFederationState,
    issuer: &str,
    matchers: &[ClaimMatcher],
    bounds: &RuleBounds,
) -> Result<(), FedError> {
    if !tenant.workload_trust_anchors.contains_key(issuer) {
        return Err(api_bad_request(
            "register the issuer as a workload trust anchor before writing a rule for it",
        ));
    }
    if matchers.is_empty() {
        return Err(api_bad_request(
            "a workload rule needs at least one claim matcher, or every workload of the issuer would join",
        ));
    }
    if matchers.len() > bounds.max_matchers {
        return Err(api_bad_request(
            "the rule has more claim matchers than allowed",
        ));
    }
    for matcher in matchers {
        check_text("claim", &matcher.claim, bounds, false)?;
        check_text("value", &matcher.value, bounds, false)?;
        if RESERVED_OIDC_CLAIMS.contains(&matcher.claim.as_str()) {
            return Err(api_bad_request(
                "reserved JWT claims cannot be used in rule matchers",
            ));
        }
        if !matcher
            .claim
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
        {
            return Err(api_bad_request(
                "a claim name holds letters, digits and _ - . :",
            ));
        }
        if matcher.operator == MatchOperator::Prefix {
            let trimmed = matcher.value.trim_end_matches(['/', ':']);
            if matcher.value.trim() != matcher.value
                || trimmed.is_empty()
                || !matcher.value.ends_with(['/', ':'])
                || matches!(
                    matcher.value.as_str(),
                    "repo:" | "project_path:" | "system:serviceaccount:" | "spiffe://"
                )
            {
                return Err(api_bad_request(
                    "prefix match values must end with / or : beyond a bare subject prefix",
                ));
            }
        }
    }
    Ok(())
}

fn validate_hardware_spec(
    tenant: &TenantFederationState,
    vendor_id: &str,
    root_ids: &[String],
    models: &[String],
    bounds: &RuleBounds,
) -> Result<(), FedError> {
    let vendor = attestation::vendor(vendor_id)
        .ok_or_else(|| api_bad_request("hardware_vendor is not a supported attestation vendor"))?;
    let pinned: &[HardwareTrustRoot] = tenant
        .trusted_hardware_roots
        .get(vendor_id)
        .map_or(&[], Vec::as_slice);
    if pinned.is_empty() {
        return Err(api_bad_request(
            "pin an attestation root for the vendor before writing a rule for it",
        ));
    }
    if root_ids
        .iter()
        .any(|id| !pinned.iter().any(|r| &r.id == id))
    {
        return Err(api_bad_request(
            "one or more accepted_root_ids are not pinned for this vendor",
        ));
    }
    if !models.is_empty() && !vendor.reports_model {
        return Err(api_bad_request(
            "this vendor's attestation names no model, so a rule cannot match on one",
        ));
    }
    if models.len() > bounds.max_matchers {
        return Err(api_bad_request("the rule names more models than allowed"));
    }
    models
        .iter()
        .try_for_each(|model| check_text("model", model, bounds, false))
}

fn check_text(
    field: &str,
    value: &str,
    bounds: &RuleBounds,
    may_be_empty: bool,
) -> Result<(), FedError> {
    let trimmed = value.trim();
    if (trimmed.is_empty() && !may_be_empty)
        || value.chars().count() > bounds.max_text_chars
        || value.chars().any(char::is_control)
    {
        return Err(api_bad_request(&format!(
            "{field} must be plain text within the length limit"
        )));
    }
    Ok(())
}

pub(super) fn rules_by_recency(rules: &BTreeMap<String, EnrolmentRule>) -> Vec<&EnrolmentRule> {
    let mut sorted: Vec<&EnrolmentRule> = rules.values().collect();
    sorted.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
    sorted
}
