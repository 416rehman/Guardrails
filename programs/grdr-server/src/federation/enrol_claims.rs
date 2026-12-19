// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The claims of a verified workload identity token, as the one flat view enrolment rules match
//! on, and the issuer-specific structure of a workload's subject.

use std::collections::BTreeMap;

use grdr_identity::attest::{FederatedWorkloadClaim, FederatedWorkloadSource};
use serde::Deserialize;
use serde_json::Value;

const KUBERNETES_SUBJECT_PREFIX: &str = "system:serviceaccount:";
const SPIFFE_SUBJECT_PREFIX: &str = "spiffe://";
const GCP_SERVICE_ACCOUNT_DOMAIN_SUFFIX: &str = ".iam.gserviceaccount.com";
const MAX_NESTED_CLAIM_DEPTH: usize = 4;

#[derive(Debug, Deserialize)]
pub struct WorkloadOidcClaims {
    pub iss: String,
    pub sub: String,
    pub aud: WorkloadAudience,
    pub nbf: Option<i64>,
    pub azp: Option<String>,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum WorkloadAudience {
    Single(String),
    Multiple(Vec<String>),
}

/// Every scalar claim by name (nested objects by dotted path), plus the names a subject's
/// structure gives it: `namespace` and `service_account` for Kubernetes-shaped subjects,
/// `trust_domain` and `path` for SPIFFE ids and `service_account_email` for Google tokens.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ClaimView(BTreeMap<String, String>);

/// The scope and workload a token's subject names, which the request's claim must repeat.
struct SubjectBinding {
    scope: String,
    workload: WorkloadMatch,
}

enum WorkloadMatch {
    Exact(String),
    AnySubjectSegment,
}

impl WorkloadOidcClaims {
    pub(super) fn matches_audience(&self, expected: &str) -> bool {
        let audience_matches = match &self.aud {
            WorkloadAudience::Single(aud) => aud == expected,
            WorkloadAudience::Multiple(aud) => {
                aud.iter().any(|item| item == expected)
                    && (aud.len() == 1 || self.azp.as_deref() == Some(expected))
            }
        };
        audience_matches && self.azp.as_deref().is_none_or(|azp| azp == expected)
    }

    pub(super) fn claim_view(&self, source: FederatedWorkloadSource) -> ClaimView {
        let mut view = BTreeMap::new();
        for (name, value) in &self.other {
            flatten_claim(name, value, 0, &mut view);
        }
        view.insert("iss".to_owned(), self.iss.clone());
        view.insert("sub".to_owned(), self.sub.clone());
        for (name, value) in derived_claims(source, &self.sub, &view) {
            view.entry(name).or_insert(value);
        }
        ClaimView(view)
    }
}

impl ClaimView {
    pub(super) fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// Whether the request's claim names the same scope and workload as the verified token.
    /// The two are checked against separate parts of the subject, so one segment cannot satisfy both.
    pub(super) fn binds(
        &self,
        source: FederatedWorkloadSource,
        claim: &FederatedWorkloadClaim,
    ) -> bool {
        let scope = claim.cluster_or_repo.trim();
        let workload = claim.workload_ref.trim();
        let Some(binding) = self.subject_binding(source) else {
            return false;
        };
        if scope.is_empty() || workload.is_empty() || binding.scope != scope {
            return false;
        }
        match binding.workload {
            WorkloadMatch::Exact(expected) => expected == workload,
            WorkloadMatch::AnySubjectSegment => self
                .get("sub")
                .is_some_and(|sub| sub.split([':', '/']).any(|segment| segment == workload)),
        }
    }

    fn subject_binding(&self, source: FederatedWorkloadSource) -> Option<SubjectBinding> {
        let (scope, workload) = match source {
            FederatedWorkloadSource::GitHubActionsOidc => (
                self.get("repository")
                    .map(str::to_owned)
                    .or_else(|| subject_scope(self.get("sub")?, "repo:"))?,
                WorkloadMatch::AnySubjectSegment,
            ),
            FederatedWorkloadSource::GitLabOidc => (
                self.get("project_path")
                    .map(str::to_owned)
                    .or_else(|| subject_scope(self.get("sub")?, "project_path:"))?,
                WorkloadMatch::AnySubjectSegment,
            ),
            FederatedWorkloadSource::KubernetesOidc | FederatedWorkloadSource::AwsIrsa => (
                self.get("namespace")?.to_owned(),
                WorkloadMatch::Exact(self.get("service_account")?.to_owned()),
            ),
            FederatedWorkloadSource::SpireFederation => (
                self.get("trust_domain")?.to_owned(),
                WorkloadMatch::Exact(self.get("path")?.rsplit('/').next()?.to_owned()),
            ),
            FederatedWorkloadSource::GcpWif => {
                let email = self.get("service_account_email")?;
                let (account, domain) = email.split_once('@')?;
                let project = domain.strip_suffix(GCP_SERVICE_ACCOUNT_DOMAIN_SUFFIX)?;
                (project.to_owned(), WorkloadMatch::Exact(account.to_owned()))
            }
        };
        Some(SubjectBinding { scope, workload })
    }
}

fn subject_scope(subject: &str, prefix: &str) -> Option<String> {
    subject
        .strip_prefix(prefix)?
        .split(':')
        .next()
        .map(str::to_owned)
}

fn flatten_claim(name: &str, value: &Value, depth: usize, out: &mut BTreeMap<String, String>) {
    match value {
        Value::String(text) => {
            out.insert(name.to_owned(), text.clone());
        }
        Value::Bool(flag) => {
            out.insert(name.to_owned(), flag.to_string());
        }
        Value::Number(number) => {
            out.insert(name.to_owned(), number.to_string());
        }
        Value::Object(fields) if depth < MAX_NESTED_CLAIM_DEPTH => {
            for (key, inner) in fields {
                flatten_claim(
                    &format!("{name}.{key}"),
                    inner,
                    depth.saturating_add(1),
                    out,
                );
            }
        }
        Value::Null | Value::Array(_) | Value::Object(_) => {}
    }
}

fn derived_claims(
    source: FederatedWorkloadSource,
    subject: &str,
    claims: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    match source {
        FederatedWorkloadSource::KubernetesOidc | FederatedWorkloadSource::AwsIrsa => subject
            .strip_prefix(KUBERNETES_SUBJECT_PREFIX)
            .and_then(|rest| rest.split_once(':'))
            .map(|(namespace, account)| {
                vec![
                    ("namespace".to_owned(), namespace.to_owned()),
                    ("service_account".to_owned(), account.to_owned()),
                ]
            })
            .unwrap_or_default(),
        FederatedWorkloadSource::SpireFederation => subject
            .strip_prefix(SPIFFE_SUBJECT_PREFIX)
            .and_then(|rest| rest.split_once('/'))
            .map(|(domain, path)| {
                vec![
                    ("trust_domain".to_owned(), domain.to_owned()),
                    ("path".to_owned(), format!("/{path}")),
                ]
            })
            .unwrap_or_default(),
        FederatedWorkloadSource::GcpWif => claims
            .get("email")
            .map(|email| vec![("service_account_email".to_owned(), email.clone())])
            .unwrap_or_default(),
        FederatedWorkloadSource::GitHubActionsOidc | FederatedWorkloadSource::GitLabOidc => {
            Vec::new()
        }
    }
}

#[cfg(test)]
#[path = "enrol_claims_tests.rs"]
mod tests;
