// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The claims of a verified workload identity token, as the one flat view enrolment rules match
//! on, and the issuer-specific structure of a workload's subject.

use std::collections::{BTreeMap, BTreeSet};

use grdr_identity::attest::{FederatedWorkloadClaim, FederatedWorkloadSource};
use serde::Deserialize;
use serde_json::Value;

const KUBERNETES_SUBJECT_PREFIX: &str = "system:serviceaccount:";
const SPIFFE_SUBJECT_PREFIX: &str = "spiffe://";
const GITHUB_SUBJECT_PREFIX: &str = "repo:";
const GITLAB_SUBJECT_PREFIX: &str = "project_path:";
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

/// Scalar claims keyed by name (nested objects by dotted path), plus an authoritative map for
/// `iss`, `sub` and subject-derived fields so attacker claims cannot shadow them.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ClaimView {
    authoritative: BTreeMap<String, String>,
    claims: BTreeMap<String, String>,
    workload_refs: Vec<String>,
}

/// The scope and workload a token's subject names, which the request's claim must repeat.
struct SubjectBinding {
    scope: String,
    workloads: Vec<String>,
}

struct DerivedClaims {
    fields: Vec<(String, String)>,
    workload_refs: Vec<String>,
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

    pub(super) fn claim_view(
        &self,
        source: FederatedWorkloadSource,
    ) -> Result<ClaimView, &'static str> {
        let mut claims = BTreeMap::new();
        let mut ambiguous = BTreeSet::new();
        for (name, value) in &self.other {
            flatten_claim(name, value, 0, &mut claims, &mut ambiguous)?;
        }
        for key in ambiguous {
            claims.remove(&key);
        }
        let mut authoritative = BTreeMap::new();
        authoritative.insert("iss".to_owned(), self.iss.clone());
        authoritative.insert("sub".to_owned(), self.sub.clone());
        let derived = derived_claims(source, &self.sub, &self.other)?;
        for (name, value) in derived.fields {
            authoritative.insert(name, value);
        }
        Ok(ClaimView {
            authoritative,
            claims,
            workload_refs: derived.workload_refs,
        })
    }
}

impl ClaimView {
    pub(super) fn get(&self, name: &str) -> Option<&str> {
        self.authoritative
            .get(name)
            .or_else(|| self.claims.get(name))
            .map(String::as_str)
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
        binding.workloads.iter().any(|allowed| allowed == workload)
    }

    fn subject_binding(&self, source: FederatedWorkloadSource) -> Option<SubjectBinding> {
        let (scope, workloads) = match source {
            FederatedWorkloadSource::GitHubActionsOidc => (
                self.authoritative.get("repository")?.to_owned(),
                self.workload_refs.clone(),
            ),
            FederatedWorkloadSource::GitLabOidc => (
                self.authoritative.get("project_path")?.to_owned(),
                self.workload_refs.clone(),
            ),
            FederatedWorkloadSource::KubernetesOidc | FederatedWorkloadSource::AwsIrsa => (
                self.authoritative.get("namespace")?.to_owned(),
                vec![self.authoritative.get("service_account")?.to_owned()],
            ),
            FederatedWorkloadSource::SpireFederation => (
                self.authoritative.get("trust_domain")?.to_owned(),
                vec![
                    self.authoritative
                        .get("path")?
                        .rsplit('/')
                        .next()?
                        .to_owned(),
                ],
            ),
            FederatedWorkloadSource::GcpWif => {
                let email = self.authoritative.get("service_account_email")?;
                let (account, domain) = email.split_once('@')?;
                if account.is_empty() || domain.contains('@') {
                    return None;
                }
                let project = domain.strip_suffix(GCP_SERVICE_ACCOUNT_DOMAIN_SUFFIX)?;
                if project.is_empty() || project.contains(['/', ':']) {
                    return None;
                }
                (project.to_owned(), vec![account.to_owned()])
            }
        };
        Some(SubjectBinding { scope, workloads })
    }
}

fn flatten_claim(
    name: &str,
    value: &Value,
    depth: usize,
    out: &mut BTreeMap<String, String>,
    ambiguous: &mut BTreeSet<String>,
) -> Result<(), &'static str> {
    match value {
        Value::String(text) => insert_flat(name, text.clone(), out, ambiguous),
        Value::Bool(flag) => insert_flat(name, flag.to_string(), out, ambiguous),
        Value::Number(number) => insert_flat(name, number.to_string(), out, ambiguous),
        Value::Object(fields) if depth < MAX_NESTED_CLAIM_DEPTH => {
            for (key, inner) in fields {
                if key.contains('.') {
                    return Err("nested claim keys cannot contain dots");
                }
                flatten_claim(
                    &format!("{name}.{key}"),
                    inner,
                    depth.saturating_add(1),
                    out,
                    ambiguous,
                )?;
            }
        }
        Value::Null | Value::Array(_) | Value::Object(_) => {}
    }
    Ok(())
}

fn insert_flat(
    key: &str,
    value: String,
    out: &mut BTreeMap<String, String>,
    ambiguous: &mut BTreeSet<String>,
) {
    if out.contains_key(key) {
        ambiguous.insert(key.to_owned());
        return;
    }
    out.insert(key.to_owned(), value);
}

fn derived_claims(
    source: FederatedWorkloadSource,
    subject: &str,
    other: &BTreeMap<String, Value>,
) -> Result<DerivedClaims, &'static str> {
    match source {
        FederatedWorkloadSource::KubernetesOidc | FederatedWorkloadSource::AwsIrsa => {
            let rest = subject
                .strip_prefix(KUBERNETES_SUBJECT_PREFIX)
                .ok_or("invalid Kubernetes subject")?;
            let mut parts = rest.split(':');
            let (Some(namespace), Some(account), None) = (parts.next(), parts.next(), parts.next())
            else {
                return Err("invalid Kubernetes subject");
            };
            if namespace.is_empty() || account.is_empty() {
                return Err("invalid Kubernetes subject");
            }
            Ok(DerivedClaims {
                fields: vec![
                    ("namespace".to_owned(), namespace.to_owned()),
                    ("service_account".to_owned(), account.to_owned()),
                ],
                workload_refs: vec![account.to_owned()],
            })
        }
        FederatedWorkloadSource::SpireFederation => {
            let rest = subject
                .strip_prefix(SPIFFE_SUBJECT_PREFIX)
                .ok_or("invalid SPIFFE subject")?;
            let (domain, path) = rest.split_once('/').ok_or("invalid SPIFFE subject")?;
            if domain.is_empty()
                || path.is_empty()
                || domain.contains(['?', '#', '\\', ':'])
                || path.contains(['?', '#', '\\'])
                || path
                    .split('/')
                    .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
            {
                return Err("invalid SPIFFE subject");
            }
            let leaf = path.rsplit('/').next().ok_or("invalid SPIFFE subject")?;
            Ok(DerivedClaims {
                fields: vec![
                    ("trust_domain".to_owned(), domain.to_owned()),
                    ("path".to_owned(), format!("/{path}")),
                ],
                workload_refs: vec![leaf.to_owned()],
            })
        }
        FederatedWorkloadSource::GcpWif => {
            if other.get("email_verified") != Some(&Value::Bool(true)) {
                return Ok(DerivedClaims {
                    fields: Vec::new(),
                    workload_refs: Vec::new(),
                });
            }
            let Some(email) = other.get("email").and_then(Value::as_str) else {
                return Ok(DerivedClaims {
                    fields: Vec::new(),
                    workload_refs: Vec::new(),
                });
            };
            let Some((account, domain)) = email.split_once('@') else {
                return Err("invalid GCP service account email");
            };
            if account.is_empty()
                || domain.contains('@')
                || !domain.ends_with(GCP_SERVICE_ACCOUNT_DOMAIN_SUFFIX)
            {
                return Err("invalid GCP service account email");
            }
            Ok(DerivedClaims {
                fields: vec![("service_account_email".to_owned(), email.to_owned())],
                workload_refs: vec![account.to_owned()],
            })
        }
        FederatedWorkloadSource::GitHubActionsOidc => {
            let (repo, suffix) = subject
                .strip_prefix(GITHUB_SUBJECT_PREFIX)
                .and_then(|rest| rest.split_once(':'))
                .ok_or("invalid GitHub Actions subject")?;
            if !is_repo_path(repo) {
                return Err("invalid GitHub Actions repository subject");
            }
            if let Some(claim_repo) = other.get("repository")
                && claim_repo.as_str() != Some(repo)
            {
                return Err("repository claim does not match token subject");
            }
            let workload_refs = github_workload_refs(suffix, other)?;
            Ok(DerivedClaims {
                fields: vec![("repository".to_owned(), repo.to_owned())],
                workload_refs,
            })
        }
        FederatedWorkloadSource::GitLabOidc => {
            let (project, suffix) = subject
                .strip_prefix(GITLAB_SUBJECT_PREFIX)
                .and_then(|rest| rest.split_once(':'))
                .ok_or("invalid GitLab subject")?;
            if !is_repo_path(project) {
                return Err("invalid GitLab project_path subject");
            }
            if let Some(claim_project) = other.get("project_path")
                && claim_project.as_str() != Some(project)
            {
                return Err("project_path claim does not match token subject");
            }
            let workload_refs = gitlab_workload_refs(suffix, other)?;
            Ok(DerivedClaims {
                fields: vec![("project_path".to_owned(), project.to_owned())],
                workload_refs,
            })
        }
    }
}

fn is_repo_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|part| !part.is_empty() && !matches!(*part, "." | "..") && !part.contains(':'))
}

fn github_workload_refs(
    suffix: &str,
    other: &BTreeMap<String, Value>,
) -> Result<Vec<String>, &'static str> {
    if let Some(git_ref) = suffix.strip_prefix("ref:") {
        if git_ref.is_empty() {
            return Err("invalid GitHub Actions ref subject");
        }
        if let Some(claim_ref) = other.get("ref")
            && claim_ref.as_str() != Some(git_ref)
        {
            return Err("ref claim does not match token subject");
        }
        let mut refs = vec![git_ref.to_owned()];
        if let Some(branch) = git_ref.strip_prefix("refs/heads/")
            && !branch.is_empty()
        {
            refs.push(branch.to_owned());
        } else if let Some(tag) = git_ref.strip_prefix("refs/tags/")
            && !tag.is_empty()
        {
            refs.push(tag.to_owned());
        }
        return Ok(refs);
    }
    if let Some(env_name) = suffix.strip_prefix("environment:")
        && !env_name.is_empty()
        && !env_name.contains(':')
    {
        return Ok(vec![env_name.to_owned()]);
    }
    if suffix == "pull_request" {
        return Ok(vec!["pull_request".to_owned()]);
    }
    Err("unsupported GitHub Actions subject suffix")
}

fn gitlab_workload_refs(
    suffix: &str,
    other: &BTreeMap<String, Value>,
) -> Result<Vec<String>, &'static str> {
    if let Some(after_type) = suffix.strip_prefix("ref_type:") {
        let Some((ref_type, git_ref)) = after_type.split_once(":ref:") else {
            return Err("unsupported GitLab subject suffix");
        };
        if ref_type.is_empty()
            || ref_type.contains(':')
            || git_ref.is_empty()
            || git_ref.contains(':')
        {
            return Err("unsupported GitLab subject suffix");
        }
        if let Some(claim_type) = other.get("ref_type")
            && claim_type.as_str() != Some(ref_type)
        {
            return Err("ref_type claim does not match token subject");
        }
        if let Some(claim_ref) = other.get("ref")
            && claim_ref.as_str() != Some(git_ref)
        {
            return Err("ref claim does not match token subject");
        }
        return Ok(vec![git_ref.to_owned()]);
    }
    if let Some(git_ref) = suffix.strip_prefix("ref:")
        && !git_ref.is_empty()
        && !git_ref.contains(':')
    {
        if let Some(claim_ref) = other.get("ref")
            && claim_ref.as_str() != Some(git_ref)
        {
            return Err("ref claim does not match token subject");
        }
        return Ok(vec![git_ref.to_owned()]);
    }
    Err("unsupported GitLab subject suffix")
}

#[cfg(test)]
#[path = "enrol_claims_tests.rs"]
mod tests;
