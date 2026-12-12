// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cloud and SaaS tenant-header extraction for `grdr-proxy` (`D-16`, `D-28`):
//! extracts AWS SigV4 accounts, Microsoft Entra tenants, GCP projects/domains,
//! GitHub org/repo owners, and LLM tenant restriction policies, emitting verified
//! attributes (`cloud.verified`, `tenant.verified`, `content.secret`) onto `ActionAttempt`.

use std::collections::BTreeMap;

use axum::http::HeaderMap;
use grdr_llm_proto::sigv4::SigV4Metadata;
use grdr_strings::sanitize_untrusted_text;
use url::Url;

use crate::TenantHeaderPolicy;
use crate::request_inspect::SecretScanSummary;

const ATTR_CONTENT_SECRET: &str = "content.secret";
const ATTR_CONTENT_SECRET_RULE: &str = "content.secret.rule";
const ATTR_CLOUD_VERIFIED: &str = "cloud.verified";
const ATTR_CLOUD_PROVIDER: &str = "cloud.provider";
const ATTR_CLOUD_ACCOUNT: &str = "cloud.account";
const ATTR_CLOUD_PROJECT: &str = "cloud.project";
const ATTR_TENANT_VERIFIED: &str = "tenant.verified";
const ATTR_TENANT_PROVIDER: &str = "tenant.provider";
const ATTR_TENANT_ID: &str = "tenant.id";
const ATTR_GITHUB_OWNER: &str = "github.owner";
const MAX_EXTRACT_VALUE_CHARS: usize = 256;

pub(crate) const TENANT_POLICY_GROUPS: &[TenantPolicyGroup] = &[
    TenantPolicyGroup {
        headers: &[
            TenantHeaderRule::preserved("x-amz-account-id"),
            TenantHeaderRule::preserved("x-amz-expected-bucket-owner"),
            TenantHeaderRule::preserved("x-amz-source-account"),
        ],
        kind: PolicyGroupKind::AwsAccount,
        cloud_provider: Some("aws"),
        tenant_provider: None,
        verifies_cloud: true,
        inbound_precedence: InboundTenantPrecedence::KeepFirst,
    },
    TenantPolicyGroup {
        headers: &[TenantHeaderRule::preserved("x-goog-user-project")],
        kind: PolicyGroupKind::GcpProject,
        cloud_provider: Some("gcp"),
        tenant_provider: None,
        verifies_cloud: true,
        inbound_precedence: InboundTenantPrecedence::KeepFirst,
    },
    TenantPolicyGroup {
        headers: &[
            TenantHeaderRule::stripped("sec-restrict-tenant-access-policy"),
            TenantHeaderRule::stripped("restrict-access-to-tenants"),
            TenantHeaderRule::stripped("restrict-access-context"),
        ],
        kind: PolicyGroupKind::Tenant,
        cloud_provider: Some("azure"),
        tenant_provider: Some("entra"),
        verifies_cloud: true,
        inbound_precedence: InboundTenantPrecedence::KeepFirst,
    },
    TenantPolicyGroup {
        headers: &[TenantHeaderRule::stripped("x-googapps-allowed-domains")],
        kind: PolicyGroupKind::Tenant,
        cloud_provider: Some("gcp"),
        tenant_provider: Some("gcp"),
        verifies_cloud: true,
        inbound_precedence: InboundTenantPrecedence::OverwriteEarlier,
    },
    TenantPolicyGroup {
        headers: &[
            TenantHeaderRule::stripped("sec-github-allowed-enterprise"),
            TenantHeaderRule::stripped("x-github-allowed-enterprise"),
            TenantHeaderRule::preserved("x-github-org"),
        ],
        kind: PolicyGroupKind::Tenant,
        cloud_provider: None,
        tenant_provider: Some("github"),
        verifies_cloud: true,
        inbound_precedence: InboundTenantPrecedence::OverwriteEarlier,
    },
    TenantPolicyGroup {
        headers: &[TenantHeaderRule::stripped("anthropic-allowed-org-ids")],
        kind: PolicyGroupKind::Tenant,
        cloud_provider: None,
        tenant_provider: Some("anthropic"),
        verifies_cloud: false,
        inbound_precedence: InboundTenantPrecedence::KeepFirst,
    },
    TenantPolicyGroup {
        headers: &[
            TenantHeaderRule::stripped("chatgpt-allowed-workspace-id"),
            TenantHeaderRule::preserved("openai-organization"),
        ],
        kind: PolicyGroupKind::Tenant,
        cloud_provider: None,
        tenant_provider: Some("openai"),
        verifies_cloud: false,
        inbound_precedence: InboundTenantPrecedence::KeepFirst,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TenantHeaderRule {
    pub(crate) name: &'static str,
    pub(crate) strip_unconfigured: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyGroupKind {
    AwsAccount,
    GcpProject,
    Tenant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundTenantPrecedence {
    KeepFirst,
    OverwriteEarlier,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TenantPolicyGroup {
    pub(crate) headers: &'static [TenantHeaderRule],
    pub(crate) kind: PolicyGroupKind,
    pub(crate) cloud_provider: Option<&'static str>,
    pub(crate) tenant_provider: Option<&'static str>,
    pub(crate) verifies_cloud: bool,
    pub(crate) inbound_precedence: InboundTenantPrecedence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InboundHeaderValue {
    Absent,
    Single(String),
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum VerificationState {
    #[default]
    Unset,
    ObservedInbound,
    PolicyRejected,
    PolicyVerified,
}

#[derive(Debug, Default)]
struct PolicyVerificationState {
    cloud: VerificationState,
    tenant: VerificationState,
}

impl TenantHeaderRule {
    const fn stripped(name: &'static str) -> Self {
        Self {
            name,
            strip_unconfigured: true,
        }
    }

    const fn preserved(name: &'static str) -> Self {
        Self {
            name,
            strip_unconfigured: false,
        }
    }
}

impl TenantPolicyGroup {
    fn is_valid_value(&self, val: &str) -> bool {
        match self.kind {
            PolicyGroupKind::AwsAccount => is_valid_aws_account_id(val),
            PolicyGroupKind::GcpProject => is_valid_gcp_project(val),
            PolicyGroupKind::Tenant => is_valid_token_list(val),
        }
    }
}

impl VerificationState {
    const fn verify_policy(self) -> Self {
        match self {
            Self::PolicyRejected => Self::PolicyRejected,
            Self::Unset | Self::ObservedInbound | Self::PolicyVerified => Self::PolicyVerified,
        }
    }

    const fn reject_policy(self) -> Self {
        Self::PolicyRejected
    }

    const fn observe_inbound(self) -> Self {
        match self {
            Self::Unset => Self::ObservedInbound,
            other => other,
        }
    }

    const fn is_policy_decided(self) -> bool {
        matches!(self, Self::PolicyVerified | Self::PolicyRejected)
    }
}

pub(crate) fn unconfigured_stripped_tenant_headers() -> impl Iterator<Item = &'static str> {
    TENANT_POLICY_GROUPS
        .iter()
        .flat_map(|group| group.headers.iter())
        .filter(|rule| rule.strip_unconfigured)
        .map(|rule| rule.name)
}

/// Extracts cloud/SaaS tenant headers and populates `content.secret`, `cloud.verified`,
/// and `tenant.verified` attributes onto `attributes`.
pub(crate) fn populate_request_policy_attributes(
    headers: &HeaderMap,
    target_url: &str,
    route_host: &str,
    sigv4: Option<&SigV4Metadata>,
    secret_scan: &SecretScanSummary,
    configured_tenant: Option<&TenantHeaderPolicy>,
    attributes: &mut BTreeMap<String, String>,
) {
    if secret_scan.detected {
        attributes.insert(ATTR_CONTENT_SECRET.into(), "true".into());
        if let Some(ref label) = secret_scan.rule_label {
            attributes.insert(
                ATTR_CONTENT_SECRET_RULE.into(),
                clip_attr(label, MAX_EXTRACT_VALUE_CHARS),
            );
        }
    }

    let mut state = PolicyVerificationState::default();
    apply_configured_policies(sigv4, configured_tenant, attributes, &mut state);
    apply_inbound_observations(headers, sigv4, attributes, &mut state);

    if let Some(owner) = extract_github_owner(target_url, route_host) {
        attributes.insert(
            ATTR_GITHUB_OWNER.into(),
            clip_attr(&owner, MAX_EXTRACT_VALUE_CHARS),
        );
    }

    attributes.insert(
        ATTR_CLOUD_VERIFIED.into(),
        bool_attr(matches!(state.cloud, VerificationState::PolicyVerified)),
    );
    attributes.insert(
        ATTR_TENANT_VERIFIED.into(),
        bool_attr(matches!(state.tenant, VerificationState::PolicyVerified)),
    );
}

fn bool_attr(flag: bool) -> String {
    if flag { "true" } else { "false" }.into()
}

fn apply_configured_policies(
    sigv4: Option<&SigV4Metadata>,
    configured_tenant: Option<&TenantHeaderPolicy>,
    attributes: &mut BTreeMap<String, String>,
    state: &mut PolicyVerificationState,
) {
    let bedrock_sigv4 = is_bedrock_sigv4(sigv4);
    for group in TENANT_POLICY_GROUPS {
        let configured_vals = collect_configured_header_values(group.headers, configured_tenant);
        let Some(primary_val) = configured_vals.first() else {
            continue;
        };
        let verifies_tenant = group.tenant_provider.is_some()
            || (group.kind == PolicyGroupKind::AwsAccount && bedrock_sigv4);
        if !configured_vals.iter().all(|v| group.is_valid_value(v)) {
            if group.verifies_cloud {
                state.cloud = state.cloud.reject_policy();
            }
            if verifies_tenant {
                state.tenant = state.tenant.reject_policy();
            }
            continue;
        }

        if let Some(cloud_provider) = group.cloud_provider {
            attributes
                .entry(ATTR_CLOUD_PROVIDER.into())
                .or_insert_with(|| cloud_provider.into());
        }
        match group.kind {
            PolicyGroupKind::AwsAccount => {
                attributes.insert(
                    ATTR_CLOUD_ACCOUNT.into(),
                    clip_attr(primary_val, MAX_EXTRACT_VALUE_CHARS),
                );
            }
            PolicyGroupKind::GcpProject => {
                attributes.insert(
                    ATTR_CLOUD_PROJECT.into(),
                    clip_attr(primary_val, MAX_EXTRACT_VALUE_CHARS),
                );
            }
            PolicyGroupKind::Tenant if !state.tenant.is_policy_decided() => {
                if let Some(tp) = group.tenant_provider {
                    attributes.insert(ATTR_TENANT_PROVIDER.into(), tp.into());
                }
                attributes.insert(
                    ATTR_TENANT_ID.into(),
                    clip_attr(primary_val, MAX_EXTRACT_VALUE_CHARS),
                );
            }
            PolicyGroupKind::Tenant => {}
        }
        if group.verifies_cloud {
            state.cloud = state.cloud.verify_policy();
        }
        if verifies_tenant {
            state.tenant = state.tenant.verify_policy();
        }
    }
}

fn apply_inbound_observations(
    headers: &HeaderMap,
    sigv4: Option<&SigV4Metadata>,
    attributes: &mut BTreeMap<String, String>,
    state: &mut PolicyVerificationState,
) {
    for group in TENANT_POLICY_GROUPS {
        if group.kind == PolicyGroupKind::AwsAccount {
            if let Some(meta) = sigv4
                && !state.cloud.is_policy_decided()
            {
                observe_inbound_sigv4(headers, meta, group.headers, attributes);
                state.cloud = state.cloud.observe_inbound();
            }
            continue;
        }
        if (group.kind == PolicyGroupKind::GcpProject && state.cloud.is_policy_decided())
            || (group.kind == PolicyGroupKind::Tenant && state.tenant.is_policy_decided())
        {
            continue;
        }
        let InboundHeaderValue::Single(val) = extract_unambiguous_inbound(group.headers, headers)
        else {
            continue;
        };
        if !group.is_valid_value(&val) {
            continue;
        }
        if let Some(cloud_provider) = group.cloud_provider
            && !state.cloud.is_policy_decided()
        {
            attributes
                .entry(ATTR_CLOUD_PROVIDER.into())
                .or_insert_with(|| cloud_provider.into());
            state.cloud = state.cloud.observe_inbound();
        }
        if group.kind == PolicyGroupKind::GcpProject {
            attributes.insert(
                ATTR_CLOUD_PROJECT.into(),
                clip_attr(&val, MAX_EXTRACT_VALUE_CHARS),
            );
            state.cloud = state.cloud.observe_inbound();
        } else if !state.tenant.is_policy_decided() {
            let overwrite = group.inbound_precedence == InboundTenantPrecedence::OverwriteEarlier;
            if let Some(tp) = group.tenant_provider
                && (overwrite || !attributes.contains_key(ATTR_TENANT_PROVIDER))
            {
                attributes.insert(ATTR_TENANT_PROVIDER.into(), tp.into());
            }
            if overwrite || !attributes.contains_key(ATTR_TENANT_ID) {
                attributes.insert(
                    ATTR_TENANT_ID.into(),
                    clip_attr(&val, MAX_EXTRACT_VALUE_CHARS),
                );
            }
            state.tenant = state.tenant.observe_inbound();
        }
    }
}

fn observe_inbound_sigv4(
    headers: &HeaderMap,
    meta: &SigV4Metadata,
    rules: &[TenantHeaderRule],
    attributes: &mut BTreeMap<String, String>,
) {
    attributes
        .entry(ATTR_CLOUD_PROVIDER.into())
        .or_insert_with(|| "aws".into());
    if attributes.contains_key(ATTR_CLOUD_ACCOUNT) {
        return;
    }
    match extract_unambiguous_inbound(rules, headers) {
        InboundHeaderValue::Single(acct) if is_valid_aws_account_id(&acct) => {
            attributes.insert(
                ATTR_CLOUD_ACCOUNT.into(),
                clip_attr(&acct, MAX_EXTRACT_VALUE_CHARS),
            );
        }
        InboundHeaderValue::Single(_) | InboundHeaderValue::Absent
            if !meta.access_key_id.is_empty() =>
        {
            attributes.insert(
                ATTR_CLOUD_ACCOUNT.into(),
                clip_attr(&meta.access_key_id, MAX_EXTRACT_VALUE_CHARS),
            );
        }
        _ => {}
    }
}

fn is_bedrock_sigv4(sigv4: Option<&SigV4Metadata>) -> bool {
    sigv4.is_some_and(|meta| {
        meta.service.eq_ignore_ascii_case("bedrock")
            || meta.service.eq_ignore_ascii_case("bedrock-runtime")
    })
}

fn collect_configured_header_values(
    rules: &[TenantHeaderRule],
    configured: Option<&TenantHeaderPolicy>,
) -> Vec<String> {
    let Some(cfg) = configured else {
        return Vec::new();
    };
    let mut vals = Vec::new();
    for rule in rules {
        for (k, v) in &cfg.headers {
            if k.eq_ignore_ascii_case(rule.name) {
                vals.push(v.trim().to_owned());
            }
        }
    }
    vals
}

fn extract_unambiguous_inbound(
    rules: &[TenantHeaderRule],
    inbound: &HeaderMap,
) -> InboundHeaderValue {
    let mut distinct: Option<String> = None;
    for rule in rules {
        let mut header_values = inbound.get_all(rule.name).iter();
        let Some(first) = header_values.next() else {
            continue;
        };
        if header_values.next().is_some() {
            return InboundHeaderValue::Ambiguous;
        }
        let Ok(raw) = first.to_str() else {
            return InboundHeaderValue::Ambiguous;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match &distinct {
            Some(prev) if prev != trimmed => return InboundHeaderValue::Ambiguous,
            Some(_) => {}
            None => distinct = Some(trimmed.to_owned()),
        }
    }
    match distinct {
        Some(val) => InboundHeaderValue::Single(val),
        None => InboundHeaderValue::Absent,
    }
}

fn is_valid_aws_account_id(val: &str) -> bool {
    val.len() == 12 && val.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_gcp_project(val: &str) -> bool {
    let len = val.len();
    (4..=63).contains(&len)
        && val
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_token_list(val: &str) -> bool {
    let trimmed = val.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_EXTRACT_VALUE_CHARS
        && !trimmed.bytes().any(|b| b.is_ascii_control())
}

fn extract_github_owner(target_url: &str, route_host: &str) -> Option<String> {
    let host_lower = route_host.trim().to_ascii_lowercase();
    let parsed = Url::parse(target_url).ok();
    let effective_host = parsed
        .as_ref()
        .and_then(Url::host_str)
        .map(str::to_ascii_lowercase)
        .unwrap_or(host_lower);
    if !matches!(
        effective_host.as_str(),
        "api.github.com" | "github.com" | "uploads.github.com" | "raw.githubusercontent.com"
    ) {
        return None;
    }
    let path = parsed.as_ref().map_or("", Url::path);
    let mut segments = path.split('/').filter(|s| !s.is_empty());
    let first = segments.next()?;
    let owner = match first {
        "orgs" | "repos" | "users" => segments.next()?,
        _ => first,
    };
    if owner.is_empty()
        || owner.len() > 64
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(owner.to_owned())
}

fn clip_attr(val: &str, max_len: usize) -> String {
    sanitize_untrusted_text(val).chars().take(max_len).collect()
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;
    use grdr_llm_proto::sigv4::parse_sigv4_request;

    use super::*;

    #[test]
    fn unconfigured_inbound_and_syntactic_sigv4_headers_never_verify() {
        let auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261207/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-account-id, Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sigv4 = parse_sigv4_request(
            "/model/anthropic.claude/converse",
            &[("authorization".into(), auth.into())],
        )
        .unwrap()
        .unwrap();

        // Negative: syntactic AWS4-HMAC-SHA256 + SignedHeaders=x-amz-account-id without configured
        // policy binding must leave cloud.verified=false and tenant.verified=false.
        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-amz-account-id", HeaderValue::from_static("123456789012"));
        let mut attrs_sigv4_inbound = BTreeMap::new();
        populate_request_policy_attributes(
            &hdrs,
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude/converse",
            "bedrock-runtime.us-east-1.amazonaws.com",
            Some(&sigv4),
            &SecretScanSummary {
                detected: true,
                rule_label: Some("aws.access-key".into()),
            },
            None,
            &mut attrs_sigv4_inbound,
        );
        assert_eq!(
            attrs_sigv4_inbound
                .get("content.secret")
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_sigv4_inbound
                .get("cloud.verified")
                .map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_sigv4_inbound
                .get("tenant.verified")
                .map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_sigv4_inbound
                .get("cloud.provider")
                .map(String::as_str),
            Some("aws")
        );
        assert_eq!(
            attrs_sigv4_inbound.get("cloud.account").map(String::as_str),
            Some("123456789012")
        );

        // Negative: syntactic AWS4-HMAC-SHA256 without x-amz-account-id also leaves both false.
        let host_only_auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261207/us-east-1/bedrock/aws4_request, SignedHeaders=host, Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let host_only_sigv4 = parse_sigv4_request(
            "/model/anthropic.claude/converse",
            &[("authorization".into(), host_only_auth.into())],
        )
        .unwrap()
        .unwrap();
        let mut attrs_host_only = BTreeMap::new();
        populate_request_policy_attributes(
            &HeaderMap::new(),
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude/converse",
            "bedrock-runtime.us-east-1.amazonaws.com",
            Some(&host_only_sigv4),
            &SecretScanSummary::default(),
            None,
            &mut attrs_host_only,
        );
        assert_eq!(
            attrs_host_only.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_host_only.get("tenant.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_host_only.get("cloud.account").map(String::as_str),
            Some("AKIAIOSFODNN7EXAMPLE")
        );

        // Negative: unconfigured inbound Entra, GCP, GitHub, and LLM headers leave verified=false.
        let mut saas_hdrs = HeaderMap::new();
        saas_hdrs.insert(
            "restrict-access-to-tenants",
            HeaderValue::from_static("contoso.onmicrosoft.com"),
        );
        saas_hdrs.insert(
            "sec-github-allowed-enterprise",
            HeaderValue::from_static("acme-ent"),
        );
        saas_hdrs.insert(
            "x-goog-user-project",
            HeaderValue::from_static("prod-proj-1"),
        );
        saas_hdrs.insert(
            "x-googapps-allowed-domains",
            HeaderValue::from_static("corp.example"),
        );
        saas_hdrs.insert(
            "anthropic-allowed-org-ids",
            HeaderValue::from_static("org-inbound"),
        );
        saas_hdrs.insert(
            "chatgpt-allowed-workspace-id",
            HeaderValue::from_static("ws-inbound"),
        );
        saas_hdrs.insert(
            "openai-organization",
            HeaderValue::from_static("org-openai-inbound"),
        );
        let mut attrs_saas = BTreeMap::new();
        populate_request_policy_attributes(
            &saas_hdrs,
            "https://api.github.com/repos/acme-org/app/issues",
            "api.github.com",
            None,
            &SecretScanSummary::default(),
            Some(&TenantHeaderPolicy::default()),
            &mut attrs_saas,
        );
        assert_eq!(
            attrs_saas.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_saas.get("tenant.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_saas.get("github.owner").map(String::as_str),
            Some("acme-org")
        );
        assert_eq!(
            attrs_saas.get("cloud.project").map(String::as_str),
            Some("prod-proj-1")
        );

        // Negative: duplicate inbound GCP header is not extracted.
        let mut dup_gcp = HeaderMap::new();
        dup_gcp.append("x-goog-user-project", HeaderValue::from_static("proj-a"));
        dup_gcp.append("x-goog-user-project", HeaderValue::from_static("proj-b"));
        let mut attrs_dup = BTreeMap::new();
        populate_request_policy_attributes(
            &dup_gcp,
            "https://storage.googleapis.com/bucket",
            "storage.googleapis.com",
            None,
            &SecretScanSummary::default(),
            None,
            &mut attrs_dup,
        );
        assert_eq!(
            attrs_dup.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert!(!attrs_dup.contains_key("cloud.project"));

        // Negative: unrelated non-empty TenantHeaderPolicy must NOT trigger tenant.verified=true.
        let mut custom_policy = TenantHeaderPolicy::default();
        custom_policy.insert("x-org-id", "org-locked").unwrap();
        let mut attrs_custom = BTreeMap::new();
        populate_request_policy_attributes(
            &HeaderMap::new(),
            "https://api.openai.com/v1/responses",
            "api.openai.com",
            None,
            &SecretScanSummary::default(),
            Some(&custom_policy),
            &mut attrs_custom,
        );
        assert_eq!(
            attrs_custom.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_custom.get("tenant.verified").map(String::as_str),
            Some("false")
        );
    }

    #[test]
    fn configured_policy_verifies_providers_and_rejects_invalid_or_conflicting_inbound() {
        // Positive: AWS Bedrock SigV4 + configured x-amz-account-id verifies cloud and tenant.
        let auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261207/us-east-1/bedrock/aws4_request, SignedHeaders=host, Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let bedrock_sigv4 = parse_sigv4_request(
            "/model/anthropic.claude/converse",
            &[("authorization".into(), auth.into())],
        )
        .unwrap()
        .unwrap();
        let mut aws_policy = TenantHeaderPolicy::default();
        aws_policy
            .insert("x-amz-expected-bucket-owner", "123456789012")
            .unwrap();
        let mut spoofed_aws_hdrs = HeaderMap::new();
        spoofed_aws_hdrs.insert("x-amz-account-id", HeaderValue::from_static("999999999999"));
        let mut attrs_aws = BTreeMap::new();
        populate_request_policy_attributes(
            &spoofed_aws_hdrs,
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude/converse",
            "bedrock-runtime.us-east-1.amazonaws.com",
            Some(&bedrock_sigv4),
            &SecretScanSummary::default(),
            Some(&aws_policy),
            &mut attrs_aws,
        );
        assert_eq!(
            attrs_aws.get("cloud.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_aws.get("tenant.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_aws.get("cloud.account").map(String::as_str),
            Some("123456789012")
        );

        // Negative: invalid configured AWS account ID rejects verification even with valid inbound.
        let mut bad_aws_policy = TenantHeaderPolicy::default();
        bad_aws_policy
            .insert("x-amz-account-id", "not-12-digits")
            .unwrap();
        let mut valid_inbound_aws = HeaderMap::new();
        valid_inbound_aws.insert(
            "x-amz-expected-bucket-owner",
            HeaderValue::from_static("123456789012"),
        );
        let mut attrs_bad_aws = BTreeMap::new();
        populate_request_policy_attributes(
            &valid_inbound_aws,
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude/converse",
            "bedrock-runtime.us-east-1.amazonaws.com",
            Some(&bedrock_sigv4),
            &SecretScanSummary::default(),
            Some(&bad_aws_policy),
            &mut attrs_bad_aws,
        );
        assert_eq!(
            attrs_bad_aws.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_bad_aws.get("tenant.verified").map(String::as_str),
            Some("false")
        );

        // Positive: Entra policy overrides earlier conflicting inbound header in the same family.
        let mut entra_policy = TenantHeaderPolicy::default();
        entra_policy
            .insert("restrict-access-to-tenants", "corp.onmicrosoft.com")
            .unwrap();
        let mut conflicting_entra = HeaderMap::new();
        conflicting_entra.insert(
            "sec-restrict-tenant-access-policy",
            HeaderValue::from_static("other.onmicrosoft.com"),
        );
        conflicting_entra.insert(
            "x-goog-user-project",
            HeaderValue::from_static("untrusted-proj"),
        );
        let mut attrs_entra = BTreeMap::new();
        populate_request_policy_attributes(
            &conflicting_entra,
            "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "login.microsoftonline.com",
            None,
            &SecretScanSummary::default(),
            Some(&entra_policy),
            &mut attrs_entra,
        );
        assert_eq!(
            attrs_entra.get("cloud.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_entra.get("tenant.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_entra.get("tenant.id").map(String::as_str),
            Some("corp.onmicrosoft.com")
        );
        assert!(!attrs_entra.contains_key("cloud.project"));

        // Positive: GCP project policy verifies cloud only; GCP domains policy verifies both.
        let mut gcp_proj_policy = TenantHeaderPolicy::default();
        gcp_proj_policy
            .insert("x-goog-user-project", "prod-proj-1")
            .unwrap();
        let mut attrs_gcp_proj = BTreeMap::new();
        populate_request_policy_attributes(
            &HeaderMap::new(),
            "https://aiplatform.googleapis.com/v1/projects/prod-proj-1",
            "aiplatform.googleapis.com",
            None,
            &SecretScanSummary::default(),
            Some(&gcp_proj_policy),
            &mut attrs_gcp_proj,
        );
        assert_eq!(
            attrs_gcp_proj.get("cloud.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_gcp_proj.get("tenant.verified").map(String::as_str),
            Some("false")
        );

        let mut gcp_dom_policy = TenantHeaderPolicy::default();
        gcp_dom_policy
            .insert("x-googapps-allowed-domains", "corp.example")
            .unwrap();
        let mut attrs_gcp_dom = BTreeMap::new();
        populate_request_policy_attributes(
            &HeaderMap::new(),
            "https://generativelanguage.googleapis.com/v1beta/models",
            "generativelanguage.googleapis.com",
            None,
            &SecretScanSummary::default(),
            Some(&gcp_dom_policy),
            &mut attrs_gcp_dom,
        );
        assert_eq!(
            attrs_gcp_dom.get("cloud.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_gcp_dom.get("tenant.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_gcp_dom.get("tenant.provider").map(String::as_str),
            Some("gcp")
        );

        // Positive: GitHub policy verifies both; LLM policies verify tenant only and block inbound overrides.
        let mut gh_policy = TenantHeaderPolicy::default();
        gh_policy
            .insert("sec-github-allowed-enterprise", "acme-ent")
            .unwrap();
        let mut attrs_gh = BTreeMap::new();
        populate_request_policy_attributes(
            &HeaderMap::new(),
            "https://api.github.com/repos/acme-org/app/issues",
            "api.github.com",
            None,
            &SecretScanSummary::default(),
            Some(&gh_policy),
            &mut attrs_gh,
        );
        assert_eq!(
            attrs_gh.get("cloud.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_gh.get("tenant.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_gh.get("tenant.provider").map(String::as_str),
            Some("github")
        );

        let mut llm_policy = TenantHeaderPolicy::default();
        llm_policy
            .insert("openai-organization", "org-corp-openai")
            .unwrap();
        let mut conflicting_llm = HeaderMap::new();
        conflicting_llm.insert(
            "anthropic-allowed-org-ids",
            HeaderValue::from_static("org-other-ant"),
        );
        conflicting_llm.insert(
            "sec-github-allowed-enterprise",
            HeaderValue::from_static("ent-other"),
        );
        conflicting_llm.insert(
            "restrict-access-to-tenants",
            HeaderValue::from_static("evil.onmicrosoft.com"),
        );
        let mut attrs_llm = BTreeMap::new();
        populate_request_policy_attributes(
            &conflicting_llm,
            "https://api.openai.com/v1/responses",
            "api.openai.com",
            None,
            &SecretScanSummary::default(),
            Some(&llm_policy),
            &mut attrs_llm,
        );
        assert_eq!(
            attrs_llm.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_llm.get("tenant.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_llm.get("tenant.provider").map(String::as_str),
            Some("openai")
        );
        assert_eq!(
            attrs_llm.get("tenant.id").map(String::as_str),
            Some("org-corp-openai")
        );
        assert!(!attrs_llm.contains_key("cloud.provider"));
    }

    #[test]
    fn outbound_copy_and_policy_overwrite_strip_unconfigured_and_conflicting_tenant_headers() {
        let mut inbound = HeaderMap::new();
        inbound.insert(
            "sec-restrict-tenant-access-policy",
            HeaderValue::from_static("evil-trv2"),
        );
        inbound.insert(
            "restrict-access-to-tenants",
            HeaderValue::from_static("evil.onmicrosoft.com"),
        );
        inbound.insert(
            "restrict-access-context",
            HeaderValue::from_static("evil-ctx"),
        );
        inbound.insert(
            "x-googapps-allowed-domains",
            HeaderValue::from_static("evil.example"),
        );
        inbound.insert(
            "sec-github-allowed-enterprise",
            HeaderValue::from_static("evil-ent"),
        );
        inbound.insert(
            "x-github-allowed-enterprise",
            HeaderValue::from_static("evil-ent-2"),
        );
        inbound.insert("x-github-org", HeaderValue::from_static("evil-org"));
        inbound.insert(
            "anthropic-allowed-org-ids",
            HeaderValue::from_static("org-ant-evil"),
        );
        inbound.insert(
            "chatgpt-allowed-workspace-id",
            HeaderValue::from_static("ws-evil"),
        );
        inbound.insert(
            "openai-organization",
            HeaderValue::from_static("org-openai-sdk"),
        );
        inbound.insert(
            "x-amz-expected-bucket-owner",
            HeaderValue::from_static("111122223333"),
        );
        inbound.insert("x-custom-app", HeaderValue::from_static("keep-me"));

        // Unconfigured outbound strips pure tenant-restriction headers while preserving operational SDK headers.
        let unconfigured_out = crate::router_http::copy_safe_outbound_headers(&inbound);
        for stripped in unconfigured_stripped_tenant_headers() {
            assert!(
                !unconfigured_out.contains_key(stripped),
                "unconfigured header {stripped} should be stripped"
            );
        }
        assert_eq!(
            unconfigured_out
                .get("x-amz-expected-bucket-owner")
                .and_then(|v| v.to_str().ok()),
            Some("111122223333")
        );
        assert_eq!(
            unconfigured_out
                .get("openai-organization")
                .and_then(|v| v.to_str().ok()),
            Some("org-openai-sdk")
        );
        assert_eq!(
            unconfigured_out
                .get("x-custom-app")
                .and_then(|v| v.to_str().ok()),
            Some("keep-me")
        );

        // Configured policy strips conflicting sibling headers in the same provider group and overwrites.
        let mut policy = TenantHeaderPolicy::default();
        policy
            .insert("sec-github-allowed-enterprise", "corp-ent")
            .unwrap();
        policy
            .insert("chatgpt-allowed-workspace-id", "ws-corp")
            .unwrap();
        policy.insert("x-amz-account-id", "999988887777").unwrap();

        let mut configured_out = crate::router_http::copy_safe_outbound_headers(&inbound);
        policy.apply_overwrite(&mut configured_out).unwrap();
        assert_eq!(
            configured_out
                .get("sec-github-allowed-enterprise")
                .and_then(|v| v.to_str().ok()),
            Some("corp-ent")
        );
        assert!(!configured_out.contains_key("x-github-org"));
        assert!(!configured_out.contains_key("x-github-allowed-enterprise"));
        assert_eq!(
            configured_out
                .get("chatgpt-allowed-workspace-id")
                .and_then(|v| v.to_str().ok()),
            Some("ws-corp")
        );
        assert!(!configured_out.contains_key("openai-organization"));
        assert_eq!(
            configured_out
                .get("x-amz-account-id")
                .and_then(|v| v.to_str().ok()),
            Some("999988887777")
        );
        assert!(!configured_out.contains_key("x-amz-expected-bucket-owner"));
    }

    #[test]
    fn syntactic_sigv4_cannot_spoof_non_aws_verified_provider_or_emit_invalid_account() {
        let bedrock_auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261207/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-account-id, Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sigv4 = parse_sigv4_request(
            "/model/anthropic.claude/converse",
            &[("authorization".into(), bedrock_auth.into())],
        )
        .unwrap()
        .unwrap();
        let mut inbound_aws = HeaderMap::new();
        inbound_aws.insert("x-amz-account-id", HeaderValue::from_static("123456789012"));

        let mut gh_policy = TenantHeaderPolicy::default();
        gh_policy
            .insert("sec-github-allowed-enterprise", "acme-ent")
            .unwrap();
        let mut attrs_gh = BTreeMap::new();
        populate_request_policy_attributes(
            &inbound_aws,
            "https://api.github.com/repos/acme-org/app/issues",
            "api.github.com",
            Some(&sigv4),
            &SecretScanSummary::default(),
            Some(&gh_policy),
            &mut attrs_gh,
        );
        assert_eq!(
            attrs_gh.get("cloud.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_gh.get("tenant.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_gh.get("tenant.provider").map(String::as_str),
            Some("github")
        );
        assert!(!attrs_gh.contains_key("cloud.provider"));
        assert!(!attrs_gh.contains_key("cloud.account"));

        let mut entra_policy = TenantHeaderPolicy::default();
        entra_policy
            .insert("restrict-access-to-tenants", "corp.onmicrosoft.com")
            .unwrap();
        let mut attrs_entra = BTreeMap::new();
        populate_request_policy_attributes(
            &inbound_aws,
            "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "login.microsoftonline.com",
            Some(&sigv4),
            &SecretScanSummary::default(),
            Some(&entra_policy),
            &mut attrs_entra,
        );
        assert_eq!(
            attrs_entra.get("cloud.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_entra.get("cloud.provider").map(String::as_str),
            Some("azure")
        );
        assert!(!attrs_entra.contains_key("cloud.account"));

        let mut gcp_policy = TenantHeaderPolicy::default();
        gcp_policy
            .insert("x-goog-user-project", "prod-proj-1")
            .unwrap();
        let mut attrs_gcp = BTreeMap::new();
        populate_request_policy_attributes(
            &inbound_aws,
            "https://aiplatform.googleapis.com/v1/projects/prod-proj-1",
            "aiplatform.googleapis.com",
            Some(&sigv4),
            &SecretScanSummary::default(),
            Some(&gcp_policy),
            &mut attrs_gcp,
        );
        assert_eq!(
            attrs_gcp.get("cloud.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_gcp.get("tenant.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_gcp.get("cloud.provider").map(String::as_str),
            Some("gcp")
        );
        assert!(!attrs_gcp.contains_key("cloud.account"));

        let mut openai_policy = TenantHeaderPolicy::default();
        openai_policy
            .insert("openai-organization", "org-corp")
            .unwrap();
        let mut attrs_openai = BTreeMap::new();
        populate_request_policy_attributes(
            &inbound_aws,
            "https://api.openai.com/v1/responses",
            "api.openai.com",
            Some(&sigv4),
            &SecretScanSummary::default(),
            Some(&openai_policy),
            &mut attrs_openai,
        );
        assert_eq!(
            attrs_openai.get("tenant.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_openai.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_openai.get("cloud.provider").map(String::as_str),
            Some("aws")
        );

        let mut bad_aws_policy = TenantHeaderPolicy::default();
        bad_aws_policy
            .insert("x-amz-account-id", "not-12-digits")
            .unwrap();
        let mut attrs_bad_aws = BTreeMap::new();
        populate_request_policy_attributes(
            &inbound_aws,
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude/converse",
            "bedrock-runtime.us-east-1.amazonaws.com",
            Some(&sigv4),
            &SecretScanSummary::default(),
            Some(&bad_aws_policy),
            &mut attrs_bad_aws,
        );
        assert_eq!(
            attrs_bad_aws.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_bad_aws.get("tenant.verified").map(String::as_str),
            Some("false")
        );
        assert!(!attrs_bad_aws.contains_key("cloud.account"));
        assert!(!attrs_bad_aws.contains_key("cloud.provider"));
    }

    #[test]
    fn mixed_valid_and_invalid_policy_fails_closed_and_stays_rejected() {
        let mut gcp_then_bad_gh = TenantHeaderPolicy::default();
        gcp_then_bad_gh
            .insert("x-goog-user-project", "prod-proj-1")
            .unwrap();
        gcp_then_bad_gh
            .insert("sec-github-allowed-enterprise", "")
            .unwrap();
        let mut attrs1 = BTreeMap::new();
        populate_request_policy_attributes(
            &HeaderMap::new(),
            "https://aiplatform.googleapis.com/v1/projects/prod-proj-1",
            "aiplatform.googleapis.com",
            None,
            &SecretScanSummary::default(),
            Some(&gcp_then_bad_gh),
            &mut attrs1,
        );
        assert_eq!(
            attrs1.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs1.get("tenant.verified").map(String::as_str),
            Some("false")
        );

        let mut entra_then_bad_openai = TenantHeaderPolicy::default();
        entra_then_bad_openai
            .insert("restrict-access-to-tenants", "corp.onmicrosoft.com")
            .unwrap();
        entra_then_bad_openai
            .insert("openai-organization", "")
            .unwrap();
        let mut attrs2 = BTreeMap::new();
        populate_request_policy_attributes(
            &HeaderMap::new(),
            "https://api.openai.com/v1/responses",
            "api.openai.com",
            None,
            &SecretScanSummary::default(),
            Some(&entra_then_bad_openai),
            &mut attrs2,
        );
        assert_eq!(
            attrs2.get("tenant.verified").map(String::as_str),
            Some("false")
        );

        let mut bad_gcp_then_entra = TenantHeaderPolicy::default();
        bad_gcp_then_entra
            .insert("x-goog-user-project", "BAD!")
            .unwrap();
        bad_gcp_then_entra
            .insert("restrict-access-to-tenants", "corp.onmicrosoft.com")
            .unwrap();
        let mut attrs3 = BTreeMap::new();
        populate_request_policy_attributes(
            &HeaderMap::new(),
            "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "login.microsoftonline.com",
            None,
            &SecretScanSummary::default(),
            Some(&bad_gcp_then_entra),
            &mut attrs3,
        );
        assert_eq!(
            attrs3.get("cloud.verified").map(String::as_str),
            Some("false")
        );

        let mut bad_entra_then_openai = TenantHeaderPolicy::default();
        bad_entra_then_openai
            .insert("restrict-access-to-tenants", "")
            .unwrap();
        bad_entra_then_openai
            .insert("openai-organization", "org-corp")
            .unwrap();
        let mut attrs4 = BTreeMap::new();
        populate_request_policy_attributes(
            &HeaderMap::new(),
            "https://api.openai.com/v1/responses",
            "api.openai.com",
            None,
            &SecretScanSummary::default(),
            Some(&bad_entra_then_openai),
            &mut attrs4,
        );
        assert_eq!(
            attrs4.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs4.get("tenant.verified").map(String::as_str),
            Some("false")
        );

        let mut mixed_same_group_aws = TenantHeaderPolicy::default();
        mixed_same_group_aws
            .insert("x-amz-account-id", "123456789012")
            .unwrap();
        mixed_same_group_aws
            .insert("x-amz-expected-bucket-owner", "invalid")
            .unwrap();
        let mut attrs5 = BTreeMap::new();
        populate_request_policy_attributes(
            &HeaderMap::new(),
            "https://s3.us-east-1.amazonaws.com/bucket",
            "s3.us-east-1.amazonaws.com",
            None,
            &SecretScanSummary::default(),
            Some(&mixed_same_group_aws),
            &mut attrs5,
        );
        assert_eq!(
            attrs5.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert!(!attrs5.contains_key("cloud.account"));

        let mut aws_then_bad_gcp = TenantHeaderPolicy::default();
        aws_then_bad_gcp
            .insert("x-amz-account-id", "123456789012")
            .unwrap();
        aws_then_bad_gcp
            .insert("x-goog-user-project", "BAD!")
            .unwrap();
        let mut attrs6 = BTreeMap::new();
        populate_request_policy_attributes(
            &HeaderMap::new(),
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude/converse",
            "bedrock-runtime.us-east-1.amazonaws.com",
            None,
            &SecretScanSummary::default(),
            Some(&aws_then_bad_gcp),
            &mut attrs6,
        );
        assert_eq!(
            attrs6.get("cloud.verified").map(String::as_str),
            Some("false")
        );
    }

    #[test]
    fn ambiguous_inbound_sibling_headers_are_skipped() {
        let mut gh_conflict = HeaderMap::new();
        gh_conflict.insert(
            "sec-github-allowed-enterprise",
            HeaderValue::from_static("ent-a"),
        );
        gh_conflict.insert("x-github-org", HeaderValue::from_static("org-b"));
        let mut attrs_gh = BTreeMap::new();
        populate_request_policy_attributes(
            &gh_conflict,
            "https://api.github.com/repos/acme/app/issues",
            "api.github.com",
            None,
            &SecretScanSummary::default(),
            None,
            &mut attrs_gh,
        );
        assert_eq!(
            attrs_gh.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_gh.get("tenant.verified").map(String::as_str),
            Some("false")
        );
        assert!(!attrs_gh.contains_key("tenant.id"));
        assert!(!attrs_gh.contains_key("tenant.provider"));

        let auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261207/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sigv4 = parse_sigv4_request("/bucket", &[("authorization".into(), auth.into())])
            .unwrap()
            .unwrap();
        let mut aws_conflict = HeaderMap::new();
        aws_conflict.insert("x-amz-account-id", HeaderValue::from_static("111111111111"));
        aws_conflict.insert(
            "x-amz-expected-bucket-owner",
            HeaderValue::from_static("222222222222"),
        );
        let mut attrs_aws = BTreeMap::new();
        populate_request_policy_attributes(
            &aws_conflict,
            "https://s3.us-east-1.amazonaws.com/bucket",
            "s3.us-east-1.amazonaws.com",
            Some(&sigv4),
            &SecretScanSummary::default(),
            None,
            &mut attrs_aws,
        );
        assert_eq!(
            attrs_aws.get("cloud.provider").map(String::as_str),
            Some("aws")
        );
        assert_eq!(
            attrs_aws.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert!(!attrs_aws.contains_key("cloud.account"));

        let mut openai_conflict = HeaderMap::new();
        openai_conflict.insert(
            "chatgpt-allowed-workspace-id",
            HeaderValue::from_static("ws-a"),
        );
        openai_conflict.insert("openai-organization", HeaderValue::from_static("org-b"));
        let mut attrs_openai = BTreeMap::new();
        populate_request_policy_attributes(
            &openai_conflict,
            "https://api.openai.com/v1/responses",
            "api.openai.com",
            None,
            &SecretScanSummary::default(),
            None,
            &mut attrs_openai,
        );
        assert!(!attrs_openai.contains_key("tenant.id"));
        assert!(!attrs_openai.contains_key("tenant.provider"));

        let mut entra_conflict = HeaderMap::new();
        entra_conflict.insert(
            "sec-restrict-tenant-access-policy",
            HeaderValue::from_static("trv2-a"),
        );
        entra_conflict.insert(
            "restrict-access-to-tenants",
            HeaderValue::from_static("corp-b"),
        );
        let mut attrs_entra = BTreeMap::new();
        populate_request_policy_attributes(
            &entra_conflict,
            "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "login.microsoftonline.com",
            None,
            &SecretScanSummary::default(),
            None,
            &mut attrs_entra,
        );
        assert!(!attrs_entra.contains_key("tenant.id"));
        assert!(!attrs_entra.contains_key("cloud.provider"));

        let mut gh_same = HeaderMap::new();
        gh_same.insert(
            "sec-github-allowed-enterprise",
            HeaderValue::from_static("acme"),
        );
        gh_same.insert("x-github-org", HeaderValue::from_static("acme"));
        let mut attrs_gh_same = BTreeMap::new();
        populate_request_policy_attributes(
            &gh_same,
            "https://api.github.com/repos/acme/app/issues",
            "api.github.com",
            None,
            &SecretScanSummary::default(),
            None,
            &mut attrs_gh_same,
        );
        assert_eq!(
            attrs_gh_same.get("tenant.id").map(String::as_str),
            Some("acme")
        );
        assert_eq!(
            attrs_gh_same.get("tenant.verified").map(String::as_str),
            Some("false")
        );

        let mut gcp_dup_same = HeaderMap::new();
        gcp_dup_same.append("x-goog-user-project", HeaderValue::from_static("proj-a"));
        gcp_dup_same.append("x-goog-user-project", HeaderValue::from_static("proj-a"));
        let mut attrs_gcp_dup = BTreeMap::new();
        populate_request_policy_attributes(
            &gcp_dup_same,
            "https://storage.googleapis.com/bucket",
            "storage.googleapis.com",
            None,
            &SecretScanSummary::default(),
            None,
            &mut attrs_gcp_dup,
        );
        assert!(!attrs_gcp_dup.contains_key("cloud.project"));
    }
}
