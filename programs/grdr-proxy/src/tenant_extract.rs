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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderOrigin {
    ConfiguredPolicy,
    InboundHeader,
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

    let mut cloud_verified = false;
    let mut tenant_verified = false;

    if let Some(meta) = sigv4 {
        attributes.insert(ATTR_CLOUD_PROVIDER.into(), "aws".into());
        cloud_verified = true;
        if let Some((acct, valid)) = extract_aws_account(headers, meta, configured_tenant) {
            attributes.insert(ATTR_CLOUD_ACCOUNT.into(), acct);
            cloud_verified = valid;
        } else if !meta.access_key_id.is_empty() {
            attributes.insert(
                ATTR_CLOUD_ACCOUNT.into(),
                clip_attr(&meta.access_key_id, MAX_EXTRACT_VALUE_CHARS),
            );
        }
        if meta.service.eq_ignore_ascii_case("bedrock")
            || meta.service.eq_ignore_ascii_case("bedrock-runtime")
        {
            tenant_verified = cloud_verified;
        }
    } else if let Some((acct, HeaderOrigin::ConfiguredPolicy)) = find_first_effective_header(
        &[
            "x-amz-account-id",
            "x-amz-expected-bucket-owner",
            "x-amz-source-account",
        ],
        headers,
        configured_tenant,
    ) && is_valid_aws_account_id(&acct)
    {
        attributes.insert(ATTR_CLOUD_PROVIDER.into(), "aws".into());
        attributes.insert(ATTR_CLOUD_ACCOUNT.into(), acct);
        cloud_verified = true;
    }

    let entra_headers = [
        "sec-restrict-tenant-access-policy",
        "restrict-access-to-tenants",
        "restrict-access-context",
    ];
    if let Some((entra_val, origin)) =
        find_first_effective_header(&entra_headers, headers, configured_tenant)
        && is_valid_token_list(&entra_val)
    {
        attributes.insert(ATTR_CLOUD_PROVIDER.into(), "azure".into());
        attributes.insert(ATTR_TENANT_PROVIDER.into(), "entra".into());
        attributes.insert(
            ATTR_TENANT_ID.into(),
            clip_attr(&entra_val, MAX_EXTRACT_VALUE_CHARS),
        );
        if origin == HeaderOrigin::ConfiguredPolicy
            || !has_duplicate_inbound(headers, &entra_headers)
        {
            cloud_verified = true;
            tenant_verified = true;
        }
    }

    if let Some((project, origin)) =
        find_first_effective_header(&["x-goog-user-project"], headers, configured_tenant)
        && is_valid_gcp_project(&project)
        && (origin == HeaderOrigin::ConfiguredPolicy
            || !has_duplicate_inbound(headers, &["x-goog-user-project"]))
    {
        attributes
            .entry(ATTR_CLOUD_PROVIDER.into())
            .or_insert_with(|| "gcp".into());
        attributes.insert(
            ATTR_CLOUD_PROJECT.into(),
            clip_attr(&project, MAX_EXTRACT_VALUE_CHARS),
        );
        cloud_verified = true;
    }

    if let Some((domains, origin)) =
        find_first_effective_header(&["x-googapps-allowed-domains"], headers, configured_tenant)
        && is_valid_token_list(&domains)
        && (origin == HeaderOrigin::ConfiguredPolicy
            || !has_duplicate_inbound(headers, &["x-googapps-allowed-domains"]))
    {
        attributes
            .entry(ATTR_CLOUD_PROVIDER.into())
            .or_insert_with(|| "gcp".into());
        attributes.insert(ATTR_TENANT_PROVIDER.into(), "gcp".into());
        attributes.insert(
            ATTR_TENANT_ID.into(),
            clip_attr(&domains, MAX_EXTRACT_VALUE_CHARS),
        );
        cloud_verified = true;
        tenant_verified = true;
    }

    if let Some(owner) = extract_github_owner(target_url, route_host) {
        attributes.insert(
            ATTR_GITHUB_OWNER.into(),
            clip_attr(&owner, MAX_EXTRACT_VALUE_CHARS),
        );
    }

    let gh_headers = [
        "sec-github-allowed-enterprise",
        "x-github-allowed-enterprise",
        "x-github-org",
    ];
    if let Some((gh_ent, origin)) =
        find_first_effective_header(&gh_headers, headers, configured_tenant)
        && is_valid_token_list(&gh_ent)
        && (origin == HeaderOrigin::ConfiguredPolicy
            || !has_duplicate_inbound(headers, &gh_headers))
    {
        attributes.insert(ATTR_TENANT_PROVIDER.into(), "github".into());
        attributes.insert(
            ATTR_TENANT_ID.into(),
            clip_attr(&gh_ent, MAX_EXTRACT_VALUE_CHARS),
        );
        tenant_verified = true;
        cloud_verified = true;
    }

    for (hdr, provider_name) in [
        ("anthropic-allowed-org-ids", "anthropic"),
        ("chatgpt-allowed-workspace-id", "openai"),
        ("openai-organization", "openai"),
    ] {
        if let Some((val, origin)) = find_first_effective_header(&[hdr], headers, configured_tenant)
            && is_valid_token_list(&val)
            && (origin == HeaderOrigin::ConfiguredPolicy || !has_duplicate_inbound(headers, &[hdr]))
        {
            attributes
                .entry(ATTR_TENANT_PROVIDER.into())
                .or_insert_with(|| provider_name.into());
            attributes
                .entry(ATTR_TENANT_ID.into())
                .or_insert_with(|| clip_attr(&val, MAX_EXTRACT_VALUE_CHARS));
            tenant_verified = true;
        }
    }

    if configured_tenant.is_some_and(|c| !c.headers.is_empty()) && !tenant_verified {
        tenant_verified = true;
    }

    attributes.insert(
        ATTR_CLOUD_VERIFIED.into(),
        if cloud_verified { "true" } else { "false" }.into(),
    );
    attributes.insert(
        ATTR_TENANT_VERIFIED.into(),
        if tenant_verified { "true" } else { "false" }.into(),
    );
}

fn find_first_effective_header(
    names: &[&str],
    inbound: &HeaderMap,
    configured: Option<&TenantHeaderPolicy>,
) -> Option<(String, HeaderOrigin)> {
    for &name in names {
        if let Some(cfg) = configured
            && let Some(val) = cfg.headers.get(name)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some((trimmed.to_owned(), HeaderOrigin::ConfiguredPolicy));
            }
        }
        let values: Vec<&str> = inbound
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if let [single] = values.as_slice() {
            return Some(((*single).to_owned(), HeaderOrigin::InboundHeader));
        }
    }
    None
}

fn has_duplicate_inbound(inbound: &HeaderMap, names: &[&str]) -> bool {
    names
        .iter()
        .any(|name| inbound.get_all(*name).iter().count() > 1)
}

fn extract_aws_account(
    inbound: &HeaderMap,
    sigv4: &SigV4Metadata,
    configured: Option<&TenantHeaderPolicy>,
) -> Option<(String, bool)> {
    for name in [
        "x-amz-account-id",
        "x-amz-expected-bucket-owner",
        "x-amz-source-account",
    ] {
        if let Some((val, origin)) = find_first_effective_header(&[name], inbound, configured) {
            if !is_valid_aws_account_id(&val) {
                return Some((val, false));
            }
            let signed_or_cfg = origin == HeaderOrigin::ConfiguredPolicy
                || sigv4
                    .signed_headers
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(name));
            return Some((val, signed_or_cfg));
        }
    }
    None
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
    fn populates_cloud_and_tenant_verified_and_rejects_unsigned_or_duplicate_headers() {
        let auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261207/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-account-id, Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sigv4 = parse_sigv4_request(
            "/model/anthropic.claude/converse",
            &[("authorization".into(), auth.into())],
        )
        .unwrap()
        .unwrap();

        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-amz-account-id", HeaderValue::from_static("123456789012"));
        let mut attrs = BTreeMap::new();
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
            &mut attrs,
        );
        assert_eq!(
            attrs.get("content.secret").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs.get("cloud.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs.get("tenant.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(attrs.get("cloud.provider").map(String::as_str), Some("aws"));
        assert_eq!(
            attrs.get("cloud.account").map(String::as_str),
            Some("123456789012")
        );

        // Negative: unsigned x-amz-account-id without SigV4 signing or policy config must NOT verify.
        let mut unsigned_sigv4_hdrs = HeaderMap::new();
        unsigned_sigv4_hdrs.insert("x-amz-account-id", HeaderValue::from_static("123456789012"));
        let host_only_auth = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261207/us-east-1/bedrock/aws4_request, SignedHeaders=host, Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let unsigned_sigv4 = parse_sigv4_request(
            "/model/anthropic.claude/converse",
            &[("authorization".into(), host_only_auth.into())],
        )
        .unwrap()
        .unwrap();
        let mut attrs_unsigned = BTreeMap::new();
        populate_request_policy_attributes(
            &unsigned_sigv4_hdrs,
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude/converse",
            "bedrock-runtime.us-east-1.amazonaws.com",
            Some(&unsigned_sigv4),
            &SecretScanSummary::default(),
            None,
            &mut attrs_unsigned,
        );
        assert_eq!(
            attrs_unsigned.get("cloud.verified").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            attrs_unsigned.get("tenant.verified").map(String::as_str),
            Some("false")
        );

        // Positive: GCP project + Entra tenant + GitHub org/enterprise; negative on duplicate GCP header.
        let mut saas_hdrs = HeaderMap::new();
        saas_hdrs.insert(
            "restrict-access-to-tenants",
            HeaderValue::from_static("contoso.onmicrosoft.com"),
        );
        saas_hdrs.insert(
            "sec-github-allowed-enterprise",
            HeaderValue::from_static("acme-ent"),
        );
        saas_hdrs.append(
            "x-goog-user-project",
            HeaderValue::from_static("prod-proj-1"),
        );
        let mut attrs_saas = BTreeMap::new();
        populate_request_policy_attributes(
            &saas_hdrs,
            "https://api.github.com/repos/acme-org/app/issues",
            "api.github.com",
            None,
            &SecretScanSummary::default(),
            None,
            &mut attrs_saas,
        );
        assert_eq!(
            attrs_saas.get("cloud.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_saas.get("tenant.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            attrs_saas.get("github.owner").map(String::as_str),
            Some("acme-org")
        );
        assert_eq!(
            attrs_saas.get("cloud.project").map(String::as_str),
            Some("prod-proj-1")
        );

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
    }
}
