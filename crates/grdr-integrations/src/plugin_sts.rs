// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AWS STS `AssumeRole` SigV4 session exchange over `grdr-egress`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use grdr_crypto::{encode_lower_hex, hmac_sha256, sha256_hex};
use grdr_egress::{EgressPolicy, HttpRequest, send};
use jiff::Timestamp;
use url::{Url, form_urlencoded};
use zeroize::{Zeroize, Zeroizing};

use crate::IntegrationError;
use crate::plugin_creds::{
    MintedShortLivedCredential, PluginCredentialKind, mint_credential_id,
    validate_exchange_endpoint_url,
};

const AMZ_DATE_FORMAT: &str = "%Y%m%dT%H%M%SZ";
const AMZ_DATE_LEN: usize = 16;
const AMZ_DATE_STAMP_LEN: usize = 8;
const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
const STS_SERVICE: &str = "sts";
const STS_API_VERSION: &str = "2011-06-15";
// AWS STS AssumeRole API protocol limits: DurationSeconds must fall within 15m..12h.
const AWS_STS_MIN_DURATION_SECS: i64 = 900;
const AWS_STS_MAX_DURATION_SECS: i64 = 43_200;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn exchange_aws_sts_session(
    sts_endpoint: &str,
    region: &str,
    role_arn: &str,
    role_session_name: &str,
    external_id: Option<&str>,
    access_key_id: &str,
    secret_access_key: &str,
    egress: &EgressPolicy,
    max_message_bytes: usize,
    capped_ttl: i64,
    now: Timestamp,
) -> Result<MintedShortLivedCredential, IntegrationError> {
    if region.trim().is_empty()
        || role_arn.trim().is_empty()
        || role_session_name.trim().is_empty()
        || access_key_id.trim().is_empty()
        || secret_access_key.trim().is_empty()
    {
        return Err(IntegrationError::PluginCredentialExchange(
            "AWS STS root credentials, region, role_arn, and role_session_name must be non-empty"
                .into(),
        ));
    }
    let parsed_url = validate_exchange_endpoint_url(sts_endpoint, egress)?;
    let host_header = match parsed_url.port() {
        Some(port) => format!("{}:{port}", parsed_url.host_str().unwrap_or_default()),
        None => parsed_url.host_str().unwrap_or_default().to_owned(),
    };
    if host_header.is_empty() {
        return Err(IntegrationError::PluginCredentialExchange(
            "AWS STS endpoint missing host".into(),
        ));
    }
    let canonical_uri = if parsed_url.path().is_empty() {
        "/"
    } else {
        parsed_url.path()
    };
    let canonical_query = canonical_query_string(&parsed_url);
    let duration_secs = capped_ttl.clamp(AWS_STS_MIN_DURATION_SECS, AWS_STS_MAX_DURATION_SECS);
    let body = {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("Action", "AssumeRole");
        form.append_pair("DurationSeconds", &duration_secs.to_string());
        form.append_pair("RoleArn", role_arn);
        form.append_pair("RoleSessionName", role_session_name);
        if let Some(ext) = external_id.map(str::trim).filter(|s| !s.is_empty()) {
            form.append_pair("ExternalId", ext);
        }
        form.append_pair("Version", STS_API_VERSION);
        form.finish()
    };

    let amz_date = now.strftime(AMZ_DATE_FORMAT).to_string();
    let headers = sign_sts_post(
        canonical_uri,
        &canonical_query,
        &host_header,
        region,
        body.as_bytes(),
        &amz_date,
        access_key_id,
        secret_access_key,
    )?;
    let req = HttpRequest {
        method: "POST".to_owned(),
        url: parsed_url.as_str().to_owned(),
        content_type: "application/x-www-form-urlencoded; charset=utf-8".to_owned(),
        headers,
        body: body.into_bytes(),
    };
    let bounded_egress = egress
        .clone()
        .with_max_response_bytes_cap(max_message_bytes);
    let resp = send(&req, &bounded_egress).await?;
    if resp.body.len() > max_message_bytes {
        return Err(IntegrationError::PluginCredentialExchange(format!(
            "AWS STS response exceeds {max_message_bytes} byte limit"
        )));
    }
    if !(200..300).contains(&resp.http_status) {
        return Err(crate::classify_token_http_error("AWS STS endpoint", &resp));
    }
    let xml = Zeroizing::new(
        String::from_utf8(resp.body)
            .map_err(|_| IntegrationError::PluginCredentialExchange("STS XML not UTF-8".into()))?,
    );
    parse_sts_credentials_xml(&xml, capped_ttl, now, region, role_session_name)
}

pub(crate) fn parse_sts_credentials_xml(
    xml: &str,
    capped_ttl: i64,
    now: Timestamp,
    region: &str,
    role_session_name: &str,
) -> Result<MintedShortLivedCredential, IntegrationError> {
    let xml = strip_optional_xml_prolog(xml)?;
    if xml.contains("<!") || xml.contains("<?") {
        return Err(IntegrationError::PluginCredentialExchange(
            "STS XML contains forbidden declaration, entity, CDATA, comment, or processing instruction"
                .into(),
        ));
    }
    if xml.contains("<ErrorResponse") || xml.contains("<Error>") || xml.contains("<Error ") {
        return Err(IntegrationError::PluginCredentialExchange(
            "STS endpoint returned XML ErrorResponse".into(),
        ));
    }
    let result_block = extract_unique_element(xml, "AssumeRoleResult", true)?;
    let creds_block = extract_unique_element(result_block, "Credentials", true)?;
    let akid = extract_unique_element(creds_block, "AccessKeyId", false)?.to_owned();
    let skey =
        Zeroizing::new(extract_unique_element(creds_block, "SecretAccessKey", false)?.to_owned());
    let stoken =
        Zeroizing::new(extract_unique_element(creds_block, "SessionToken", false)?.to_owned());
    let exp_raw = extract_unique_element(creds_block, "Expiration", false)?;
    let parsed_exp = exp_raw.parse::<Timestamp>().map_err(|_| {
        IntegrationError::PluginCredentialExchange(
            "STS XML <Expiration> is not a valid timestamp".into(),
        )
    })?;
    if parsed_exp <= now {
        return Err(IntegrationError::PluginCredentialExchange(
            "STS XML <Expiration> is already expired".into(),
        ));
    }
    let host_cap = now
        .checked_add(jiff::Span::new().seconds(capped_ttl.max(1)))
        .map_err(|e| {
            IntegrationError::PluginCredentialExchange(format!("timestamp overflow: {e}"))
        })?;
    let expires_at = parsed_exp.min(host_cap);

    Ok(MintedShortLivedCredential {
        credential_id: mint_credential_id("sts-", now)?,
        kind: PluginCredentialKind::AwsStsSession,
        bearer_token: String::new(),
        access_key_id: Some(akid),
        secret_access_key: Some(skey.as_str().to_owned()),
        session_token: Some(stoken.as_str().to_owned()),
        expires_at,
        metadata: BTreeMap::from([
            ("aws_region".to_owned(), region.to_owned()),
            ("role_session_name".to_owned(), role_session_name.to_owned()),
        ]),
    })
}

pub(crate) fn canonical_query_string(url: &Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (sigv4_encode(&k), sigv4_encode(&v)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn sigv4_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn sign_sts_post(
    canonical_uri: &str,
    canonical_query: &str,
    host_header: &str,
    region: &str,
    payload: &[u8],
    amz_date: &str,
    access_key_id: &str,
    secret_access_key: &str,
) -> Result<BTreeMap<String, String>, IntegrationError> {
    if has_ctrl(canonical_uri)
        || has_ctrl(canonical_query)
        || has_ctrl(host_header)
        || has_ctrl(region)
        || has_ctrl(access_key_id)
        || amz_date.len() != AMZ_DATE_LEN
    {
        return Err(IntegrationError::PluginCredentialExchange(
            "AWS STS signing fields contain invalid characters".into(),
        ));
    }
    let content_type = "application/x-www-form-urlencoded; charset=utf-8";
    let payload_hash = sha256_hex(payload);
    let canonical_headers = format!(
        "content-type:{content_type}\nhost:{host_header}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "POST\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let date_stamp: String = amz_date.chars().take(AMZ_DATE_STAMP_LEN).collect();
    let scope = format!("{date_stamp}/{region}/{STS_SERVICE}/aws4_request");
    let string_to_sign = format!(
        "{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let mut k_secret = format!("AWS4{secret_access_key}");
    let mut k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let mut k_region = hmac_sha256(&k_date, region.as_bytes());
    let mut k_service = hmac_sha256(&k_region, STS_SERVICE.as_bytes());
    let mut k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = encode_lower_hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    k_secret.zeroize();
    k_date.zeroize();
    k_region.zeroize();
    k_service.zeroize();
    k_signing.zeroize();

    let auth = format!(
        "{SIGV4_ALGORITHM} Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    Ok(BTreeMap::from([
        ("content-type".to_owned(), content_type.to_owned()),
        ("x-amz-date".to_owned(), amz_date.to_owned()),
        ("x-amz-content-sha256".to_owned(), payload_hash),
        ("authorization".to_owned(), auth),
    ]))
}

fn extract_unique_element<'a>(
    xml: &'a str,
    tag: &str,
    allow_nested: bool,
) -> Result<&'a str, IntegrationError> {
    let open_prefix = format!("<{tag}");
    let mut search_from = 0;
    while let Some(rel) = xml.get(search_from..).and_then(|s| s.find(&open_prefix)) {
        let pos = search_from.saturating_add(rel);
        let next = xml
            .get(pos.saturating_add(open_prefix.len())..)
            .and_then(|s| s.chars().next());
        if matches!(next, Some(c) if c.is_ascii_whitespace() || c == '/') {
            return Err(IntegrationError::PluginCredentialExchange(format!(
                "STS XML <{tag}> contains unexpected attributes or self-closing syntax"
            )));
        }
        search_from = pos.saturating_add(open_prefix.len());
    }
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let first = xml.find(&open).ok_or_else(|| {
        IntegrationError::PluginCredentialExchange(format!("STS XML missing <{tag}>"))
    })?;
    let body_start = first.saturating_add(open.len());
    let rest = xml.get(body_start..).unwrap_or("");
    let close_rel = rest.find(&close).ok_or_else(|| {
        IntegrationError::PluginCredentialExchange(format!("STS XML missing </{tag}>"))
    })?;
    let after_close = rest
        .get(close_rel.saturating_add(close.len())..)
        .unwrap_or("");
    if after_close.contains(&open) {
        return Err(IntegrationError::PluginCredentialExchange(format!(
            "STS XML contains duplicate <{tag}> element"
        )));
    }
    let inner = rest.get(..close_rel).unwrap_or("").trim();
    if inner.is_empty() {
        return Err(IntegrationError::PluginCredentialExchange(format!(
            "STS XML empty <{tag}>"
        )));
    }
    if !allow_nested && (inner.contains('<') || inner.contains('>')) {
        return Err(IntegrationError::PluginCredentialExchange(format!(
            "STS XML <{tag}> must be plain text"
        )));
    }
    Ok(inner)
}

fn strip_optional_xml_prolog(xml: &str) -> Result<&str, IntegrationError> {
    let trimmed = xml.trim_start();
    let Some(rest) = trimmed.strip_prefix("<?xml") else {
        return Ok(xml);
    };
    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return Err(IntegrationError::PluginCredentialExchange(
            "STS XML contains invalid processing instruction".into(),
        ));
    }
    let Some(close_rel) = rest.find("?>") else {
        return Err(IntegrationError::PluginCredentialExchange(
            "STS XML declaration is missing closing ?>".into(),
        ));
    };
    let attrs = rest.get(..close_rel).unwrap_or("");
    if attrs.contains('<')
        || (!attrs.contains("version=\"1.0\"") && !attrs.contains("version='1.0'"))
    {
        return Err(IntegrationError::PluginCredentialExchange(
            "STS XML declaration must specify version 1.0 without nested markup".into(),
        ));
    }
    Ok(rest.get(close_rel.saturating_add(2)..).unwrap_or(""))
}

fn has_ctrl(value: &str) -> bool {
    value.chars().any(char::is_control)
}
