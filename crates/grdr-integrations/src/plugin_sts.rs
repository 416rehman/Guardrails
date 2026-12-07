// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AWS STS `AssumeRole` SigV4 session exchange over `grdr-egress`.

use std::collections::BTreeMap;

use grdr_crypto::{encode_lower_hex, hmac_sha256, sha256_hex};
use grdr_egress::{EgressPolicy, HttpRequest, send};
use jiff::Timestamp;
use url::{Url, form_urlencoded};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::IntegrationError;
use crate::plugin_creds::{MintedShortLivedCredential, PluginCredentialKind};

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
    let parsed_url = Url::parse(sts_endpoint)
        .map_err(|e| IntegrationError::PluginCredentialExchange(format!("invalid STS URL: {e}")))?;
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
        &host_header,
        region,
        body.as_bytes(),
        &amz_date,
        access_key_id,
        secret_access_key,
    )?;
    let req = HttpRequest {
        method: "POST".to_owned(),
        url: sts_endpoint.to_owned(),
        content_type: "application/x-www-form-urlencoded; charset=utf-8".to_owned(),
        headers,
        body: body.into_bytes(),
    };
    let resp = send(&req, egress).await?;
    if !(200..300).contains(&resp.http_status) {
        return Err(IntegrationError::PluginCredentialExchange(format!(
            "AWS STS endpoint returned HTTP {}",
            resp.http_status
        )));
    }
    let xml = Zeroizing::new(
        String::from_utf8(resp.body)
            .map_err(|_| IntegrationError::PluginCredentialExchange("STS XML not UTF-8".into()))?,
    );
    let akid = extract_xml_tag(&xml, "AccessKeyId")?;
    let skey = Zeroizing::new(extract_xml_tag(&xml, "SecretAccessKey")?);
    let stoken = Zeroizing::new(extract_xml_tag(&xml, "SessionToken")?);
    let host_cap = now
        .checked_add(jiff::Span::new().seconds(capped_ttl.max(1)))
        .map_err(|e| {
            IntegrationError::PluginCredentialExchange(format!("timestamp overflow: {e}"))
        })?;
    let sts_exp = extract_xml_tag(&xml, "Expiration")
        .ok()
        .and_then(|s| s.parse::<Timestamp>().ok())
        .filter(|ts| *ts > now)
        .unwrap_or(host_cap);
    let expires_at = sts_exp.min(host_cap);

    Ok(MintedShortLivedCredential {
        credential_id: format!("sts-{}", Uuid::now_v7().simple()),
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

fn sign_sts_post(
    canonical_uri: &str,
    host_header: &str,
    region: &str,
    payload: &[u8],
    amz_date: &str,
    access_key_id: &str,
    secret_access_key: &str,
) -> Result<BTreeMap<String, String>, IntegrationError> {
    if has_ctrl(canonical_uri)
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
    let canonical_request =
        format!("POST\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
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

fn extract_xml_tag(xml: &str, tag: &str) -> Result<String, IntegrationError> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let (_, rest) = xml.split_once(&open).ok_or_else(|| {
        IntegrationError::PluginCredentialExchange(format!("STS XML missing <{tag}>"))
    })?;
    let (inner, _) = rest.split_once(&close).ok_or_else(|| {
        IntegrationError::PluginCredentialExchange(format!("STS XML missing </{tag}>"))
    })?;
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Err(IntegrationError::PluginCredentialExchange(format!(
            "STS XML empty <{tag}>"
        )));
    }
    Ok(trimmed.to_owned())
}

fn has_ctrl(value: &str) -> bool {
    value.chars().any(char::is_control)
}
