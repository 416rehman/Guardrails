// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{SigningKeypair, constant_time_eq, hmac_sha256, sha256_hex, verify_ed25519_raw};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::ExportError;

pub const DEFAULT_WEBHOOK_TOLERANCE_SECS: i64 = 300;
const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookSigningScheme {
    V1aEd25519,
    V1HmacSha256,
}

#[derive(Clone, Copy)]
pub enum WebhookSigningKey<'a> {
    Ed25519(&'a SigningKeypair),
    HmacSha256(&'a [u8]),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandardWebhookHeaders {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub webhook_signature: String,
    pub scheme: WebhookSigningScheme,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AwsSigV4Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub region: String,
    pub service: String,
}

impl StandardWebhookHeaders {
    #[must_use]
    pub fn into_http_headers(self) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("webhook-id".to_owned(), self.webhook_id),
            (
                "webhook-timestamp".to_owned(),
                self.webhook_timestamp.to_string(),
            ),
            ("webhook-signature".to_owned(), self.webhook_signature),
        ])
    }
}

impl std::fmt::Debug for AwsSigV4Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsSigV4Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .field("region", &self.region)
            .field("service", &self.service)
            .finish()
    }
}

impl Zeroize for AwsSigV4Credentials {
    fn zeroize(&mut self) {
        self.access_key_id.zeroize();
        self.secret_access_key.zeroize();
        if let Some(ref mut tok) = self.session_token {
            tok.zeroize();
        }
    }
}

impl Drop for AwsSigV4Credentials {
    fn drop(&mut self) {
        self.zeroize();
    }
}

pub fn sign_standard_webhook_ed25519(
    webhook_id: &str,
    timestamp_secs: i64,
    body: &str,
    keypair: &SigningKeypair,
) -> Result<StandardWebhookHeaders, ExportError> {
    sign_standard_webhook(
        webhook_id,
        timestamp_secs,
        body.as_bytes(),
        &[WebhookSigningKey::Ed25519(keypair)],
    )
}

pub fn sign_standard_webhook_hmac(
    webhook_id: &str,
    timestamp_secs: i64,
    body: &str,
    secret_key: &[u8],
) -> Result<StandardWebhookHeaders, ExportError> {
    sign_standard_webhook(
        webhook_id,
        timestamp_secs,
        body.as_bytes(),
        &[WebhookSigningKey::HmacSha256(secret_key)],
    )
}

pub fn sign_standard_webhook(
    webhook_id: &str,
    timestamp_secs: i64,
    body: &[u8],
    keys: &[WebhookSigningKey<'_>],
) -> Result<StandardWebhookHeaders, ExportError> {
    let Some(primary) = keys.first() else {
        return Err(ExportError::SigningFailed(
            "a webhook signing key is required".to_owned(),
        ));
    };
    let scheme = match primary {
        WebhookSigningKey::Ed25519(_) => WebhookSigningScheme::V1aEd25519,
        WebhookSigningKey::HmacSha256(_) => WebhookSigningScheme::V1HmacSha256,
    };
    let mut signed_content = format!("{webhook_id}.{timestamp_secs}.").into_bytes();
    signed_content.extend_from_slice(body);
    let signatures = keys
        .iter()
        .map(|key| match key {
            WebhookSigningKey::Ed25519(keypair) => {
                let signature = keypair.sign_ed25519_raw(&signed_content);
                Ok(format!("v1a,{}", STANDARD.encode(signature)))
            }
            WebhookSigningKey::HmacSha256(secret) if !secret.is_empty() => {
                let signature = hmac_sha256(secret, &signed_content);
                Ok(format!("v1,{}", STANDARD.encode(signature)))
            }
            WebhookSigningKey::HmacSha256(_) => Err(ExportError::SigningFailed(
                "webhook HMAC signing secret must not be empty".to_owned(),
            )),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(StandardWebhookHeaders {
        webhook_id: webhook_id.to_owned(),
        webhook_timestamp: timestamp_secs,
        webhook_signature: signatures.join(" "),
        scheme,
    })
}

pub fn verify_standard_webhook_hmac(
    webhook_id: &str,
    timestamp_secs: i64,
    signature_header: &str,
    body: &str,
    secret_key: &[u8],
    now_secs: i64,
    tolerance_secs: i64,
) -> Result<(), ExportError> {
    check_timestamp_window(timestamp_secs, now_secs, tolerance_secs)?;
    if secret_key.is_empty() {
        return Err(ExportError::VerificationFailed);
    }
    let signed_content = format!("{webhook_id}.{timestamp_secs}.{body}");
    let expected = hmac_sha256(secret_key, signed_content.as_bytes());

    for token in signature_header.split_whitespace() {
        if let Some(b64_sig) = token.strip_prefix("v1,")
            && let Ok(decoded) = STANDARD.decode(b64_sig)
            && constant_time_eq(&decoded, &expected)
        {
            return Ok(());
        }
    }
    Err(ExportError::VerificationFailed)
}

pub fn verify_standard_webhook_ed25519(
    webhook_id: &str,
    timestamp_secs: i64,
    signature_header: &str,
    body: &str,
    public_key_raw: &[u8; 32],
    now_secs: i64,
    tolerance_secs: i64,
) -> Result<(), ExportError> {
    check_timestamp_window(timestamp_secs, now_secs, tolerance_secs)?;
    let signed_content = format!("{webhook_id}.{timestamp_secs}.{body}");

    for token in signature_header.split_whitespace() {
        if let Some(b64_sig) = token.strip_prefix("v1a,")
            && let Ok(decoded) = STANDARD.decode(b64_sig)
            && decoded.len() == 64
        {
            let mut sig_arr = [0_u8; 64];
            sig_arr.copy_from_slice(&decoded);
            if verify_ed25519_raw(public_key_raw, signed_content.as_bytes(), &sig_arr).is_ok() {
                return Ok(());
            }
        }
    }
    Err(ExportError::VerificationFailed)
}

pub fn sign_aws_sigv4_put(
    canonical_uri: &str,
    host_header: &str,
    payload: &[u8],
    amz_date: &str,
    creds: &AwsSigV4Credentials,
) -> Result<BTreeMap<String, String>, ExportError> {
    if creds.access_key_id.is_empty()
        || creds.secret_access_key.is_empty()
        || !is_valid_amz_date(amz_date)
    {
        return Err(ExportError::SigningFailed(
            "invalid AWS SigV4 credentials or amz_date timestamp".to_owned(),
        ));
    }
    if has_crlf_or_nul(canonical_uri)
        || has_crlf_or_nul(host_header)
        || creds.region.is_empty()
        || has_crlf_or_nul(&creds.region)
        || creds.service.is_empty()
        || has_crlf_or_nul(&creds.service)
        || creds.session_token.as_deref().is_some_and(has_crlf_or_nul)
    {
        return Err(ExportError::SigningFailed(
            "AWS SigV4 header fields contain forbidden control characters".to_owned(),
        ));
    }
    let date_stamp: String = amz_date.chars().take(8).collect();
    let payload_hash = if payload.is_empty() {
        EMPTY_PAYLOAD_SHA256.to_owned()
    } else {
        sha256_hex(payload)
    };

    let mut canonical_headers =
        format!("host:{host_header}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let mut signed_headers = "host;x-amz-content-sha256;x-amz-date".to_owned();
    if let Some(ref tok) = creds.session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{tok}\n"));
        signed_headers.push_str(";x-amz-security-token");
    }

    let uri = if canonical_uri.starts_with('/') {
        canonical_uri.to_owned()
    } else {
        format!("/{canonical_uri}")
    };
    let canonical_request =
        format!("PUT\n{uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let request_hash = sha256_hex(canonical_request.as_bytes());
    let scope = format!(
        "{date_stamp}/{}/{}/aws4_request",
        creds.region, creds.service
    );
    let string_to_sign = format!("{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{request_hash}");

    let mut k_secret = format!("AWS4{}", creds.secret_access_key);
    let mut k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let mut k_region = hmac_sha256(&k_date, creds.region.as_bytes());
    let mut k_service = hmac_sha256(&k_region, creds.service.as_bytes());
    let mut k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature_bytes = hmac_sha256(&k_signing, string_to_sign.as_bytes());
    k_secret.zeroize();
    k_date.zeroize();
    k_region.zeroize();
    k_service.zeroize();
    k_signing.zeroize();
    let signature = hex_lower(&signature_bytes);

    let auth = format!(
        "{SIGV4_ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );

    let mut headers = BTreeMap::new();
    headers.insert("x-amz-date".to_owned(), amz_date.to_owned());
    headers.insert("x-amz-content-sha256".to_owned(), payload_hash);
    headers.insert("authorization".to_owned(), auth);
    if let Some(ref tok) = creds.session_token {
        headers.insert("x-amz-security-token".to_owned(), tok.clone());
    }
    Ok(headers)
}

fn is_valid_amz_date(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() == 16
        && b.get(8).copied() == Some(b'T')
        && b.get(15).copied() == Some(b'Z')
        && b.iter()
            .enumerate()
            .all(|(i, ch)| i == 8 || i == 15 || ch.is_ascii_digit())
}

fn has_crlf_or_nul(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn check_timestamp_window(
    timestamp_secs: i64,
    now_secs: i64,
    tolerance_secs: i64,
) -> Result<(), ExportError> {
    let delta = now_secs.abs_diff(timestamp_secs);
    let max_delta = u64::try_from(tolerance_secs.max(0)).unwrap_or(0);
    if delta > max_delta {
        return Err(ExportError::VerificationFailed);
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    grdr_crypto::encode_lower_hex(bytes)
}
