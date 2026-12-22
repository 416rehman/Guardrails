// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::extract::Request;
use axum::http::{HeaderMap, header, uri::Authority};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::verify_ed25519_raw;
use grdr_identity::jwt_keys::split_jwt_raw;
use grdr_wire::device_request::{
    DeviceRequestTarget, SignedDeviceHeaders, TransportKeyCertificate,
};
use grdr_wire::fleet_response::{HEADER_CONTENT_DIGEST, HEADER_SIGNATURE, HEADER_SIGNATURE_INPUT};
use jiff::Timestamp;

use serde::Deserialize;

use super::TenantListener;
use crate::auth::single_header;

#[derive(Deserialize)]
struct JwtTimeClaims {
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
}

pub(crate) fn resolve_operator_jwt_org(listener: &TenantListener, token: &str) -> Option<String> {
    let (header, payload, signing_input, sig_arr) = split_jwt_raw(token).ok()?;
    if header.alg != "EdDSA" {
        return None;
    }
    let kid = header
        .kid
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())?;
    let (org, key_info) = listener
        .primary
        .operator_plane
        .deployment_key_organisation(kid)
        .ok()??;
    let raw_pk: [u8; 32] = STANDARD
        .decode(key_info.public_key_b64.trim())
        .ok()?
        .try_into()
        .ok()?;
    verify_ed25519_raw(&raw_pk, signing_input.as_bytes(), &sig_arr).ok()?;
    let time_claims: JwtTimeClaims = serde_json::from_slice(&payload).ok()?;
    let now = Timestamp::now().as_second();
    let skew = i64::try_from(
        listener
            .primary
            .limits
            .server
            .preflight
            .clock_skew_http_fail_s,
    )
    .unwrap_or(0);
    if time_claims.exp <= now.saturating_sub(skew) {
        return None;
    }
    if time_claims
        .nbf
        .is_some_and(|nbf| nbf > now.saturating_add(skew))
    {
        return None;
    }
    Some(org.to_string())
}

pub(super) fn resolve_enrolment_token_org(
    listener: &TenantListener,
    headers: &HeaderMap,
    header_name: &str,
) -> Option<String> {
    let token = single_header(headers, header_name)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if listener.security.is_admin_token(token) {
        return None;
    }
    let org = listener
        .primary
        .operator_plane
        .enrolment_token_organisation(token)
        .ok()??;
    if let Some(cert_b64) = single_header(headers, "grdr-cert") {
        let now = Timestamp::now().as_second();
        let cert = TransportKeyCertificate::from_verified_header_b64(cert_b64, now).ok()?;
        if let Ok(Some(cert_org)) = listener
            .primary
            .operator_plane
            .deployment_organisation(&cert.deployment_id)
            && cert_org != org
        {
            return None;
        }
    }
    Some(org.to_string())
}

pub(super) fn verify_enrolled_device_request(
    listener: &TenantListener,
    request: &Request,
) -> Option<String> {
    let headers = request.headers();
    let cert_b64 = single_header(headers, "grdr-cert")?;
    let device_id = single_header(headers, "grdr-device")?;
    let now = Timestamp::now().as_second();
    let cert = TransportKeyCertificate::from_verified_header_b64(cert_b64, now).ok()?;
    if cert.device_id != device_id {
        return None;
    }
    let (org, expected_key) = listener
        .primary
        .operator_plane
        .enrolled_device_organisation(&cert.deployment_id, &cert.device_id)
        .ok()??;
    if cert.device_key_id != expected_key.key_id
        || cert
            .validate_against_device_key(&expected_key.public_key_b64, Some(now))
            .is_err()
    {
        return None;
    }
    let host = if headers.contains_key(header::HOST) {
        Some(
            single_header(headers, header::HOST.as_str())
                .and_then(|value| value.parse::<Authority>().ok())?,
        )
    } else {
        None
    };
    let uri = request.uri();
    let authority = uri.authority().or(host.as_ref())?;
    if authority.as_str().contains('@')
        || host.as_ref().is_some_and(|h| h != authority)
        || uri.scheme_str().is_some_and(|scheme| scheme != "https")
    {
        return None;
    }
    let target = uri.path_and_query()?;
    let target_uri = format!("https://{authority}{target}");
    let content_type = single_header(headers, header::CONTENT_TYPE.as_str())?;
    let content_digest = single_header(headers, HEADER_CONTENT_DIGEST)?;
    let signature_input = single_header(headers, HEADER_SIGNATURE_INPUT)?;
    let signature = single_header(headers, HEADER_SIGNATURE)?;
    SignedDeviceHeaders {
        target: DeviceRequestTarget {
            method: request.method().as_str(),
            uri: &target_uri,
            content_type: content_type.trim(),
            enrol_token: None,
        },
        device_id,
        certificate: cert_b64,
        content_digest,
        signature_input,
        signature,
    }
    .verify(&cert.deployment_id, now)
    .ok()?;
    Some(org.to_string())
}
