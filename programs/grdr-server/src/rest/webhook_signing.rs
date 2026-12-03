// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{SigningKeypair, fill_random, sha256_hex};
use grdr_export::signatures::{StandardWebhookHeaders, WebhookSigningKey, sign_standard_webhook};
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_proto::common::ErrorClass;

use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};

use super::webhooks::{
    PublicWebhookEndpoint, SigningMaterial, StoredWebhookEndpoint, WebhookSigningAlg,
};

pub(crate) fn generate_signing_material(
    alg: WebhookSigningAlg,
) -> Result<(SigningMaterial, Option<String>), ApiError> {
    match alg {
        WebhookSigningAlg::Ed25519 => {
            let kp = SigningKeypair::generate().map_err(|e| {
                ApiError::invalid_argument(
                    CODE_INVALID_INPUT,
                    "KEYGEN_FAILED",
                    e.to_string(),
                    "Retry.",
                )
            })?;
            let key_id = kp.key_id().to_owned();
            Ok((
                SigningMaterial {
                    alg,
                    ed25519: Some(kp),
                    hmac_secret: None,
                    key_id,
                    expires_at_unix: None,
                },
                None,
            ))
        }
        WebhookSigningAlg::HmacSha256 => {
            let mut secret = [0u8; 32];
            fill_random(&mut secret).map_err(|e| {
                ApiError::invalid_argument(
                    CODE_INVALID_INPUT,
                    "KEYGEN_FAILED",
                    e.to_string(),
                    "Retry.",
                )
            })?;
            let whsec = format!("whsec_{}", B64.encode(secret));
            let key_id = sha256_hex(&secret).get(..12).unwrap_or("hmac").to_owned();
            Ok((
                SigningMaterial {
                    alg,
                    ed25519: None,
                    hmac_secret: Some(secret.to_vec()),
                    key_id,
                    expires_at_unix: None,
                },
                Some(whsec),
            ))
        }
    }
}

pub(crate) fn sign_webhook_header(
    ep: &StoredWebhookEndpoint,
    msg_id: &str,
    ts_unix: i64,
    payload: &[u8],
) -> Result<StandardWebhookHeaders, ApiError> {
    let invalid_key = || {
        ApiError::invalid_argument(
            CODE_INVALID_INPUT,
            "WEBHOOK_SIGNING_FAILED",
            "Webhook signing material is unavailable or invalid.",
            "Rotate the webhook signing key.",
        )
    };
    let keys = std::iter::once(&ep.primary)
        .chain(ep.previous.iter().filter(|prev| {
            prev.expires_at_unix
                .is_none_or(|expires_at| ts_unix <= expires_at)
        }))
        .map(|mat| match mat.alg {
            WebhookSigningAlg::Ed25519 => mat.ed25519.as_ref().map(WebhookSigningKey::Ed25519),
            WebhookSigningAlg::HmacSha256 => mat
                .hmac_secret
                .as_deref()
                .map(WebhookSigningKey::HmacSha256),
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid_key)?;
    sign_standard_webhook(msg_id, ts_unix, payload, &keys).map_err(|_| invalid_key())
}

pub(crate) fn to_public_endpoint(ep: &StoredWebhookEndpoint) -> PublicWebhookEndpoint {
    PublicWebhookEndpoint {
        id: ep.id.clone(),
        version: ep.version,
        url: ep.url.clone(),
        topics: ep.topics.clone(),
        signing_algorithm: ep.signing_algorithm,
        state: ep.state,
        key_id: ep.primary.key_id.clone(),
        public_key_b64: ep.primary.ed25519.as_ref().map(|k| k.public_key_b64()),
        previous_key_id: ep.previous.as_ref().map(|p| p.key_id.clone()),
        created_at: ep.created_at.clone(),
        updated_at: ep.updated_at.clone(),
    }
}

pub(crate) fn not_found_endpoint(id: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::NotFound,
        grdr_code: CODE_NOT_FOUND.into(),
        reason: "WEBHOOK_NOT_FOUND".into(),
        class: ErrorClass::NotFound,
        message: format!("WebhookEndpoint `{id}` does not exist."),
        fix: "Verify webhook endpoint ID.".into(),
        metadata: BTreeMap::new(),
    })
}
