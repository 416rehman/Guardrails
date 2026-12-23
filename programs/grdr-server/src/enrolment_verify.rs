// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `POST /v1/enrolment/verify`: a joining machine proves it holds an active enrolment key and
//! receives the fleet trust it pins before it asks to be admitted.

use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use grdr_wire::enrolment_file::ENROLMENT_CREDENTIAL_HEADER;

use crate::auth::single_header;
use crate::connect_codec::extract_request_id;
use crate::connect_error::{ConnectCode, WireEncoding, encode_connect_error};
use crate::device_auth::{TrustedProxyCidr, client_ip};
use crate::fleet_key::{is_missing_fleet_key, public_fleet_key_error};
use crate::routes::rest::rate_limit::{self, TenantRateLimiter, TrafficClass};
use crate::store::AppState;

#[derive(Clone)]
pub struct EnrolmentVerifyState {
    pub app: AppState,
    pub limiter: TenantRateLimiter,
    pub rate_per_min_per_ip: u32,
    pub window_secs: i64,
    pub trusted_proxies: Arc<Vec<TrustedProxyCidr>>,
}

pub async fn verify_enrolment_credential(
    State(verify): State<EnrolmentVerifyState>,
    https: Option<Extension<crate::tls_listener::HttpsRequest>>,
    connect_info: Option<Extension<ConnectInfo<std::net::SocketAddr>>>,
    headers: HeaderMap,
) -> Response {
    let no_store = [(header::CACHE_CONTROL, "no-store")];
    if https.is_none() {
        return (StatusCode::NOT_FOUND, no_store).into_response();
    }
    let peer_ip = client_ip(
        &headers,
        connect_info.map(|Extension(ConnectInfo(addr))| addr),
        &verify.trusted_proxies,
    );
    let decision = verify
        .limiter
        .check_with_limit(
            "_enrolment_verify",
            &peer_ip,
            TrafficClass::Critical,
            verify.rate_per_min_per_ip,
        )
        .await;
    if !decision.allowed {
        return rate_limit::rate_limited_response(&decision, verify.window_secs);
    }
    let Some(token) = single_header(&headers, ENROLMENT_CREDENTIAL_HEADER)
        .map(str::trim)
        .filter(|token| !token.is_empty())
    else {
        return (StatusCode::UNAUTHORIZED, no_store).into_response();
    };
    match verify.app.enrolment_offer(token).await {
        Ok(offer) => (StatusCode::OK, no_store, Json(offer)).into_response(),
        Err(ref err) if is_missing_fleet_key(err) => {
            let request_id = extract_request_id(&headers);
            let mut resp = encode_connect_error(
                WireEncoding::Json,
                &request_id,
                &public_fleet_key_error(ConnectCode::Unavailable),
            );
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(_) => (StatusCode::UNAUTHORIZED, no_store).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use grdr_model::enrolment::CaptureLevel;

    use crate::store::{AppState, StorageBackend};

    #[tokio::test]
    async fn only_an_active_enrolment_key_returns_a_signed_offer() {
        let state = AppState::init(StorageBackend::Memory, false)
            .expect("state")
            .with_placed_fleet_key();
        state
            .register_bootstrap_deployment_key("active-enrolment-key")
            .expect("register key");
        let signed = state
            .enrolment_offer("active-enrolment-key")
            .await
            .expect("active key verifies");
        let root = state.trusted_keys()[0].clone();
        let offer = signed
            .verify(&root)
            .expect("the fleet key signed the offer");
        assert_eq!(offer.deployment_id, state.fleet_replies.deployment_id());
        assert_eq!(offer.org_id, crate::auth::DEFAULT_TENANT);
        assert_eq!(offer.fleet_keys, state.trusted_keys());
        assert_eq!(offer.capture_level, CaptureLevel::Metadata);
        assert!(!offer.requires_approval);
        assert!(state.enrolment_offer("another-key").await.is_err());

        let id = state
            .deployment_keys(crate::auth::DEFAULT_TENANT)
            .expect("keys")[0]
            .id
            .clone();
        state
            .revoke_deployment_credential(crate::auth::DEFAULT_TENANT, &id)
            .expect("revoke");
        assert!(state.enrolment_offer("active-enrolment-key").await.is_err());
    }

    #[tokio::test]
    async fn verify_enrolment_credential_returns_503_connect_envelope_when_unplaced() {
        use axum::body::to_bytes;
        use axum::http::{HeaderMap, HeaderValue, StatusCode, header};

        use super::{EnrolmentVerifyState, verify_enrolment_credential};
        use crate::routes::rest::rate_limit::{RateLimitConfig, TenantRateLimiter};

        let state = AppState::init(StorageBackend::Memory, false).expect("state");
        state
            .register_bootstrap_deployment_key("active-enrolment-key")
            .expect("register key");
        let verify = EnrolmentVerifyState {
            limiter: TenantRateLimiter::new(RateLimitConfig::from_limits(&state.limits)),
            app: state,
            rate_per_min_per_ip: 60,
            window_secs: 60,
            trusted_proxies: std::sync::Arc::new(Vec::new()),
        };

        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(
            grdr_wire::enrolment_file::ENROLMENT_CREDENTIAL_HEADER,
            HeaderValue::from_static("wrong-key"),
        );
        let refused = verify_enrolment_credential(
            axum::extract::State(verify.clone()),
            Some(axum::Extension(crate::tls_listener::HttpsRequest)),
            None,
            bad_headers,
        )
        .await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

        let mut headers = HeaderMap::new();
        headers.insert(
            grdr_wire::enrolment_file::ENROLMENT_CREDENTIAL_HEADER,
            HeaderValue::from_static("active-enrolment-key"),
        );
        let resp = verify_enrolment_credential(
            axum::extract::State(verify),
            Some(axum::Extension(crate::tls_listener::HttpsRequest)),
            None,
            headers,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert!(resp.headers().contains_key(header::RETRY_AFTER));
        let body = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json envelope");
        assert_eq!(json["code"], "unavailable");
        assert_eq!(
            json["details"][1]["type"],
            "grdr.common.v1alpha1.ErrorDetail"
        );
        assert_eq!(
            json["details"][1]["debug"]["code"],
            grdr_ports::CODE_KEYS_CONFIG
        );
        assert_eq!(json["details"][1]["debug"]["reason"], "FLEET_KEY_MISSING");
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains("grdr server init"), "{text}");
        assert!(!text.contains("--phase place"), "{text}");
    }
}
