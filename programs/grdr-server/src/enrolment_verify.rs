// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `POST /v1/enrolment/verify`: a joining machine proves it holds an active enrolment key and
//! receives the fleet trust it pins before it asks to be admitted.

use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use grdr_wire::enrolment_file::ENROLMENT_CREDENTIAL_HEADER;

use crate::auth::single_header;
use crate::device_auth::{TrustedProxyCidr, client_ip};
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
        Err(err) if err.code == grdr_ports::CODE_KEYS_CONFIG => (
            StatusCode::SERVICE_UNAVAILABLE,
            no_store,
            Json(serde_json::json!({
                "code": err.code,
                "message": err.message,
                "fix": err.next_step,
            })),
        )
            .into_response(),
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
}
