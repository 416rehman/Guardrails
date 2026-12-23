// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::http::HeaderMap;
use grdr_crypto::sha256_hex;
use grdr_gateway::{
    CODE_GATEWAY_MANIFEST, GatewayBounds, GatewayCaller, GatewayError, GatewayOnFailure,
    check_forbidden_host_headers, embedded_gateway_manifest, normalize_gateway_payload,
};
use grdr_model::{ControlPoint, DecideInput};
use grdr_proto::common::ErrorClass;
use grdr_strings::sanitize_untrusted_text;

use crate::auth::AuthContext;
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_INTERNAL, ConnectCode,
};
use crate::rpc::permission_denied_err;
use crate::store::AppState;

const SESSION_HEADER: &str = "grdr-session";
const TRACEPARENT_HEADER: &str = "traceparent";
const TRACEPARENT_TRACE_ID_FIELD: usize = 1;
const SESSION_PREFIX: &str = "gw-";
const SESSION_DIGEST_CHARS: usize = 32;
const GATEWAY_DEVICE_PREFIX: &str = "gateway-";
const GATEWAY_DEVICE_NAME: &str = "gateway";

pub(super) struct Refusal(pub(super) ApiError);

/// A gateway call that passed every check before the decision: what to evaluate, and the fail
/// mode the adapter's reply reports.
pub(super) struct PreparedRequest {
    pub(super) input: DecideInput,
    pub(super) on_failure: GatewayOnFailure,
}

pub(super) fn prepare_request(
    adapter_id: &str,
    state: &AppState,
    auth: &AuthContext,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<PreparedRequest, Refusal> {
    let manifest = embedded_gateway_manifest().map_err(refuse)?;
    check_forbidden_host_headers(headers.keys().map(axum::http::HeaderName::as_str), manifest)
        .map_err(refuse)?;
    let rest = &state.limits.server.rest;
    let bounds = GatewayBounds {
        max_body_bytes: rest.max_body_bytes,
        max_inspected_strings: rest.json_max_collection_items,
        max_json_depth: rest.json_max_depth,
    };
    let fallback = claimed_session_header(headers);
    let normalized = normalize_gateway_payload(
        adapter_id,
        body,
        manifest,
        GatewayCaller::Service {
            fallback_session_id: fallback.as_deref(),
        },
        None,
        &bounds,
    )
    .map_err(refuse)?;

    let input = DecideInput {
        session_id: Some(scoped_session_id(
            &auth.tenant_id,
            &auth.principal_id,
            &normalized.session_id,
        )),
        device_id: Some(format!("{GATEWAY_DEVICE_PREFIX}{}", auth.tenant_id)),
        device_name: Some(GATEWAY_DEVICE_NAME.to_owned()),
        agent_name: normalized.agent_name.clone(),
        action_class: normalized.action_class,
        control_point: Some(ControlPoint::Gateway),
        target: normalized.target.clone(),
        // DecideInput has no field for extracted texts yet; carry only the count until extended.
        summary: Some(sanitize_untrusted_text(&format!(
            "gateway adapter={} texts={}",
            normalized.adapter_id,
            normalized.inspect_texts.len()
        ))),
    };
    Ok(PreparedRequest {
        input,
        on_failure: normalized.on_failure,
    })
}

/// The session a gateway names, as the caller claims it in a header: `Grdr-Session`, else the
/// trace id of a W3C `traceparent`.
fn claimed_session_header(headers: &HeaderMap) -> Option<String> {
    let value = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    value(SESSION_HEADER).map(str::to_owned).or_else(|| {
        value(TRACEPARENT_HEADER)
            .and_then(|tp| tp.split('-').nth(TRACEPARENT_TRACE_ID_FIELD))
            .map(str::to_owned)
    })
}

/// A session id scoped to one tenant and principal so callers in distinct organisations or under
/// distinct principals can never collide by choosing the same claimed name, and the id stays bounded.
fn scoped_session_id(tenant_id: &str, principal_id: &str, claimed: &str) -> String {
    let digest = sha256_hex(format!("{tenant_id}\0{principal_id}\0{claimed}").as_bytes());
    let short = digest.get(..SESSION_DIGEST_CHARS).unwrap_or(&digest);
    format!("{SESSION_PREFIX}{short}")
}

fn refuse(err: GatewayError) -> Refusal {
    let message = sanitize_untrusted_text(&err.to_string());
    Refusal(match err {
        GatewayError::Rejected(_) => ApiError::invalid_argument(
            CODE_API_BAD_REQUEST,
            "GATEWAY_REQUEST_REJECTED",
            message,
            "Send the adapter's documented JSON payload within the size limits.",
        ),
        GatewayError::PolicyDenied(_) => permission_denied_err(
            &message,
            "Remove the template tokens or the on_failure override from the request.",
        ),
        GatewayError::Manifest(_) => ApiError::new(ApiErrorInner {
            code: ConnectCode::Internal,
            grdr_code: CODE_API_INTERNAL.into(),
            reason: CODE_GATEWAY_MANIFEST.into(),
            class: ErrorClass::Internal,
            message,
            fix: "Report this build to its maintainers.".into(),
            metadata: std::collections::BTreeMap::new(),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::scoped_session_id;

    #[test]
    fn scoped_session_id_separates_orgs_with_same_principal_and_session() {
        let org_a = scoped_session_id("org-alpha", "svc-gw", "shared-session");
        let org_b = scoped_session_id("org-beta", "svc-gw", "shared-session");
        assert!(org_a.starts_with("gw-"));
        assert!(org_b.starts_with("gw-"));
        assert_ne!(org_a, org_b);
        assert_eq!(
            org_a,
            scoped_session_id("org-alpha", "svc-gw", "shared-session")
        );
    }
}
