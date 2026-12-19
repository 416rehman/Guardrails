// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The server's OTLP/HTTP intake. Agents and AI gateways send traces, logs and metrics here once,
//! with a service-account token, and the server hands each accepted batch to every collector the
//! organisation declared as an `otlp_relay` destination. The batches go through the durable
//! outbox, so a collector outage or a restart delays them instead of losing them.

mod counters;
mod status;
#[cfg(test)]
mod tests;
mod wire;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use grdr_crypto::sha256_hex;
use grdr_llm_proto::compression::{decompress_bounded, parse_content_encoding_header};
use grdr_model::CodedError;
use grdr_proto::common::ErrorClass;
use jiff::Timestamp;

use crate::auth::AuthContext;
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_UNSUPPORTED_MEDIA, ConnectCode,
};
use crate::http_routes::{
    ListenerKind, OwnerModule, RouteBinding, RouteHandlerTable, RoutePlane, RouteTableError,
    binding_from_table, ids_from_table, mount_owner_routes,
};
use crate::routes::gitops::api_error_json_response;
use crate::rpc::permission_denied_err;
use crate::store::AppState;
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::bootstrap::resolve_org_id;
use crate::store::outbox::dispatch::OutboxDispatchPayload;
use crate::store::outbox::relay::{OtlpEncoding, OtlpSignal, RelayedBatch};

pub(crate) use counters::AcceptedSpans;

const HANDLERS: RouteHandlerTable<AppState> = &[
    ("traces", || signal_binding(OtlpSignal::Traces)),
    ("logs", || signal_binding(OtlpSignal::Logs)),
    ("metrics", || signal_binding(OtlpSignal::Metrics)),
];

const RELAY_UNAVAILABLE_REASON: &str = "OTLP_RELAY_UNAVAILABLE";
const EMPTY_JSON_RESPONSE: &str = "{}";

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<AppState>> {
    binding_from_table(HANDLERS, id)
}

/// The intake routes. The caller mounts them behind the Console bearer layer.
pub(crate) fn try_routes() -> Result<Router<AppState>, RouteTableError> {
    mount_owner_routes(
        OwnerModule::OtlpRelay,
        ListenerKind::Api,
        RoutePlane::Console,
        |_| true,
        binding_for,
    )
}

fn signal_binding(signal: OtlpSignal) -> RouteBinding<AppState> {
    RouteBinding::post(
        move |State(state): State<AppState>,
              Extension(auth): Extension<AuthContext>,
              headers: HeaderMap,
              body: Bytes| async move {
            match accept(signal, &state, &auth, &headers, &body).await {
                Ok(encoding) => success(encoding),
                Err(err) => api_error_json_response(&err),
            }
        },
    )
}

async fn accept(
    signal: OtlpSignal,
    state: &AppState,
    auth: &AuthContext,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<OtlpEncoding, ApiError> {
    crate::access::require(state, auth, crate::access::perm::VERDICT_EVALUATE)?;
    let org = resolve_org_id(&auth.tenant_id).map_err(ApiError::from_coded)?;
    if !state.telemetry_export_allowed().await {
        return Err(refused(
            "Telemetry export is turned off for this deployment.",
            "Ask the operator to turn telemetry export on.",
        ));
    }
    let worker = OutboxWorker::for_app_state(state).map_err(ApiError::from_coded)?;
    let collectors = worker
        .relay_destinations(&org, signal)
        .map_err(ApiError::from_coded)?;
    if collectors.is_empty() {
        return Err(refused(
            &format!(
                "No collector takes {} for this organisation.",
                signal.as_str()
            ),
            "Declare an otlp_relay destination for the signal in the destinations file.",
        ));
    }

    let encoding = request_encoding(headers)?;
    let payload = plain_body(headers, body, state.limits.server.rest.max_body_bytes)?;
    let spans = wire::count_spans(signal, encoding, &payload)
        .map_err(|err| bad_request("OTLP_BATCH_MALFORMED", err.0))?;

    let batch = RelayedBatch::new(signal, encoding, &payload);
    let dedup_key = sha256_hex(&[signal.as_str().as_bytes(), b"\0", &payload].concat());
    for collector in &collectors {
        worker
            .enqueue_dispatch(
                &collector.destination_id,
                &dedup_key,
                org.as_str(),
                OutboxDispatchPayload::OtlpRelay(batch.clone()),
            )
            .map_err(relay_unavailable)?;
    }
    worker
        .accepted_spans
        .record(org.as_str(), spans, Timestamp::now().as_second());
    Ok(encoding)
}

fn request_encoding(headers: &HeaderMap) -> Result<OtlpEncoding, ApiError> {
    let raw = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    OtlpEncoding::from_content_type(raw).ok_or_else(|| {
        ApiError::invalid_argument(
            CODE_API_UNSUPPORTED_MEDIA,
            "OTLP_MEDIA_TYPE_UNSUPPORTED",
            "OTLP/HTTP needs Content-Type application/x-protobuf or application/json.",
            "Set the exporter protocol to http/protobuf or http/json.",
        )
    })
}

/// The batch as the sender encoded it, with any transfer compression removed and the size
/// held to the same bound as an uncompressed body.
fn plain_body(headers: &HeaderMap, body: &[u8], max_bytes: usize) -> Result<Vec<u8>, ApiError> {
    let declared = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let encodings = parse_content_encoding_header(declared).map_err(|_| {
        bad_request(
            "OTLP_ENCODING_UNSUPPORTED",
            "The Content-Encoding is not supported.",
        )
    })?;
    decompress_bounded(body, &encodings, max_bytes, 0).map_err(|_| {
        bad_request(
            "OTLP_BODY_REJECTED",
            "The body could not be decompressed within the size limit.",
        )
    })
}

fn success(encoding: OtlpEncoding) -> Response {
    let body = match encoding {
        OtlpEncoding::Json => EMPTY_JSON_RESPONSE,
        OtlpEncoding::Protobuf => "",
    };
    let mut response = (StatusCode::OK, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(encoding.content_type()),
    );
    response
}

fn bad_request(reason: &'static str, message: &str) -> ApiError {
    ApiError::invalid_argument(
        CODE_API_BAD_REQUEST,
        reason,
        message,
        "Send a well-formed OTLP export request.",
    )
}

fn refused(message: &str, fix: &str) -> ApiError {
    permission_denied_err(message, fix)
}

/// The collectors could not be handed the batch; OTLP exporters retry a 503.
fn relay_unavailable(err: CodedError) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::Unavailable,
        grdr_code: err.code,
        reason: RELAY_UNAVAILABLE_REASON.into(),
        class: ErrorClass::Internal,
        message: err.message,
        fix: err.next_step,
        metadata: std::collections::BTreeMap::new(),
    })
}
