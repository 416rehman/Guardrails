// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::{OriginalUri, Request, State};
use axum::http::{HeaderMap, Uri, header};
use axum::middleware::Next;
use axum::response::Response;
use grdr_model::CodedError;
use grdr_proto::common::find_method;
use grdr_wire::device_request::{
    CHECKIN_PATH, DeviceRequestProof, ENROL_DEVICE_PATH, ENROL_TOKEN_HEADER, INGEST_PATH,
    ROTATE_DEVICE_KEY_PATH, SignedDeviceRequest,
};
use grdr_wire::fleet_response::{HEADER_CONTENT_DIGEST, HEADER_SIGNATURE, HEADER_SIGNATURE_INPUT};
use jiff::Timestamp;
use zeroize::Zeroizing;

use crate::auth::{
    AuthContext, AuthLayerState, AuthPlane, ConfirmAssertion, DEVICE_TENANT, constant_time_eq,
};
use crate::connect_codec::{extract_request_id, negotiate_encoding};
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
use crate::store::AppState;
use crate::store::device_credentials::{forbidden, invalid_proof};

pub(crate) const REST_INGEST_PATH: &str = "/v1/ingest";

pub(crate) struct EndpointRequest {
    pub(crate) proof: DeviceRequestProof,
    pub(crate) enrol_token: Option<Zeroizing<String>>,
}

fn header_once<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let all = headers.get_all(name);
    let mut values = all.iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(crate) fn device_scope(path: &str) -> Option<&'static str> {
    let method = match path {
        ENROL_DEVICE_PATH | CHECKIN_PATH | INGEST_PATH | ROTATE_DEVICE_KEY_PATH => path,
        REST_INGEST_PATH => INGEST_PATH,
        _ => return None,
    };
    find_method(method).map(|descriptor| descriptor.scope)
}

pub(crate) fn require_tenant_console(auth: &AuthContext) -> Result<(), CodedError> {
    if auth.plane != AuthPlane::Console || auth.tenant_id != DEVICE_TENANT {
        return Err(forbidden(
            "Device credentials are administered by their organisation.",
        ));
    }
    Ok(())
}

pub(crate) async fn require_device_proof(
    State(state): State<AuthLayerState>,
    request: Request,
    next: Next,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let uri = parts
        .extensions
        .get::<OriginalUri>()
        .map_or(&parts.uri, |original| &original.0);
    let request_id = extract_request_id(&parts.headers);
    let encoding =
        negotiate_encoding(&parts.method, &parts.headers, &parts.uri).unwrap_or(WireEncoding::Json);
    let presented = verify_request(&state, uri, &parts, body).await;
    let (scope, endpoint, body) = match presented {
        Ok(ok) => ok,
        Err(error) => {
            let kind = match uri.path() {
                ENROL_DEVICE_PATH => "device.enrol_denied",
                INGEST_PATH | REST_INGEST_PATH => "device.ingest_denied",
                ROTATE_DEVICE_KEY_PATH => "device.rotation_denied",
                _ => "device.checkin_denied",
            };
            let error = match state
                .app
                .audit_endpoint(kind, "unauthenticated", "", &error.code)
                .await
            {
                Ok(()) => error,
                Err(storage) => storage,
            };
            return encode_connect_error(encoding, &request_id, &ApiError::from(error));
        }
    };
    parts.extensions.insert(AuthContext {
        principal_id: endpoint.proof.device_id.clone(),
        tenant_id: DEVICE_TENANT.into(),
        plane: AuthPlane::Device,
        scopes: vec![scope.to_owned()],
        confirmation: ConfirmAssertion::None,
    });
    parts.extensions.insert(Arc::new(endpoint));
    next.run(Request::from_parts(parts, body)).await
}

async fn verify_request(
    state: &AuthLayerState,
    uri: &Uri,
    parts: &axum::http::request::Parts,
    body: Body,
) -> Result<(&'static str, EndpointRequest, Body), CodedError> {
    let headers = &parts.headers;
    let scope = device_scope(uri.path()).ok_or_else(invalid_proof)?;
    let token = if uri.path() == ENROL_DEVICE_PATH {
        let token = match (
            headers.contains_key(ENROL_TOKEN_HEADER),
            headers.contains_key(header::AUTHORIZATION),
        ) {
            (true, false) => header_once(headers, ENROL_TOKEN_HEADER),
            (false, true) => header_once(headers, header::AUTHORIZATION.as_str()).and_then(|s| {
                s.strip_prefix("Bearer ")
                    .or_else(|| s.strip_prefix("bearer "))
            }),
            _ => None,
        }
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid_proof)?;
        if [
            state.security.api_token.as_deref(),
            state.security.operator_token.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|secret| constant_time_eq(secret, token))
            || state
                .security
                .principal_for_token(token, AuthPlane::Console)
                .is_some()
            || state
                .security
                .principal_for_token(token, AuthPlane::Operator)
                .is_some()
        {
            return Err(invalid_proof());
        }
        Some(Zeroizing::new(token.to_owned()))
    } else {
        if headers.contains_key(header::AUTHORIZATION) || headers.contains_key(ENROL_TOKEN_HEADER) {
            return Err(invalid_proof());
        }
        None
    };
    let authority = uri
        .authority()
        .map(axum::http::uri::Authority::as_str)
        .or_else(|| header_once(headers, header::HOST.as_str()))
        .ok_or_else(invalid_proof)?;
    let target = uri.path_and_query().ok_or_else(invalid_proof)?;
    let device_id = header_once(headers, "grdr-device").ok_or_else(invalid_proof)?;
    let certificate = header_once(headers, "grdr-cert").ok_or_else(invalid_proof)?;
    let content_digest = header_once(headers, HEADER_CONTENT_DIGEST).ok_or_else(invalid_proof)?;
    let signature_input = header_once(headers, HEADER_SIGNATURE_INPUT).ok_or_else(invalid_proof)?;
    let signature = header_once(headers, HEADER_SIGNATURE).ok_or_else(invalid_proof)?;
    let body = to_bytes(body, state.security.max_body_bytes)
        .await
        .map_err(|_| invalid_proof())?;
    let now = Timestamp::now().as_second();
    let mut verified = None;
    // TLS can terminate before the backend. The signed authority and deployment still have to match.
    for scheme in ["https", "http"] {
        let target_uri = format!("{scheme}://{authority}{target}");
        if let Ok(proof) = (SignedDeviceRequest {
            method: parts.method.as_str(),
            target_uri: &target_uri,
            body: &body,
            device_id,
            certificate,
            content_digest,
            signature_input,
            signature,
        })
        .verify(state.app.fleet_replies.deployment_id(), now)
        {
            verified = Some(proof);
            break;
        }
    }
    let proof = verified.ok_or_else(invalid_proof)?;
    Ok((
        scope,
        EndpointRequest {
            proof,
            enrol_token: token,
        },
        Body::from(body),
    ))
}

pub(crate) async fn audit_denial<T>(
    state: &AppState,
    kind: &str,
    endpoint: &EndpointRequest,
    result: Result<T, CodedError>,
) -> Result<T, ApiError> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            state
                .audit_endpoint(kind, "device", &endpoint.proof.device_id, &error.code)
                .await?;
            Err(error.into())
        }
    }
}
