// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, OriginalUri, Request, State};
use axum::http::{HeaderMap, Uri, header, uri::Authority};
use axum::middleware::Next;
use axum::response::Response;
use grdr_model::CodedError;
use grdr_proto::common::find_method;
use grdr_wire::device_request::{
    CHECKIN_PATH, DEVICE_NOT_ENROLLED, DeviceRequestProof, DeviceRequestTarget, ENROL_DEVICE_PATH,
    ENROL_TOKEN_HEADER, INGEST_PATH, PENDING_COMMANDS_PATH, REPORT_UPDATE_PATH,
    ROTATE_DEVICE_KEY_PATH, SignedDeviceRequest,
};
use grdr_wire::fleet_response::{HEADER_CONTENT_DIGEST, HEADER_SIGNATURE, HEADER_SIGNATURE_INPUT};
use jiff::Timestamp;
use zeroize::Zeroizing;

use crate::auth::{
    AuthContext, AuthLayerState, AuthPlane, ConfirmAssertion, PrincipalKind, single_header,
};
use crate::connect_codec::{extract_request_id, negotiate_encoding};
use crate::connect_error::{ApiError, ConnectCode, WireEncoding, encode_connect_error};
use crate::fleet_key::{is_missing_fleet_key, public_fleet_key_error};
use crate::routes::gitops::GitopsStore;
use crate::routes::rest::rate_limit::{TrafficClass, rate_limited_response};
use crate::store::AppState;
use crate::store::device_credentials::{forbidden, invalid_proof};

pub(crate) const REST_INGEST_PATH: &str = "/v1/ingest";

pub(crate) struct EndpointRequest {
    pub(crate) proof: DeviceRequestProof,
    pub(crate) enrol_token: Option<Zeroizing<String>>,
    _sealed: (),
}

enum ProofFailure {
    Auth {
        error: CodedError,
        checkin_binding: Option<String>,
    },
    Request(ApiError),
    Service(ApiError),
}

#[cfg(test)]
impl EndpointRequest {
    pub(crate) fn from_test(
        state: &AppState,
        proof: DeviceRequestProof,
    ) -> Result<Self, CodedError> {
        state.authenticate_endpoint_with_history(&proof)?;
        Ok(Self {
            proof,
            enrol_token: None,
            _sealed: (),
        })
    }

    /// A request from a machine that is joining with `token`, as the enrolment path admits it.
    #[cfg(test)]
    pub(crate) fn joining_for_test(proof: DeviceRequestProof, token: &str) -> Self {
        Self {
            proof,
            enrol_token: Some(Zeroizing::new(token.to_owned())),
            _sealed: (),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrustedProxyCidr {
    network: IpAddr,
    prefix: u8,
}

impl TrustedProxyCidr {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (addr_str, prefix) = match trimmed.split_once('/') {
            Some((addr, prefix_str)) => {
                let ip: IpAddr = addr
                    .parse()
                    .map_err(|_| format!("invalid proxy IP address `{addr}`"))?;
                let ip = canonical_ip(ip);
                let max_prefix = match ip {
                    IpAddr::V4(_) => 32u8,
                    IpAddr::V6(_) => 128u8,
                };
                let parsed: u8 = prefix_str
                    .parse()
                    .map_err(|_| format!("invalid CIDR prefix `{prefix_str}`"))?;
                if parsed > max_prefix {
                    return Err(format!("CIDR prefix `/{parsed}` out of range"));
                }
                return Ok(Self {
                    network: ip,
                    prefix: parsed,
                });
            }
            None => (trimmed, None),
        };
        let ip = canonical_ip(
            addr_str
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid proxy IP address `{addr_str}`"))?,
        );
        let default_prefix = match ip {
            IpAddr::V4(_) => 32u8,
            IpAddr::V6(_) => 128u8,
        };
        Ok(Self {
            network: ip,
            prefix: prefix.unwrap_or(default_prefix),
        })
    }

    fn contains(self, addr: IpAddr) -> bool {
        let addr = canonical_ip(addr);
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let shift = 32u32.saturating_sub(u32::from(self.prefix));
                let mask = if self.prefix == 0 {
                    0u32
                } else {
                    u32::MAX.checked_shl(shift).unwrap_or(0)
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let shift = 128u32.saturating_sub(u32::from(self.prefix));
                let mask = if self.prefix == 0 {
                    0u128
                } else {
                    u128::MAX.checked_shl(shift).unwrap_or(0)
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

pub(crate) fn parse_trusted_proxies(raw: &[String]) -> Result<Vec<TrustedProxyCidr>, String> {
    let mut out = Vec::new();
    for entry in raw {
        let trimmed = entry.trim();
        if !trimmed.is_empty() {
            out.push(TrustedProxyCidr::parse(trimmed)?);
        }
    }
    Ok(out)
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn is_trusted_proxy(ip: IpAddr, trusted: &[TrustedProxyCidr]) -> bool {
    trusted.iter().any(|cidr| cidr.contains(ip))
}

pub(crate) fn client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trusted: &[TrustedProxyCidr],
) -> String {
    let Some(peer_addr) = peer.map(|info| canonical_ip(info.ip())) else {
        return "local".to_owned();
    };
    if !is_trusted_proxy(peer_addr, trusted) {
        return peer_addr.to_string();
    }
    let mut leftmost_valid = None;
    for value in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(text) = value.to_str() else {
            return peer_addr.to_string();
        };
        for part in text.split(',').rev() {
            let Ok(ip) = part.trim().parse::<IpAddr>() else {
                return peer_addr.to_string();
            };
            let canonical = canonical_ip(ip);
            if !is_trusted_proxy(canonical, trusted) {
                return canonical.to_string();
            }
            leftmost_valid = Some(canonical);
        }
    }
    leftmost_valid.unwrap_or(peer_addr).to_string()
}

pub(crate) fn device_scope(path: &str) -> Option<&'static str> {
    match path {
        REPORT_UPDATE_PATH => return Some(crate::access::perm::DEVICE_SELF_REPORT_UPDATE),
        PENDING_COMMANDS_PATH => return Some(crate::access::perm::DEVICE_SELF_PENDING_COMMANDS),
        _ => {}
    }
    let method = match path {
        ENROL_DEVICE_PATH | CHECKIN_PATH | INGEST_PATH | ROTATE_DEVICE_KEY_PATH => path,
        REST_INGEST_PATH => INGEST_PATH,
        _ => return None,
    };
    find_method(method).map(|descriptor| descriptor.permission)
}

pub(crate) fn require_tenant_console(
    state: &AppState,
    auth: &AuthContext,
) -> Result<(), CodedError> {
    if auth.plane != AuthPlane::Console || auth.tenant_id != state.org_id().as_str() {
        return Err(forbidden(
            "This operation requires the organisation's Console.",
        ));
    }
    Ok(())
}

pub(crate) fn require_device_administrator(
    state: &AppState,
    auth: &AuthContext,
) -> Result<(), CodedError> {
    require_tenant_console(state, auth)?;
    if GitopsStore::is_agent_lineage(auth) {
        return Err(CodedError::new(
            grdr_model::error::CODE_POLICY_DENIED,
            "Agent sessions cannot administer device credentials.",
            "Use an authorised Console account.",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) async fn require_device_admin_for(
    state: &AppState,
    auth: &AuthContext,
    device_id: &str,
) -> Result<(), CodedError> {
    let owner = state.device_org_owner(device_id).await?;
    match owner {
        Some(org) if org == auth.tenant_id => require_device_administrator(state, auth),
        Some(_) => Err(CodedError::new(
            grdr_model::error::CODE_NOT_FOUND,
            format!("Device `{device_id}` was not found in this organisation."),
            "Check the device identifier in Inventory.",
        )),
        None => require_tenant_console(state, auth),
    }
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
    let peer_ip = client_ip(
        &parts.headers,
        parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|i| i.0),
        &state.trusted_proxies,
    );
    let Some(app) = state.console_app().cloned() else {
        return encode_connect_error(
            encoding,
            &request_id,
            &ApiError::unauthenticated(
                "Console tenant state unavailable for device authentication.",
                "Send device requests to the tenant console listener.",
            ),
        );
    };
    let window_secs =
        i64::try_from(app.limits.server.rest.rate_limit_window_secs).unwrap_or(i64::MAX);
    if let Some(decision) = state
        .device_unauth_limiter
        .peek("device-unauth", &peer_ip, TrafficClass::Critical)
        .await
    {
        return rate_limited_response(&decision, window_secs);
    }
    if uri.path() == ENROL_DEVICE_PATH {
        let ip_decision = state
            .device_ip_limiter
            .check("device-ip", &peer_ip, TrafficClass::Critical)
            .await;
        if !ip_decision.allowed {
            return rate_limited_response(&ip_decision, 3600);
        }
    }
    let presented = verify_request(&state, &app, uri, &parts, body).await;
    let (scope, endpoint, body_bytes) = match presented {
        Ok(ok) => ok,
        Err(ProofFailure::Request(err)) => {
            return encode_connect_error(encoding, &request_id, &err);
        }
        Err(ProofFailure::Service(err)) => {
            return encode_connect_error(encoding, &request_id, &err);
        }
        Err(ProofFailure::Auth {
            error,
            checkin_binding,
        }) => {
            let decision = state
                .device_unauth_limiter
                .check("device-unauth", &peer_ip, TrafficClass::Critical)
                .await;
            if !decision.allowed {
                return rate_limited_response(&decision, window_secs);
            }
            let kind = match uri.path() {
                ENROL_DEVICE_PATH => "device.enrol_denied",
                INGEST_PATH | REST_INGEST_PATH => "device.ingest_denied",
                ROTATE_DEVICE_KEY_PATH => "device.rotation_denied",
                REPORT_UPDATE_PATH => "device.update_report_denied",
                PENDING_COMMANDS_PATH => "device.commands_denied",
                _ => "device.checkin_denied",
            };
            let (error, sign_binding) = match app
                .audit_endpoint(kind, "unauthenticated", "", &error.code)
                .await
            {
                Ok(()) => (error, checkin_binding),
                Err(storage) => (storage, None),
            };
            let response = encode_connect_error(encoding, &request_id, &ApiError::from(error));
            if let Some(binding) = sign_binding {
                if app.fleet_signer().is_err() {
                    return encode_connect_error(
                        encoding,
                        &request_id,
                        &public_fleet_key_error(ConnectCode::FailedPrecondition),
                    );
                }
                return crate::fleet_reply::sign_checkin_response(
                    &app,
                    &crate::fleet_reply::RequestBinding::Bound(binding),
                    response,
                    Timestamp::now(),
                )
                .await;
            }
            return response;
        }
    };
    let device_class = if matches!(uri.path(), INGEST_PATH | REST_INGEST_PATH) {
        TrafficClass::Ingest
    } else {
        TrafficClass::Critical
    };
    let device_decision = state
        .device_limiter
        .check("device-auth", &endpoint.proof.device_id, device_class)
        .await;
    if !device_decision.allowed {
        return rate_limited_response(&device_decision, window_secs);
    }
    if let Err(err) = crate::auth::check_device_request_admission(
        &app,
        uri.path(),
        endpoint.enrol_token.is_some(),
        Some((encoding, &body_bytes)),
    ) {
        return encode_connect_error(encoding, &request_id, &err);
    }
    let tenant_id = match app.endpoint_tenant(
        &endpoint.proof.device_id,
        endpoint.enrol_token.as_ref().map(|token| token.as_str()),
    ) {
        Ok(tenant_id) => tenant_id,
        Err(err) => return encode_connect_error(encoding, &request_id, &ApiError::from(err)),
    };
    if endpoint.enrol_token.is_none()
        && let Err(err) = app.require_admission_for(&endpoint.proof.device_id, uri.path())
    {
        return encode_connect_error(encoding, &request_id, &ApiError::from(err));
    }
    parts.headers.remove(ENROL_TOKEN_HEADER);
    parts
        .extensions
        .insert(grdr_ports::TenantCtx::single(app.org_id().clone()));
    parts.extensions.insert(AuthContext {
        principal_id: endpoint.proof.device_id.clone(),
        tenant_id,
        plane: AuthPlane::Device,
        kind: PrincipalKind::Device,
        roles: Vec::new(),
        token_scopes: Some(vec![scope.to_owned()]),
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    });
    parts.extensions.insert(Arc::new(endpoint));
    next.run(Request::from_parts(parts, Body::from(body_bytes)))
        .await
}

async fn verify_request(
    state: &AuthLayerState,
    app: &AppState,
    uri: &Uri,
    parts: &axum::http::request::Parts,
    body: Body,
) -> Result<(&'static str, EndpointRequest, axum::body::Bytes), ProofFailure> {
    let auth_err = |error| ProofFailure::Auth {
        error,
        checkin_binding: None,
    };
    let (scope, proof, token, body) = verify_signed_bytes(state, app, uri, parts, body)
        .await
        .map_err(auth_err)?;
    if let Some(enrol_token) = token.as_ref() {
        app.verify_active_deployment_token(&proof, enrol_token.as_str())
            .map_err(auth_err)?;
        let desc = find_method(ENROL_DEVICE_PATH).ok_or_else(|| auth_err(invalid_proof()))?;
        let (_, req) = crate::connect_codec::decode_connect_request::<
            grdr_proto::api::inventory::EnrolDeviceRequest,
        >(desc, &parts.method, &parts.headers, uri, &body)
        .map_err(ProofFailure::Request)?;
        let body_key = req
            .device_public_key
            .map(crate::rpc::inventory_checkin::parse_enrol_key)
            .transpose()
            .map_err(ProofFailure::Request)?;
        if app.fleet_signer().is_err() {
            return Err(ProofFailure::Service(public_fleet_key_error(
                ConnectCode::FailedPrecondition,
            )));
        }
        app.preauth_enrol_endpoint(
            &proof,
            enrol_token.as_str(),
            req.device_id.as_deref(),
            body_key.as_ref(),
        )
        .await
        .map_err(|error| {
            if is_missing_fleet_key(&error) {
                ProofFailure::Service(public_fleet_key_error(ConnectCode::FailedPrecondition))
            } else {
                auth_err(error)
            }
        })?;
    } else {
        if let Err(error) = app.verify_enrolled_endpoint_no_nonce(&proof) {
            let checkin_binding = (uri.path() == CHECKIN_PATH && error.code == DEVICE_NOT_ENROLLED)
                .then_some(proof.binding);
            return Err(ProofFailure::Auth {
                error,
                checkin_binding,
            });
        }
        if app.fleet_signer().is_err() {
            return Err(ProofFailure::Service(public_fleet_key_error(
                ConnectCode::FailedPrecondition,
            )));
        }
        if let Err(error) = app.claim_endpoint_nonce(&proof) {
            return Err(auth_err(error));
        }
    }
    Ok((
        scope,
        EndpointRequest {
            proof,
            enrol_token: token,
            _sealed: (),
        },
        body,
    ))
}

async fn verify_signed_bytes(
    state: &AuthLayerState,
    app: &AppState,
    uri: &Uri,
    parts: &axum::http::request::Parts,
    body: Body,
) -> Result<
    (
        &'static str,
        DeviceRequestProof,
        Option<Zeroizing<String>>,
        axum::body::Bytes,
    ),
    CodedError,
> {
    let headers = &parts.headers;
    let scope = device_scope(uri.path()).ok_or_else(invalid_proof)?;
    let token = if uri.path() == ENROL_DEVICE_PATH {
        if headers.contains_key(header::AUTHORIZATION) {
            return Err(invalid_proof());
        }
        let token = single_header(headers, ENROL_TOKEN_HEADER)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid_proof)?;
        if state.security.is_admin_token(token) {
            return Err(invalid_proof());
        }
        Some(Zeroizing::new(token.to_owned()))
    } else {
        if headers.contains_key(header::AUTHORIZATION) || headers.contains_key(ENROL_TOKEN_HEADER) {
            return Err(invalid_proof());
        }
        None
    };
    let host = if headers.contains_key(header::HOST) {
        Some(
            single_header(headers, header::HOST.as_str())
                .and_then(|value| value.parse::<Authority>().ok())
                .ok_or_else(invalid_proof)?,
        )
    } else {
        None
    };
    let authority = uri
        .authority()
        .or(host.as_ref())
        .ok_or_else(invalid_proof)?;
    if authority.as_str().contains('@')
        || host.as_ref().is_some_and(|host| host != authority)
        || uri.scheme_str().is_some_and(|scheme| scheme != "https")
    {
        return Err(invalid_proof());
    }
    let target = uri.path_and_query().ok_or_else(invalid_proof)?;
    let content_type =
        single_header(headers, header::CONTENT_TYPE.as_str()).ok_or_else(invalid_proof)?;
    let device_id = single_header(headers, "grdr-device").ok_or_else(invalid_proof)?;
    let certificate = single_header(headers, "grdr-cert").ok_or_else(invalid_proof)?;
    let content_digest = single_header(headers, HEADER_CONTENT_DIGEST).ok_or_else(invalid_proof)?;
    let signature_input =
        single_header(headers, HEADER_SIGNATURE_INPUT).ok_or_else(invalid_proof)?;
    let signature = single_header(headers, HEADER_SIGNATURE).ok_or_else(invalid_proof)?;
    let body = to_bytes(body, state.security.max_body_bytes)
        .await
        .map_err(|_| invalid_proof())?;
    let now = Timestamp::now().as_second();
    // TLS may terminate at the ingress, so use the HTTPS origin and preserve its authority.
    let target_uri = format!("https://{authority}{target}");
    let proof = SignedDeviceRequest {
        target: DeviceRequestTarget {
            method: parts.method.as_str(),
            uri: &target_uri,
            content_type: content_type.trim(),
            enrol_token: token.as_ref().map(|value| value.as_str()),
        },
        body: &body,
        device_id,
        certificate,
        content_digest,
        signature_input,
        signature,
    }
    .verify(app.fleet_replies.deployment_id(), now)
    .map_err(|_| invalid_proof())?;
    Ok((scope, proof, token, body))
}

pub(crate) async fn audit_denial<T>(
    state: &AppState,
    kind: &str,
    endpoint: &EndpointRequest,
    result: Result<T, CodedError>,
) -> Result<T, ApiError> {
    match result {
        Ok(value) => Ok(value),
        // A standby or deferred process is unavailable, not denying the device, and may not write audit.
        Err(error)
            if matches!(
                error.code.as_str(),
                crate::store::CODE_STORE_WRITER_STANDBY
                    | crate::store::organisation::CODE_ORGANISATION_DEFERRED
            ) =>
        {
            Err(error.into())
        }
        Err(error) if is_missing_fleet_key(&error) => {
            Err(public_fleet_key_error(ConnectCode::FailedPrecondition))
        }
        Err(error) => {
            let org_id = state
                .org_for_device_or_credential(&endpoint.proof.device_id)
                .await?;
            state
                .audit_org_endpoint(
                    &org_id,
                    kind,
                    "device",
                    &endpoint.proof.device_id,
                    &error.code,
                )
                .await?;
            Err(error.into())
        }
    }
}
