// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Who a bearer token belongs to, and what confirmation a request carries: configured principals,
//! the console and operator tokens, the confirm header and the signed step-up proof.

use axum::extract::Request;
use axum::http::{HeaderMap, header};
use axum::response::Response;
use grdr_crypto::sha256_hex;

use crate::connect_codec::extract_request_id;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};

use crate::auth::{
    AuthContext, AuthLayerState, AuthPlane, CONSOLE_ADMIN_ID, ConfirmAssertion, DEVICE_CHECKIN,
    DEVICE_INGEST, ENROLL_HEADER, OPERATOR_ADMIN_ID, PrincipalIdentity, ServerSecurityConfig,
    bearer_token, constant_time_eq, is_operator_credential, single_header,
};
use grdr_server_config::valid_bearer_token;
use grdr_wire::device_request::ENROL_DEVICE_PATH;

impl ServerSecurityConfig {
    pub(crate) fn is_admin_token(&self, token: &str) -> bool {
        [self.api_token.as_deref(), self.operator_token.as_deref()]
            .into_iter()
            .flatten()
            .any(|secret| constant_time_eq(secret, token))
            || self
                .principal_for_token(token, AuthPlane::Console)
                .is_some()
            || self
                .principal_for_token(token, AuthPlane::Operator)
                .is_some()
    }

    pub(crate) fn principal_for_token(
        &self,
        token: &str,
        plane: AuthPlane,
    ) -> Option<&PrincipalIdentity> {
        let by_plaintext = self
            .principal_tokens
            .iter()
            .find(|(cand, id)| id.plane == plane && constant_time_eq(token, cand))
            .map(|(_, id)| id);
        by_plaintext.or_else(|| {
            self.principal_token_hashes
                .get(&sha256_hex(token.as_bytes()))
                .filter(|id| id.plane == plane)
        })
    }
}

pub(crate) fn resolve_console_principal(
    security: &ServerSecurityConfig,
    token: &str,
    headers: &HeaderMap,
    bootstrap_org: &grdr_ports::OrgId,
) -> Option<AuthContext> {
    let hdr_confirm = parse_confirm_assertion(headers, ConfirmAssertion::None);
    if let Some(expected) = security.api_token.as_deref()
        && constant_time_eq(token, expected)
    {
        return Some(AuthContext {
            principal_id: CONSOLE_ADMIN_ID.into(),
            tenant_id: bootstrap_org.as_str().into(),
            plane: AuthPlane::Console,
            scopes: vec!["*".into()],
            confirmation: hdr_confirm,
        });
    }
    security
        .principal_for_token(token, AuthPlane::Console)
        .map(|id| AuthContext {
            principal_id: id.principal_id.clone(),
            tenant_id: id.tenant_id.clone(),
            plane: AuthPlane::Console,
            scopes: id.scopes.clone(),
            confirmation: parse_confirm_assertion(headers, id.assurance),
        })
}

/// The shared `--operator-token` names no staff member, so it only bridges the time before the
/// first operator account exists: it is refused once the bootstrap passkey is enrolled or any
/// operator has signed in to the Operator Plane, through OIDC, SAML or a passkey.
pub(crate) fn shared_operator_token_retired(security: &ServerSecurityConfig, token: &str) -> bool {
    security
        .operator_token
        .as_deref()
        .is_some_and(|shared| constant_time_eq(token, shared))
        && security
            .bff
            .as_deref()
            .is_some_and(crate::bff::first_operator_enrolled)
}

pub(crate) fn resolve_operator_principal(
    security: &ServerSecurityConfig,
    token: &str,
    headers: &HeaderMap,
) -> Option<AuthContext> {
    let hdr_confirm = parse_confirm_assertion(headers, ConfirmAssertion::None);
    if let Some(expected) = security.operator_token.as_deref()
        && constant_time_eq(token, expected)
    {
        return Some(AuthContext {
            principal_id: OPERATOR_ADMIN_ID.into(),
            tenant_id: crate::bff::OPERATOR_TENANT.into(),
            plane: AuthPlane::Operator,
            scopes: vec!["operator:*".into()],
            confirmation: hdr_confirm,
        });
    }
    security
        .principal_for_token(token, AuthPlane::Operator)
        .map(|id| AuthContext {
            principal_id: id.principal_id.clone(),
            tenant_id: id.tenant_id.clone(),
            plane: AuthPlane::Operator,
            scopes: id
                .scopes
                .iter()
                .filter(|scope| scope.starts_with("operator:"))
                .cloned()
                .collect(),
            confirmation: parse_confirm_assertion(headers, id.assurance),
        })
}

pub(crate) fn resolve_enrolment_principal(
    security: &ServerSecurityConfig,
    headers: &HeaderMap,
    bootstrap_org: &grdr_ports::OrgId,
    path: &str,
) -> Option<AuthContext> {
    if !matches!(path, ENROL_DEVICE_PATH | DEVICE_CHECKIN | DEVICE_INGEST) {
        return None;
    }
    let scope = grdr_proto::common::find_method(path)?.scope;
    let has_enrolment_header = headers.contains_key(ENROLL_HEADER);
    let token = if has_enrolment_header {
        single_header(headers, ENROLL_HEADER)?.trim()
    } else {
        bearer_token(headers)?
    };
    if !valid_bearer_token(token) || is_operator_credential(security, token) {
        return None;
    }
    let (principal_id, tenant_id) = if security
        .enroll_token
        .as_deref()
        .is_some_and(|expected| constant_time_eq(expected, token))
    {
        ("device-enroller", bootstrap_org.as_str())
    } else if has_enrolment_header {
        let principal = security.principal_for_token(token, AuthPlane::Console)?;
        if !principal.scopes.iter().any(|declared| declared == scope) {
            return None;
        }
        (
            principal.principal_id.as_str(),
            principal.tenant_id.as_str(),
        )
    } else {
        return None;
    };
    if has_enrolment_header && headers.contains_key(header::AUTHORIZATION) {
        let bearer = bearer_token(headers)?;
        if !constant_time_eq(bearer, token)
            && (is_operator_credential(security, bearer)
                || !resolve_console_principal(security, bearer, headers, bootstrap_org)
                    .is_some_and(|principal| principal.tenant_id == tenant_id))
        {
            return None;
        }
    }
    Some(AuthContext {
        principal_id: principal_id.into(),
        tenant_id: tenant_id.into(),
        plane: AuthPlane::Console,
        scopes: vec![scope.into()],
        confirmation: ConfirmAssertion::None,
    })
}

pub(crate) fn parse_confirm_assertion(
    headers: &HeaderMap,
    base: ConfirmAssertion,
) -> ConfirmAssertion {
    let has_confirm = headers
        .get("x-grdr-confirm")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            matches!(
                v.trim(),
                "confirmed" | "consequence" | "typed" | "propose" | "quorum"
            )
        });
    if base == ConfirmAssertion::StepUpVerified {
        ConfirmAssertion::StepUpVerified
    } else if base == ConfirmAssertion::ConfirmedIntent || has_confirm {
        ConfirmAssertion::ConfirmedIntent
    } else {
        ConfirmAssertion::None
    }
}

/// Raises the request to step-up when it carries a valid proof from its own principal. The proof
/// covers the request body, so the body is read once (within the configured size cap) and put back.
pub(crate) async fn with_step_up_proof(
    auth_state: &AuthLayerState,
    mut ctx: AuthContext,
    request: Request,
) -> Result<(AuthContext, Request), Box<Response>> {
    let Some(public_key) = auth_state
        .security
        .step_up_public_keys
        .get(&ctx.principal_id)
    else {
        return Ok((ctx, request));
    };
    if !ctx.confirmation.is_step_up() {
        ctx.confirmation = ConfirmAssertion::ApprovalKeyRegistered {
            confirmed: ctx.confirmation.is_confirmed(),
        };
    }
    if !request.headers().contains_key(crate::step_up::PROOF_HEADER) {
        return Ok((ctx, request));
    }
    let (parts, body) = request.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, auth_state.security.max_body_bytes).await else {
        let req_id = extract_request_id(&parts.headers);
        let err = ApiError::unauthenticated(
            "The request body is larger than this server accepts.",
            "Send a smaller request body.",
        );
        return Err(Box::new(encode_connect_error(
            WireEncoding::Json,
            &req_id,
            &err,
        )));
    };
    let body_sha256 = sha256_hex(&bytes);
    let if_match = parts
        .headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let path = parts
        .extensions
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| parts.uri.path(), |original| original.0.path());
    let scope = crate::step_up::ProofScope {
        method: parts.method.as_str(),
        path,
        if_match,
        body_sha256: &body_sha256,
    };
    if crate::step_up::proves_step_up(auth_state.kv(), &ctx, public_key, &parts.headers, scope) {
        ctx.confirmation = ConfirmAssertion::StepUpVerified;
    }
    Ok((
        ctx,
        Request::from_parts(parts, axum::body::Body::from(bytes)),
    ))
}
