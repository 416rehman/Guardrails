// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Who a bearer token belongs to, and what confirmation a request carries: configured principals,
//! the console and operator tokens, the confirm header and the signed step-up proof.

use axum::extract::Request;
use axum::http::{HeaderMap, header};
use axum::response::Response;
use grdr_crypto::sha256_hex;
use grdr_schema::access::Realm;

use crate::connect_codec::extract_request_id;
use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};

use crate::auth::{
    ApprovalProofMeta, AuthContext, AuthLayerState, AuthPlane, CONSOLE_ADMIN_ID, ConfirmAssertion,
    ConfirmAuditFlag, DEVICE_CHECKIN, DEVICE_INGEST, ENROLL_HEADER, OPERATOR_ADMIN_ID,
    PrincipalIdentity, PrincipalKind, ServerSecurityConfig, VerifiedConfirmEvidence, bearer_token,
    constant_time_eq, is_operator_credential, single_header,
};
use grdr_server_config::valid_bearer_token;
use grdr_wire::device_request::ENROL_DEVICE_PATH;

impl ConfirmAssertion {
    pub(crate) fn nonce(&self) -> Option<&str> {
        match self {
            Self::NonceSubmitted { nonce, .. } => Some(nonce.as_str()),
            Self::ServerConfirmed { evidence, .. } => evidence.nonce_id.as_deref(),
            _ => None,
        }
    }

    pub(crate) fn typed_name(&self) -> Option<&str> {
        match self {
            Self::NonceSubmitted { typed_name, .. } => typed_name.as_deref(),
            Self::ServerConfirmed { evidence, .. } => evidence.typed_name.as_deref(),
            _ => None,
        }
    }

    pub(crate) fn proof_ref(&self) -> Option<&str> {
        match self {
            Self::StepUpProof { proof_ref, .. }
            | Self::NonceSubmitted {
                step_up_ref: Some(proof_ref),
                ..
            } => Some(proof_ref.as_str()),
            Self::ServerConfirmed { evidence, .. } => evidence.proof_ref.as_deref(),
            #[cfg(test)]
            Self::StepUpVerified => Some("step-up-verified"),
            _ => None,
        }
    }

    pub(crate) fn approval_proof(&self) -> Option<ApprovalProofMeta> {
        match self {
            Self::StepUpProof { meta, .. } => Some(meta.clone()),
            Self::NonceSubmitted { step_up_meta, .. } => step_up_meta.clone(),
            Self::ServerConfirmed { evidence, .. } => evidence.proof_meta.clone(),
            #[cfg(test)]
            Self::StepUpVerified => Some(ApprovalProofMeta {
                proof_ref: "step-up-verified".to_owned(),
                proven_grade: grdr_model::ApprovalGrade::G3,
                backup_eligible: false,
            }),
            _ => None,
        }
    }

    pub(crate) fn has_registered_approval_key(&self) -> bool {
        matches!(
            self,
            Self::ApprovalKeyRegistered { .. }
                | Self::NonceSubmitted {
                    approval_key_registered: true,
                    ..
                }
                | Self::ServerConfirmed {
                    approval_key_registered: true,
                    ..
                }
        )
    }

    pub(crate) fn with_step_up_proof(self, meta: ApprovalProofMeta) -> Self {
        let proof_ref = meta.proof_ref.clone();
        match self {
            Self::NonceSubmitted {
                nonce,
                typed_name,
                approval_key_registered,
                ..
            } => Self::NonceSubmitted {
                nonce,
                typed_name,
                step_up_ref: Some(proof_ref),
                step_up_meta: Some(meta),
                approval_key_registered,
            },
            Self::ServerConfirmed {
                mut evidence,
                approval_key_registered,
                audit_recorded,
            } => {
                evidence.proof_ref = Some(proof_ref);
                evidence.proof_meta = Some(meta);
                Self::ServerConfirmed {
                    evidence,
                    approval_key_registered,
                    audit_recorded,
                }
            }
            _ => Self::StepUpProof { proof_ref, meta },
        }
    }

    pub(crate) fn with_approval_key_registered(self) -> Self {
        match self {
            Self::NonceSubmitted {
                nonce,
                typed_name,
                step_up_ref,
                step_up_meta,
                ..
            } => Self::NonceSubmitted {
                nonce,
                typed_name,
                step_up_ref,
                step_up_meta,
                approval_key_registered: true,
            },
            Self::ServerConfirmed {
                evidence,
                audit_recorded,
                ..
            } => Self::ServerConfirmed {
                evidence,
                approval_key_registered: true,
                audit_recorded,
            },
            Self::None
            | Self::ConfirmedIntent
            | Self::PlainHeaderOnly
            | Self::ApprovalKeyRegistered { .. } => {
                Self::ApprovalKeyRegistered { confirmed: false }
            }
            other => other,
        }
    }

    pub(crate) fn into_server_confirmed(self, mut evidence: VerifiedConfirmEvidence) -> Self {
        let approval_key_registered = self.has_registered_approval_key();
        if evidence.proof_ref.is_none()
            && let Some(proof) = self.proof_ref()
        {
            evidence.proof_ref = Some(proof.to_owned());
        }
        if evidence.proof_meta.is_none() {
            evidence.proof_meta = self.approval_proof();
        }
        Self::ServerConfirmed {
            evidence,
            approval_key_registered,
            audit_recorded: ConfirmAuditFlag::default(),
        }
    }

    pub(crate) fn mark_audit_recorded(&self) {
        if let Self::ServerConfirmed { audit_recorded, .. } = self {
            audit_recorded
                .0
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    pub(crate) fn was_audit_recorded(&self) -> bool {
        matches!(
            self,
            Self::ServerConfirmed { audit_recorded, .. }
                if audit_recorded.0.load(std::sync::atomic::Ordering::SeqCst)
        )
    }

    pub(crate) fn audit_note(&self) -> Option<String> {
        match self {
            Self::ServerConfirmed { evidence, .. } => Some(evidence.audit_note()),
            Self::StepUpProof { proof_ref, .. } => Some(format!("proof={proof_ref}")),
            #[cfg(test)]
            Self::StepUpVerified => Some("proof=step-up-verified".to_owned()),
            _ => None,
        }
    }
}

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
            kind: PrincipalKind::ServiceAccount,
            roles: crate::access::all_builtin_roles(Realm::Console),
            token_scopes: None,
            sponsor: None,
            confirmation: hdr_confirm,
        });
    }
    security
        .principal_for_token(token, AuthPlane::Console)
        .map(|id| configured_context(id, AuthPlane::Console, headers))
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
            kind: PrincipalKind::ServiceAccount,
            roles: vec![crate::access::PLATFORM_OPERATOR_ROLE.into()],
            token_scopes: None,
            sponsor: None,
            confirmation: hdr_confirm,
        });
    }
    security
        .principal_for_token(token, AuthPlane::Operator)
        .map(|id| configured_context(id, AuthPlane::Operator, headers))
}

fn configured_context(
    id: &PrincipalIdentity,
    plane: AuthPlane,
    headers: &HeaderMap,
) -> AuthContext {
    AuthContext {
        principal_id: id.principal_id.clone(),
        tenant_id: id.tenant_id.clone(),
        plane,
        kind: id.kind,
        roles: id.roles.clone(),
        token_scopes: None,
        sponsor: None,
        confirmation: parse_confirm_assertion(headers, id.assurance.clone()),
    }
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
    let permission = grdr_proto::common::find_method(path)?.permission;
    let has_enrolment_header = headers.contains_key(ENROLL_HEADER);
    let token = if has_enrolment_header {
        single_header(headers, ENROLL_HEADER)?.trim()
    } else {
        bearer_token(headers)?
    };
    if !valid_bearer_token(token) || is_operator_credential(security, token) {
        return None;
    }
    let (principal_id, tenant_id, kind, roles) = if security
        .enroll_token
        .as_deref()
        .is_some_and(|expected| constant_time_eq(expected, token))
    {
        (
            "device-enroller",
            bootstrap_org.as_str(),
            PrincipalKind::ServiceAccount,
            vec!["owner".to_owned()],
        )
    } else if has_enrolment_header {
        let principal = security.principal_for_token(token, AuthPlane::Console)?;
        let catalogue = grdr_schema::access::catalogue().ok()?;
        let allowed = principal.roles.iter().any(|role| {
            catalogue.role(role).is_some_and(|builtin| {
                builtin.realm == Realm::Console
                    && builtin
                        .permissions
                        .iter()
                        .any(|perm| perm == crate::access::perm::DEVICE_ENROL || perm == permission)
            })
        });
        if !allowed {
            return None;
        }
        (
            principal.principal_id.as_str(),
            principal.tenant_id.as_str(),
            principal.kind,
            principal.roles.clone(),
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
        kind,
        roles,
        token_scopes: Some(vec![permission.into()]),
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    })
}

pub(crate) fn parse_confirm_assertion(
    headers: &HeaderMap,
    base: ConfirmAssertion,
) -> ConfirmAssertion {
    let nonce = headers
        .get(crate::confirm::NONCE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let typed_name = headers
        .get(crate::confirm::TYPED_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let has_plain_header = headers.contains_key(crate::confirm::CONFIRM_HEADER);

    if let Some(nonce) = nonce {
        let approval_key_registered =
            matches!(base, ConfirmAssertion::ApprovalKeyRegistered { .. });
        let step_up_ref = if base.is_step_up() {
            base.proof_ref().map(ToOwned::to_owned)
        } else {
            None
        };
        let step_up_meta = if base.is_step_up() {
            base.approval_proof()
        } else {
            None
        };
        return ConfirmAssertion::NonceSubmitted {
            nonce,
            typed_name,
            step_up_ref,
            step_up_meta,
            approval_key_registered,
        };
    }

    if base.is_step_up() {
        return base;
    }

    if matches!(base, ConfirmAssertion::ApprovalKeyRegistered { .. }) {
        return ConfirmAssertion::ApprovalKeyRegistered { confirmed: false };
    }

    if has_plain_header {
        return ConfirmAssertion::PlainHeaderOnly;
    }

    match base {
        ConfirmAssertion::ConfirmedIntent => ConfirmAssertion::ConfirmedIntent,
        _ => ConfirmAssertion::None,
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
    let existing = std::mem::replace(&mut ctx.confirmation, ConfirmAssertion::None);
    ctx.confirmation = existing.with_approval_key_registered();
    if crate::confirm::is_preview_request(request.headers())
        || !request.headers().contains_key(crate::step_up::PROOF_HEADER)
    {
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
        let chal = parts
            .headers
            .get(crate::step_up::CHALLENGE_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("challenge");
        let digest = sha256_hex(chal.as_bytes());
        let short = digest.get(..12).unwrap_or(digest.as_str());
        let existing = std::mem::replace(&mut ctx.confirmation, ConfirmAssertion::None);
        // Unattested CLI Ed25519 keys are copyable files, so cap at G1 and mark backup-eligible.
        ctx.confirmation = existing.with_step_up_proof(ApprovalProofMeta {
            proof_ref: format!("ed25519:{short}"),
            proven_grade: grdr_model::ApprovalGrade::G1,
            backup_eligible: true,
        });
    }
    Ok((
        ctx,
        Request::from_parts(parts, axum::body::Body::from(bytes)),
    ))
}
