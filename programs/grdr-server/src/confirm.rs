// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Server-checked confirmation nonces, typed target checks, and quorum passkey enforcement
//! (`docs/design/18`, `21`, `23`, D-30, D-31).

use std::collections::BTreeMap;

use axum::http::HeaderMap;
use grdr_crypto::{encode_lower_hex, sha256_digest};
use grdr_proto::common::{ConfirmClass, ErrorClass, MethodDescriptor};
use jiff::Timestamp;

use crate::auth::{AuthContext, constant_time_eq, random_csprng_hex};
use crate::confirm_targets::{
    ConfirmNonceRecord, ConfirmPreviewOut, ConfirmRequirement, confirm_class_wire, confirm_kv_key,
    confirm_requirement, plane_kv, plane_label, preview_json_response,
};
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_INTERNAL, ConnectCode,
};
use crate::store::AppState;
use crate::store::kv::Expect;

pub const CONFIRM_HEADER: &str = "x-grdr-confirm";
pub const PREVIEW_HEADER: &str = "x-grdr-confirm-preview";
pub const NONCE_HEADER: &str = "x-grdr-confirm-nonce";
pub const TYPED_HEADER: &str = "x-grdr-confirm-typed";

pub const CODE_CONFIRM_CONSEQUENCE_REQUIRED: &str = "GRDR-AUTH-0007";
pub const CODE_CONFIRM_TYPED_REQUIRED: &str = "GRDR-AUTH-0008";
pub const CODE_CONFIRM_PROPOSE_REQUIRED: &str = "GRDR-AUTH-0009";
pub const CODE_CONFIRM_QUORUM_REQUIRED: &str = "GRDR-AUTH-0010";
pub const CODE_CONFIRM_NONCE_INVALID: &str = "GRDR-AUTH-0011";
pub const CODE_CONFIRM_TYPED_MISMATCH: &str = "GRDR-AUTH-0012";

pub(crate) const NS_CONFIRM_NONCES: &str = "confirm_nonces";

/// Request-side hook resolved via the typed Connect message instead of per-method branches.
pub(crate) trait ConfirmRequestTarget {
    fn preview_summary(&self, desc: &MethodDescriptor) -> String {
        format!("Confirm {} action", desc.method)
    }

    fn expected_typed_name(&self) -> Option<String> {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedConfirmEvidence {
    pub confirm_class: String,
    pub nonce_id: Option<String>,
    pub request_digest: String,
    pub typed_name: Option<String>,
    pub proof_ref: Option<String>,
}

pub(crate) enum ConfirmGateOutcome {
    Proceed(Option<VerifiedConfirmEvidence>),
    Preview(ConfirmPreviewOut),
}

impl VerifiedConfirmEvidence {
    pub(crate) fn audit_note(&self) -> String {
        let short_dig: String = self.request_digest.chars().take(12).collect();
        let mut parts = vec![format!("class={}", self.confirm_class)];
        if let Some(nonce) = &self.nonce_id {
            parts.push(format!("nonce={nonce}"));
        }
        if let Some(typed) = &self.typed_name {
            parts.push(format!("typed={typed}"));
        }
        if let Some(proof) = &self.proof_ref {
            parts.push(format!("proof={proof}"));
        }
        parts.push(format!("digest={short_dig}"));
        parts.join(" ")
    }
}

pub(crate) fn is_preview_request(headers: &HeaderMap) -> bool {
    headers
        .get(PREVIEW_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| matches!(raw.trim().to_ascii_lowercase().as_str(), "true" | "1"))
}

fn validation_err(
    grdr_code: &str,
    reason: &str,
    message: impl Into<String>,
    fix: &str,
    metadata: BTreeMap<String, String>,
) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: grdr_code.to_owned(),
        reason: reason.to_owned(),
        class: ErrorClass::Validation,
        message: message.into(),
        fix: fix.to_owned(),
        metadata,
    })
}

fn confirm_required_err(req: ConfirmRequirement, method: &str, class: ConfirmClass) -> ApiError {
    validation_err(
        req.grdr_code,
        req.reason,
        format!(
            "Confirmation required for {method} ({}).",
            confirm_class_wire(class)
        ),
        req.fix,
        BTreeMap::from([(
            "confirm_class".to_owned(),
            confirm_class_wire(class).to_owned(),
        )]),
    )
}

fn invalid_nonce_err(message: &str) -> ApiError {
    validation_err(
        CODE_CONFIRM_NONCE_INVALID,
        "CONFIRMATION_NONCE_INVALID",
        message,
        "Request a fresh preview with X-Grdr-Confirm-Preview: true and retry.",
        BTreeMap::new(),
    )
}

fn typed_mismatch_err() -> ApiError {
    validation_err(
        CODE_CONFIRM_TYPED_MISMATCH,
        "TYPED_CONFIRMATION_MISMATCH",
        "Typed confirmation text does not match the expected target for this action.",
        "Type the exact expected target phrase returned by the preview.",
        BTreeMap::new(),
    )
}

/// Fast-path gate invoked before body deserialization so unconfirmed calls fail closed immediately.
pub(crate) fn precheck_rpc_confirmation(
    desc: &MethodDescriptor,
    auth: &AuthContext,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let req = confirm_requirement(desc.confirm);
    if !req.is_required() {
        return Ok(());
    }
    if req.requires_quorum_passkey() && !auth.confirmation.is_step_up() {
        return Err(confirm_required_err(req, desc.method, desc.confirm));
    }
    if req.requires_nonce() && !is_preview_request(headers) {
        if auth.confirmation.nonce().is_none() {
            return Err(confirm_required_err(req, desc.method, desc.confirm));
        }
        if req.requires_typed_target() && auth.confirmation.typed_name().is_none() {
            return Err(confirm_required_err(req, desc.method, desc.confirm));
        }
    }
    Ok(())
}

/// Enforces `ConfirmClass` requirements against the canonical decoded request payload.
pub(crate) fn enforce_rpc_confirmation<Req: ConfirmRequestTarget>(
    state: &AppState,
    auth: &AuthContext,
    desc: &MethodDescriptor,
    headers: &HeaderMap,
    canonical_bytes: &[u8],
    req_msg: &Req,
) -> Result<ConfirmGateOutcome, ApiError> {
    let class = desc.confirm;
    let requirement = confirm_requirement(class);
    let now_sec = Timestamp::now().as_second();
    if is_preview_request(headers) {
        if !requirement.is_required() {
            return Err(validation_err(
                CODE_API_BAD_REQUEST,
                "CONFIRM_PREVIEW_NOT_REQUIRED",
                format!("{} does not require confirmation preview.", desc.method),
                "Submit the request without X-Grdr-Confirm-Preview.",
                BTreeMap::new(),
            ));
        }
        let preview = issue_preview_at(
            state,
            auth,
            class,
            desc.method,
            canonical_bytes,
            req_msg.expected_typed_name(),
            req_msg.preview_summary(desc),
            now_sec,
        )?;
        return Ok(ConfirmGateOutcome::Preview(preview));
    }

    if !requirement.is_required() {
        return Ok(ConfirmGateOutcome::Proceed(None));
    }

    let request_digest = encode_lower_hex(&sha256_digest(canonical_bytes));
    if requirement.requires_quorum_passkey() {
        if !auth.confirmation.is_step_up() {
            return Err(confirm_required_err(requirement, desc.method, class));
        }
        let proof_ref = auth
            .confirmation
            .proof_ref()
            .unwrap_or("step-up-verified")
            .to_owned();
        return Ok(ConfirmGateOutcome::Proceed(Some(VerifiedConfirmEvidence {
            confirm_class: confirm_class_wire(class).to_owned(),
            nonce_id: None,
            request_digest,
            typed_name: None,
            proof_ref: Some(proof_ref),
        })));
    }

    verify_and_consume_nonce_at(
        state,
        auth,
        class,
        requirement,
        desc.method,
        canonical_bytes,
        req_msg.expected_typed_name(),
        now_sec,
    )
    .map(|ev| ConfirmGateOutcome::Proceed(Some(ev)))
}

pub(crate) fn try_preview_rpc<Req: ConfirmRequestTarget>(
    state: &AppState,
    auth: &AuthContext,
    desc: &MethodDescriptor,
    headers: &HeaderMap,
    canonical_bytes: &[u8],
    req_msg: &Req,
) -> Option<Result<axum::response::Response, ApiError>> {
    if !is_preview_request(headers) {
        return None;
    }
    Some(
        match enforce_rpc_confirmation(state, auth, desc, headers, canonical_bytes, req_msg) {
            Ok(ConfirmGateOutcome::Preview(preview)) => Ok(preview_json_response(&preview)),
            Ok(ConfirmGateOutcome::Proceed(_)) => Ok(preview_json_response(&ConfirmPreviewOut {
                nonce: None,
                confirm_class: confirm_class_wire(desc.confirm).to_owned(),
                method: desc.method.to_owned(),
                request_digest: encode_lower_hex(&sha256_digest(canonical_bytes)),
                expected_typed_name: req_msg.expected_typed_name(),
                summary: req_msg.preview_summary(desc),
                expires_in_secs: None,
            })),
            Err(err) => Err(err),
        },
    )
}

pub(crate) fn verify_rpc_execution<Req: ConfirmRequestTarget>(
    state: &AppState,
    auth: &AuthContext,
    desc: &MethodDescriptor,
    headers: &HeaderMap,
    canonical_bytes: &[u8],
    req_msg: &Req,
) -> Result<Option<VerifiedConfirmEvidence>, ApiError> {
    match enforce_rpc_confirmation(state, auth, desc, headers, canonical_bytes, req_msg)? {
        ConfirmGateOutcome::Proceed(ev) => Ok(ev),
        ConfirmGateOutcome::Preview(_) => {
            Err(invalid_nonce_err("Preview cannot execute a mutation."))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn issue_preview_at(
    state: &AppState,
    auth: &AuthContext,
    class: ConfirmClass,
    method: &str,
    canonical_bytes: &[u8],
    expected_typed: Option<String>,
    summary: String,
    now_sec: i64,
) -> Result<ConfirmPreviewOut, ApiError> {
    let request_digest = encode_lower_hex(&sha256_digest(canonical_bytes));
    let requirement = confirm_requirement(class);
    let clean_typed = expected_typed
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if requirement.requires_typed_target() && clean_typed.is_none() {
        return Err(ApiError::new(ApiErrorInner {
            code: ConnectCode::InvalidArgument,
            grdr_code: CODE_API_BAD_REQUEST.into(),
            reason: "TYPED_TARGET_MISSING".into(),
            class: ErrorClass::Validation,
            message: format!("Target identifier required for {method} preview."),
            fix: "Provide a valid target resource identifier in the request.".into(),
            metadata: BTreeMap::new(),
        }));
    }
    if !requirement.requires_nonce() {
        return Ok(ConfirmPreviewOut {
            nonce: None,
            confirm_class: confirm_class_wire(class).to_owned(),
            method: method.to_owned(),
            request_digest,
            expected_typed_name: clean_typed,
            summary,
            expires_in_secs: None,
        });
    }

    let ttl_secs = state.limits.server.rest.confirmation_nonce_secs;
    let ttl_i64 = i64::try_from(ttl_secs).unwrap_or(i64::MAX);
    let nonce_hex =
        random_csprng_hex("grdr-confirm-nonce", method.as_bytes()).ok_or_else(|| {
            ApiError::new(ApiErrorInner {
                code: ConnectCode::Internal,
                grdr_code: CODE_API_INTERNAL.into(),
                reason: "CONFIRM_RNG_FAILURE".into(),
                class: ErrorClass::Internal,
                message: "Unable to issue confirmation nonce.".into(),
                fix: "Retry the preview request.".into(),
                metadata: BTreeMap::new(),
            })
        })?;
    let nonce = format!("cn_{nonce_hex}");
    let record = ConfirmNonceRecord {
        nonce: nonce.clone(),
        plane: plane_label(auth.plane).to_owned(),
        tenant_id: auth.tenant_id.clone(),
        principal_id: auth.principal_id.clone(),
        method: method.to_owned(),
        confirm_class: confirm_class_wire(class).to_owned(),
        request_digest: request_digest.clone(),
        expected_typed: clean_typed.clone(),
        summary: summary.clone(),
        issued_at_sec: now_sec,
        expires_at_sec: now_sec.saturating_add(ttl_i64),
        consumed: false,
    };
    let kv = plane_kv(state, auth.plane);
    kv.put(
        NS_CONFIRM_NONCES,
        &confirm_kv_key(auth.plane, &nonce),
        Expect::Absent,
        &record,
    )?;

    Ok(ConfirmPreviewOut {
        nonce: Some(nonce),
        confirm_class: record.confirm_class,
        method: record.method,
        request_digest,
        expected_typed_name: clean_typed,
        summary,
        expires_in_secs: Some(ttl_secs),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_and_consume_nonce_at(
    state: &AppState,
    auth: &AuthContext,
    class: ConfirmClass,
    requirement: ConfirmRequirement,
    method: &str,
    canonical_bytes: &[u8],
    server_expected_typed: Option<String>,
    now_sec: i64,
) -> Result<VerifiedConfirmEvidence, ApiError> {
    let Some(nonce) = auth.confirmation.nonce() else {
        return Err(confirm_required_err(requirement, method, class));
    };
    let kv = plane_kv(state, auth.plane);
    let key = confirm_kv_key(auth.plane, nonce);
    let Some(versioned) = kv.get::<ConfirmNonceRecord>(NS_CONFIRM_NONCES, &key)? else {
        return Err(invalid_nonce_err("Confirmation nonce is unknown."));
    };
    let record = &versioned.value;
    if record.consumed {
        return Err(invalid_nonce_err(
            "Confirmation nonce has already been used.",
        ));
    }
    if now_sec > record.expires_at_sec {
        return Err(invalid_nonce_err("Confirmation nonce has expired."));
    }
    if record.plane != plane_label(auth.plane)
        || record.tenant_id != auth.tenant_id
        || record.principal_id != auth.principal_id
        || record.method != method
        || record.confirm_class != confirm_class_wire(class)
    {
        return Err(invalid_nonce_err(
            "Confirmation nonce does not match caller, method, or confirmation class.",
        ));
    }
    let request_digest = encode_lower_hex(&sha256_digest(canonical_bytes));
    if !constant_time_eq(&record.request_digest, &request_digest) {
        return Err(invalid_nonce_err(
            "Request body does not match the previewed request digest.",
        ));
    }

    let verified_typed = if requirement.requires_typed_target() {
        let expected = server_expected_typed
            .or_else(|| record.expected_typed.clone())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid_nonce_err("Typed confirmation target could not be resolved."))?;
        let Some(supplied) = auth.confirmation.typed_name() else {
            return Err(confirm_required_err(requirement, method, class));
        };
        let supplied_trimmed = supplied.trim();
        if supplied_trimmed.is_empty() {
            return Err(confirm_required_err(requirement, method, class));
        }
        if !constant_time_eq(supplied_trimmed, &expected) {
            return Err(typed_mismatch_err());
        }
        Some(supplied_trimmed.to_owned())
    } else {
        None
    };

    let mut consumed_rec = record.clone();
    consumed_rec.consumed = true;
    let updated = kv.replace_if_unchanged(NS_CONFIRM_NONCES, &key, &versioned, consumed_rec)?;
    if !updated {
        return Err(invalid_nonce_err(
            "Confirmation nonce was already consumed.",
        ));
    }

    Ok(VerifiedConfirmEvidence {
        confirm_class: record.confirm_class.clone(),
        nonce_id: Some(nonce.to_owned()),
        request_digest,
        typed_name: verified_typed,
        proof_ref: auth.confirmation.proof_ref().map(ToOwned::to_owned),
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{HeaderMap, Method, Request};
    use grdr_proto::common::{ConfirmClass, find_method};
    use tower::ServiceExt as _;

    use super::{NONCE_HEADER, PREVIEW_HEADER, TYPED_HEADER};
    use crate::confirm_targets::ConfirmPreviewOut;

    pub(crate) async fn preview_confirm_headers(
        app: &Router,
        method: Method,
        uri: &str,
        src_headers: &HeaderMap,
        body: &[u8],
    ) -> Vec<(&'static str, String)> {
        if matches!(method, Method::GET | Method::HEAD) {
            return Vec::new();
        }
        let (rpc_path, _) = uri.split_once('?').unwrap_or((uri, ""));
        if let Some(desc) = find_method(rpc_path)
            && matches!(
                desc.confirm,
                ConfirmClass::Unspecified | ConfirmClass::None | ConfirmClass::Quorum
            )
        {
            return Vec::new();
        }
        let mut builder = Request::builder().method(method).uri(uri);
        for name in [
            "authorization",
            "cookie",
            "host",
            "origin",
            "referer",
            "sec-fetch-site",
            "x-grdr-csrf",
            "connect-protocol-version",
            "content-type",
        ] {
            if let Some(val) = src_headers.get(name) {
                builder = builder.header(name, val);
            }
        }
        let Ok(req) = builder
            .header(PREVIEW_HEADER, "true")
            .body(Body::from(body.to_vec()))
        else {
            return Vec::new();
        };
        let Ok(resp) = app.clone().oneshot(req).await;
        if !resp.status().is_success() {
            return Vec::new();
        }
        let Ok(bytes) = to_bytes(resp.into_body(), 65_536).await else {
            return Vec::new();
        };
        let Ok(out) = serde_json::from_slice::<ConfirmPreviewOut>(&bytes) else {
            return Vec::new();
        };
        let mut out_headers = Vec::new();
        if let Some(nonce) = out.nonce {
            out_headers.push((NONCE_HEADER, nonce));
        }
        if let Some(typed) = out.expected_typed_name {
            out_headers.push((TYPED_HEADER, typed));
        }
        out_headers
    }

    pub(crate) fn pair_headers<'a>(pairs: &[(&'a str, &'a str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            if let (Ok(name), Ok(val)) = (
                axum::http::header::HeaderName::from_bytes(k.as_bytes()),
                axum::http::HeaderValue::from_str(v),
            ) {
                map.append(name, val);
            }
        }
        map
    }
}
