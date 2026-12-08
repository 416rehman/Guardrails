// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Step-up proof. No token, shared or per principal, ever counts as step-up. A person who must
//! prove they are present asks for a single-use challenge, signs it with the approval key
//! registered for their own principal, and sends the proof with the one request it covers. The
//! proof is bound to the principal, the challenge, the HTTP method, the path, the `If-Match`
//! revision and the SHA-256 of the request body, so it cannot be replayed on another operation,
//! another version of the resource or the same route with different content.

use axum::Json;
use axum::extract::Extension;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use grdr_crypto::{constant_time_eq, encode_lower_hex, fill_random, verify_bytes};
use grdr_model::error::CODE_POLICY_DENIED;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::{AuthContext, AuthLayerState, AuthPlane, ConfirmAssertion};
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::routes::gitops::api_error_json_response;
use crate::routes::gitops::binding::invalid_arg;
use crate::routes::rest::authz::{
    ActorRule, AssuranceRule, PlaneRule, RestPolicy, authorize_rest, permission_err,
};
use crate::store::AppState;
use crate::store::kv::{DurableKv, Expect, KvError};

pub const CHALLENGE_HEADER: &str = "x-grdr-step-up-challenge";
pub const PROOF_HEADER: &str = "x-grdr-step-up-proof";
pub(crate) const STEP_UP_DOMAIN: &str = "grdr.step-up.v1";
pub const CODE_STEP_UP_KEY: &str = "GRDR-AUTH-0003";
const NS_STEP_UP: &str = "step_up_challenges";
const NONCE_BYTES: usize = 32;
const CONSOLE_CHALLENGE_POLICY: RestPolicy = RestPolicy {
    scope: "step-up:challenge",
    alt_scope: None,
    assurance: AssuranceRule::None,
    actor: ActorRule::HumanOnly,
    plane: PlaneRule::ConsoleOnly,
};
const OPERATOR_CHALLENGE_POLICY: RestPolicy = RestPolicy {
    scope: "operator:write",
    alt_scope: Some("operator:step-up"),
    assurance: AssuranceRule::None,
    actor: ActorRule::HumanOnly,
    plane: PlaneRule::OperatorOnly,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
enum ChallengeSlot {
    Issued { nonce: String, expires_unix: i64 },
    Spent,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeOut {
    pub challenge: String,
    pub expires_unix: i64,
}

/// What a proof covers besides the principal and the challenge.
#[derive(Debug, Clone, Copy)]
pub struct ProofScope<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub if_match: &'a str,
    pub body_sha256: &'a str,
}

pub fn require_step_up(auth: &AuthContext) -> Result<(), ApiError> {
    match auth.confirmation {
        ConfirmAssertion::StepUpVerified
        | ConfirmAssertion::StepUpProof { .. }
        | ConfirmAssertion::ServerConfirmed {
            step_up_ref: Some(_),
            ..
        } => Ok(()),
        ConfirmAssertion::ApprovalKeyRegistered { .. }
        | ConfirmAssertion::ServerConfirmed {
            approval_key_registered: true,
            step_up_ref: None,
            ..
        } => Err(permission_err(
            CODE_POLICY_DENIED,
            "STEP_UP_REQUIRED",
            "Request a challenge at POST /v1/step-up:challenge and sign it with your approval key.",
            "Send the challenge in X-Grdr-Step-Up-Challenge and the signature in X-Grdr-Step-Up-Proof.",
        )),
        ConfirmAssertion::None
        | ConfirmAssertion::ConfirmedIntent
        | ConfirmAssertion::PlainHeaderOnly
        | ConfirmAssertion::ServerConfirmed {
            step_up_ref: None,
            approval_key_registered: false,
            ..
        } => Err(approval_key_required(
            ConnectCode::PermissionDenied,
            auth.plane,
        )),
    }
}

fn approval_key_required(code: ConnectCode, plane: AuthPlane) -> ApiError {
    let message = match plane {
        AuthPlane::Operator => {
            "Register step_up_public_key for your Operator principal in --principals-file to enable step-up."
        }
        AuthPlane::Console | AuthPlane::Device => {
            "Register step_up_public_key for your Console principal in --principals-file to enable step-up."
        }
    };
    ApiError::new(ApiErrorInner {
        code,
        grdr_code: CODE_STEP_UP_KEY.into(),
        reason: "STEP_UP_KEY_NOT_REGISTERED".into(),
        class: grdr_proto::common::ErrorClass::Permission,
        message: message.into(),
        fix: "Load the principals file with --principals-file or GRDR_PRINCIPALS_FILE and sign in with the configured principal.".into(),
        metadata: Default::default(),
    })
}

/// A fresh random challenge value.
pub fn new_nonce() -> Result<String, ApiError> {
    let mut raw = [0u8; NONCE_BYTES];
    fill_random(&mut raw).map_err(|e| invalid_arg("ENTROPY_FAILURE", &e.to_string()))?;
    Ok(encode_lower_hex(&raw))
}

/// The bytes the principal signs for one request.
pub fn proof_payload(principal_id: &str, nonce: &str, scope: ProofScope<'_>) -> Vec<u8> {
    format!(
        "{principal_id}|{nonce}|{}|{}|{}|{}",
        scope.method, scope.path, scope.if_match, scope.body_sha256
    )
    .into_bytes()
}

fn slot_key(auth: &AuthContext) -> String {
    let plane = match auth.plane {
        AuthPlane::Console => "console",
        AuthPlane::Operator => "operator",
        AuthPlane::Device => "device",
    };
    format!("{plane}/{}/{}", auth.tenant_id, auth.principal_id)
}

/// Gives the principal a challenge, replacing any it was holding.
pub fn issue_challenge(
    kv: &DurableKv,
    lifetime_secs: u64,
    auth: &AuthContext,
) -> Result<ChallengeOut, ApiError> {
    let nonce = new_nonce()?;
    let lifetime = i64::try_from(lifetime_secs).unwrap_or(i64::MAX);
    let expires_unix = Timestamp::now().as_second().saturating_add(lifetime);
    let slot = ChallengeSlot::Issued {
        nonce: nonce.clone(),
        expires_unix,
    };
    kv.put(NS_STEP_UP, &slot_key(auth), Expect::Any, &slot)?;
    Ok(ChallengeOut {
        challenge: nonce,
        expires_unix,
    })
}

/// True when the headers carry a challenge issued to this principal that is still unspent and
/// unexpired, and a signature over this request made with the principal's registered key. The
/// challenge is spent whether or not the signature holds.
pub fn proves_step_up(
    kv: &DurableKv,
    auth: &AuthContext,
    public_key_b64: &str,
    headers: &HeaderMap,
    scope: ProofScope<'_>,
) -> bool {
    let (Some(nonce), Some(proof)) = (
        header_text(headers, CHALLENGE_HEADER),
        header_text(headers, PROOF_HEADER),
    ) else {
        return false;
    };
    let key = slot_key(auth);
    let Ok(Some(stored)) = kv.get::<ChallengeSlot>(NS_STEP_UP, &key) else {
        return false;
    };
    let ChallengeSlot::Issued {
        nonce: issued,
        expires_unix,
    } = &stored.value
    else {
        return false;
    };
    // Spend any unspent issued slot before checking nonce or expiry so mismatched attempts cannot
    // preserve a live challenge across retries.
    match kv.put(
        NS_STEP_UP,
        &key,
        Expect::Version(stored.version),
        &ChallengeSlot::Spent,
    ) {
        Ok(_) => {}
        Err(KvError::Mismatch { .. } | KvError::Storage(_)) => return false,
    }
    if *expires_unix <= Timestamp::now().as_second()
        || !constant_time_eq(issued.as_bytes(), nonce.as_bytes())
    {
        return false;
    }
    verify_bytes(
        public_key_b64,
        STEP_UP_DOMAIN,
        &proof_payload(&auth.principal_id, nonce, scope),
        proof,
    )
    .is_ok()
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    crate::auth::single_header(headers, name)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Console `POST /v1/step-up:challenge`
pub async fn post_step_up_challenge(
    axum::extract::State(state): axum::extract::State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(auth_state): Extension<AuthLayerState>,
) -> Response {
    handle_step_up_challenge(state, auth, auth_state, CONSOLE_CHALLENGE_POLICY)
}

/// Operator `POST /v1/step-up:challenge`
pub async fn post_operator_step_up_challenge(
    axum::extract::State(state): axum::extract::State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(auth_state): Extension<AuthLayerState>,
) -> Response {
    handle_step_up_challenge(state, auth, auth_state, OPERATOR_CHALLENGE_POLICY)
}

fn handle_step_up_challenge(
    state: AppState,
    auth: AuthContext,
    auth_state: AuthLayerState,
    policy: RestPolicy,
) -> Response {
    if let Err(err) = authorize_rest(&auth, policy) {
        return api_error_json_response(&err);
    }
    if !auth_state
        .security
        .step_up_public_keys
        .contains_key(&auth.principal_id)
    {
        return api_error_json_response(&approval_key_required(
            ConnectCode::FailedPrecondition,
            auth.plane,
        ));
    }
    let lifetime = state.limits.server.rest.step_up_challenge_secs;
    let kv = if auth.plane == AuthPlane::Operator {
        &state.operator_kv
    } else {
        &state.kv
    };
    match issue_challenge(kv, lifetime, &auth) {
        Ok(challenge) => (StatusCode::OK, Json(json!({ "challenge": challenge }))).into_response(),
        Err(err) => api_error_json_response(&err),
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;
    use grdr_crypto::{SigningKeypair, sha256_digest};

    use super::*;
    use crate::auth::{AuthPlane, ConfirmAssertion};

    fn principal() -> AuthContext {
        AuthContext {
            principal_id: "dpo".into(),
            tenant_id: "org-1".into(),
            plane: AuthPlane::Console,
            scopes: vec!["*".into()],
            confirmation: ConfirmAssertion::ConfirmedIntent,
        }
    }

    fn key() -> SigningKeypair {
        SigningKeypair::from_seed(sha256_digest(b"dpo"))
    }

    fn headers(nonce: &str, signer: &SigningKeypair, scope: ProofScope<'_>) -> HeaderMap {
        let proof = signer.sign_bytes(STEP_UP_DOMAIN, &proof_payload("dpo", nonce, scope));
        let mut map = HeaderMap::new();
        map.insert(CHALLENGE_HEADER, HeaderValue::from_str(nonce).unwrap());
        map.insert(PROOF_HEADER, HeaderValue::from_str(&proof).unwrap());
        map
    }

    const SCOPE: ProofScope<'static> = ProofScope {
        method: "POST",
        path: "/v1/policy-changes/a:approve",
        if_match: "\"3\"",
        body_sha256: "aa",
    };

    #[test]
    fn a_proof_is_single_use_and_bound_to_its_request() {
        let kv = DurableKv::new(None).unwrap();
        let auth = principal();
        let public = key().public_key_b64();

        let issued = issue_challenge(&kv, 60, &auth).unwrap();
        let good = headers(&issued.challenge, &key(), SCOPE);
        assert!(proves_step_up(&kv, &auth, &public, &good, SCOPE));
        assert!(
            !proves_step_up(&kv, &auth, &public, &good, SCOPE),
            "second use"
        );

        for wrong in [
            ProofScope {
                method: "DELETE",
                ..SCOPE
            },
            ProofScope {
                path: "/v1/policy-changes/b:approve",
                ..SCOPE
            },
            ProofScope {
                if_match: "\"4\"",
                ..SCOPE
            },
            ProofScope {
                body_sha256: "bb",
                ..SCOPE
            },
        ] {
            let issued = issue_challenge(&kv, 60, &auth).unwrap();
            let proof_for_original = headers(&issued.challenge, &key(), SCOPE);
            assert!(!proves_step_up(
                &kv,
                &auth,
                &public,
                &proof_for_original,
                wrong
            ));
        }
    }

    #[test]
    fn expired_foreign_and_missing_proofs_are_refused() {
        let kv = DurableKv::new(None).unwrap();
        let auth = principal();
        let public = key().public_key_b64();

        let expired = issue_challenge(&kv, 0, &auth).unwrap();
        let late = headers(&expired.challenge, &key(), SCOPE);
        assert!(!proves_step_up(&kv, &auth, &public, &late, SCOPE));

        let issued = issue_challenge(&kv, 60, &auth).unwrap();
        let foreign = SigningKeypair::from_seed(sha256_digest(b"someone else"));
        let forged = headers(&issued.challenge, &foreign, SCOPE);
        assert!(!proves_step_up(&kv, &auth, &public, &forged, SCOPE));

        assert!(!proves_step_up(
            &kv,
            &auth,
            &public,
            &HeaderMap::new(),
            SCOPE
        ));
    }
}
