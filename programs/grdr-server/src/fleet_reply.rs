// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Signed device check-in replies (`D-22`, design 22 section 4.4): a short-lived response key,
//! certified by the fleet key, signs the reply bytes and proves the HTTP response. The fleet key
//! itself never signs a reply.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{SHA256_DIGEST_LEN, SigningKeypair};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_proto::common::ErrorClass;
use grdr_wire::WireError;
use grdr_wire::checkin_reply::sign_checkin_reply;
use grdr_wire::fleet_response::{
    HEADER_CHECKIN_SIGNATURE, HEADER_CONTENT_DIGEST, HEADER_REQUEST_BINDING, HEADER_RESPONSE_CERT,
    HEADER_SERVER_TIME, HEADER_SIGNATURE, HEADER_SIGNATURE_INPUT, ResponseKeyCertificate,
    is_valid_rfc9421_token, max_response_cert_lifetime_s, sign_response,
};
use grdr_wire::limits::embedded_limits;
use jiff::Timestamp;
use uuid::Uuid;

use crate::connect_codec::extract_request_id;
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_INTERNAL, ConnectCode, WireEncoding, encode_connect_error,
};
use crate::store::AppState;

const DEPLOYMENT_ID_FILE: &str = "deployment.id";

/// Issues the response keys that sign check-in replies and signs each reply.
pub(crate) struct FleetReplySigner {
    deployment_id: String,
    lease: Mutex<Option<ResponseKeyLease>>,
}

struct ResponseKeyLease {
    key: SigningKeypair,
    cert: ResponseKeyCertificate,
    cert_header_b64: String,
}

/// What a device sent to bind the reply to its request.
pub(crate) enum RequestBinding {
    Bound(String),
    Unbound,
}

/// Every header that proves one check-in reply to a device. The transport proof exists only when
/// the request carried a binding.
struct ReplyProof {
    checkin_signature_b64: String,
    response_cert_b64: String,
    transport: Option<TransportProof>,
}

struct TransportProof {
    content_digest: String,
    signature_input: String,
    signature: String,
    server_time_unix_s: i64,
}

impl FleetReplySigner {
    pub(crate) fn new(deployment_id: String) -> Self {
        Self {
            deployment_id,
            lease: Mutex::new(None),
        }
    }

    pub(crate) fn deployment_id(&self) -> &str {
        &self.deployment_id
    }

    fn prove(
        &self,
        fleet_key: &SigningKeypair,
        binding: &RequestBinding,
        body: &[u8],
        now_unix_s: i64,
    ) -> Result<ReplyProof, WireError> {
        let mut slot = self
            .lease
            .lock()
            .map_err(|_| WireError::Crypto("response key lease lock poisoned".into()))?;
        if slot
            .as_ref()
            .is_none_or(|lease| lease.needs_renewal(now_unix_s))
        {
            *slot = Some(self.issue_lease(fleet_key, now_unix_s)?);
        }
        let Some(lease) = slot.as_ref() else {
            return Err(WireError::Crypto("response key unavailable".into()));
        };
        let transport = match binding {
            RequestBinding::Bound(digest) => {
                let proof = sign_response(
                    &lease.key,
                    &lease.cert.response_key_id,
                    digest,
                    body,
                    now_unix_s,
                )?;
                Some(TransportProof {
                    content_digest: proof.content_digest,
                    signature_input: proof.signature_input,
                    signature: proof.signature,
                    server_time_unix_s: now_unix_s,
                })
            }
            RequestBinding::Unbound => None,
        };
        Ok(ReplyProof {
            checkin_signature_b64: sign_checkin_reply(&lease.key, body),
            response_cert_b64: lease.cert_header_b64.clone(),
            transport,
        })
    }

    fn issue_lease(
        &self,
        fleet_key: &SigningKeypair,
        now_unix_s: i64,
    ) -> Result<ResponseKeyLease, WireError> {
        let key = SigningKeypair::generate()
            .map_err(|e| WireError::Crypto(format!("response key generation failed: {e}")))?;
        let cert = ResponseKeyCertificate::issue(
            fleet_key,
            self.deployment_id.as_str(),
            self.deployment_id.as_str(),
            &key,
            now_unix_s,
            now_unix_s.saturating_add(max_response_cert_lifetime_s()?),
        )?;
        let cert_header_b64 = cert.to_header_b64()?;
        Ok(ResponseKeyLease {
            key,
            cert,
            cert_header_b64,
        })
    }
}

impl ResponseKeyLease {
    fn needs_renewal(&self, now_unix_s: i64) -> bool {
        let lifetime_s = self
            .cert
            .not_after_unix_s
            .saturating_sub(self.cert.not_before_unix_s);
        let renew_at_s = self
            .cert
            .not_before_unix_s
            .saturating_add(lifetime_s.checked_div(2).unwrap_or(0));
        now_unix_s >= renew_at_s
    }
}

impl ReplyProof {
    fn write_headers(&self, headers: &mut HeaderMap) -> Result<(), String> {
        let mut fields = vec![
            (HEADER_RESPONSE_CERT, self.response_cert_b64.clone()),
            (HEADER_CHECKIN_SIGNATURE, self.checkin_signature_b64.clone()),
        ];
        if let Some(transport) = &self.transport {
            fields.extend([
                (HEADER_CONTENT_DIGEST, transport.content_digest.clone()),
                (HEADER_SIGNATURE_INPUT, transport.signature_input.clone()),
                (HEADER_SIGNATURE, transport.signature.clone()),
                (HEADER_SERVER_TIME, transport.server_time_unix_s.to_string()),
            ]);
        }
        for (name, value) in fields {
            let name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| e.to_string())?;
            let value = HeaderValue::from_str(&value).map_err(|e| e.to_string())?;
            headers.insert(name, value);
        }
        Ok(())
    }
}

/// The deployment id that devices pin, generated once and kept in `dir`. A server with no state
/// directory is ephemeral and gets a fresh id each start, like its signing key.
pub(crate) fn load_or_create_deployment_id(dir: Option<&Path>) -> Result<String, CodedError> {
    let fresh = || format!("dep-{}", Uuid::now_v7().simple());
    let io_error = |detail: String| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Failed initializing the fleet deployment id: {detail}"),
            "Verify write permissions in the data or state directory.",
        )
    };
    let Some(dir) = dir else {
        return Ok(fresh());
    };
    let path = dir.join(DEPLOYMENT_ID_FILE);
    let staged = dir.join(format!("{DEPLOYMENT_ID_FILE}.{}", Uuid::now_v7().simple()));
    let id = fresh();
    std::fs::write(&staged, id.as_bytes()).map_err(|e| io_error(e.to_string()))?;
    let linked = std::fs::hard_link(&staged, &path);
    let _ = std::fs::remove_file(&staged);
    match linked {
        Ok(()) => Ok(id),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let stored = std::fs::read_to_string(&path).map_err(|e| io_error(e.to_string()))?;
            let id = stored.trim().to_owned();
            if is_valid_rfc9421_token(&id) {
                Ok(id)
            } else {
                Err(io_error(format!(
                    "{} holds an unusable deployment id",
                    path.display()
                )))
            }
        }
        Err(err) => Err(io_error(err.to_string())),
    }
}

/// The binding a device asked for: a base64 SHA-256 digest of its request signature.
pub(crate) fn request_binding(headers: &HeaderMap) -> RequestBinding {
    headers
        .get(HEADER_REQUEST_BINDING)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| {
            STANDARD
                .decode(v)
                .is_ok_and(|raw| raw.len() == SHA256_DIGEST_LEN)
        })
        .map_or(RequestBinding::Unbound, |v| {
            RequestBinding::Bound(v.to_owned())
        })
}

/// Sign a successful check-in `reply`, and prove it against the request when `binding` is set.
///
/// A failure to sign never falls back to an unsigned reply: the device would refuse it anyway,
/// and the operator needs the error.
pub(crate) async fn sign_checkin_response(
    state: &AppState,
    binding: &RequestBinding,
    reply: Response,
) -> Response {
    if !reply.status().is_success() {
        return reply;
    }
    let (mut parts, body) = reply.into_parts();
    let request_id = extract_request_id(&parts.headers);
    let signing_failed = |detail: String| {
        encode_connect_error(
            WireEncoding::Json,
            &request_id,
            &ApiError::new(ApiErrorInner {
                code: ConnectCode::Internal,
                grdr_code: CODE_API_INTERNAL.into(),
                reason: "CHECKIN_REPLY_UNSIGNED".into(),
                class: ErrorClass::Internal,
                message: format!("Check-in reply could not be signed: {detail}"),
                fix: "Inspect the server fleet signing key and logs.".into(),
                metadata: BTreeMap::new(),
            }),
        )
    };
    let max_reply_bytes = match embedded_limits() {
        Ok(limits) => limits.max_frame_bytes,
        Err(err) => return signing_failed(err.to_string()),
    };
    let bytes = match to_bytes(body, max_reply_bytes).await {
        Ok(bytes) => bytes,
        Err(err) => return signing_failed(err.to_string()),
    };
    let proof = match state.fleet_replies.prove(
        &state.signing_key,
        binding,
        &bytes,
        Timestamp::now().as_second(),
    ) {
        Ok(proof) => proof,
        Err(err) => return signing_failed(err.to_string()),
    };
    if let Err(err) = proof.write_headers(&mut parts.headers) {
        return signing_failed(err);
    }
    Response::from_parts(parts, Body::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_key_id(proof: &ReplyProof) -> String {
        ResponseKeyCertificate::from_header_b64(&proof.response_cert_b64)
            .expect("certificate header")
            .response_key_id
    }

    #[test]
    fn response_key_is_reused_then_renewed_before_it_expires() {
        let fleet_key = SigningKeypair::generate().expect("fleet key");
        let signer = FleetReplySigner::new("dep-test".to_owned());
        let binding = RequestBinding::Bound("binding".to_owned());
        let prove = |now_s: i64| {
            signer
                .prove(&fleet_key, &binding, b"body", now_s)
                .expect("proof")
        };
        let half_lifetime_s = max_response_cert_lifetime_s().expect("limits") / 2;

        let first = prove(1_000);
        assert_eq!(
            first.transport.as_ref().map(|t| t.server_time_unix_s),
            Some(1_000)
        );
        assert_eq!(
            response_key_id(&prove(1_000 + half_lifetime_s - 1)),
            response_key_id(&first)
        );
        assert_ne!(
            response_key_id(&prove(1_000 + half_lifetime_s)),
            response_key_id(&first)
        );
    }

    #[test]
    fn an_unbound_request_still_gets_the_body_signature_and_certificate() {
        let fleet_key = SigningKeypair::generate().expect("fleet key");
        let signer = FleetReplySigner::new("dep-test".to_owned());
        let proof = signer
            .prove(&fleet_key, &RequestBinding::Unbound, b"body", 1_000)
            .expect("proof");
        assert!(proof.transport.is_none());
        assert!(!proof.checkin_signature_b64.is_empty());
        assert!(!proof.response_cert_b64.is_empty());
    }

    #[test]
    fn deployment_id_is_generated_once_and_kept() {
        let dir = std::env::temp_dir().join(format!("grdr-deploy-id-{}", Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).expect("dir");
        let first = load_or_create_deployment_id(Some(&dir)).expect("first");
        assert!(first.starts_with("dep-"));
        assert_eq!(
            load_or_create_deployment_id(Some(&dir)).expect("second"),
            first
        );
        assert_ne!(
            load_or_create_deployment_id(None).expect("ephemeral"),
            load_or_create_deployment_id(None).expect("ephemeral")
        );
        std::fs::write(dir.join(DEPLOYMENT_ID_FILE), "bad\"id").expect("corrupt");
        assert!(load_or_create_deployment_id(Some(&dir)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
