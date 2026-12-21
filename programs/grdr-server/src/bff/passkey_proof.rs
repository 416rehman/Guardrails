// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::{Body, to_bytes};
use axum::extract::{OriginalUri, Request};
use axum::http::{Method, header};
use grdr_crypto::sha256_hex;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::auth::single_header;

use super::pending::valid_id;
use super::session::Session;
use super::{Bff, Error, is_mutation};

const PROOF_HEADER: &str = "x-grdr-passkey-proof";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Action {
    method: String,
    path: String,
    #[serde(default)]
    if_match: String,
    #[serde(default)]
    content_type: String,
    body_sha256: String,
}

fn default_backup_eligible() -> bool {
    true
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredProof {
    pub(super) action: Action,
    pub(super) issued_at: i64,
    // Fail closed if a stored proof predates backup-eligibility tracking.
    #[serde(default = "default_backup_eligible")]
    pub(super) backup_eligible: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct SpentPasskeyProof {
    pub(super) age_s: i64,
    pub(super) backup_eligible: bool,
}

impl Action {
    pub(super) fn validate(&self) -> Result<(), Error> {
        let method = Method::from_bytes(self.method.as_bytes()).map_err(|_| Error::Forbidden)?;
        let passkey_mgmt = (method == Method::POST && self.path == "/auth/webauthn/register/start")
            || (method == Method::DELETE
                && self
                    .path
                    .strip_prefix("/auth/webauthn/credentials/")
                    .is_some_and(|rest| !rest.is_empty() && !rest.contains(['/', '?', '#'])));
        if !matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        ) || !self.path.starts_with('/')
            || self.path.starts_with("//")
            || (self.path.starts_with("/auth/") && !passkey_mgmt)
            || self.path.starts_with("/bff/")
            || !valid_id(&self.body_sha256)
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}

impl Bff {
    pub(super) async fn spend_passkey_proof(
        &self,
        request: &mut Request,
        session: &Session,
    ) -> Result<Option<SpentPasskeyProof>, Error> {
        if !request.headers().contains_key(PROOF_HEADER) {
            return Ok(None);
        }
        let id = single_header(request.headers(), PROOF_HEADER).ok_or(Error::Invalid)?;
        let stored: StoredProof = self.take_pending(&proof_key(session, id)?)?;
        let action = stored.action;
        let uri = request
            .extensions()
            .get::<OriginalUri>()
            .map_or_else(|| request.uri(), |original| &original.0);
        let path = uri.path_and_query().map(|path| path.as_str());
        if !is_mutation(request.method())
            || action.method != request.method().as_str()
            || Some(action.path.as_str()) != path
        {
            return Err(Error::Forbidden);
        }
        for (name, expected) in [
            (header::IF_MATCH, action.if_match.as_str()),
            (header::CONTENT_TYPE, action.content_type.as_str()),
        ] {
            let actual = single_header(request.headers(), name.as_str());
            if actual.unwrap_or_default() != expected
                || (request.headers().contains_key(name) && actual.is_none())
            {
                return Err(Error::Forbidden);
            }
        }
        let body = std::mem::replace(request.body_mut(), Body::empty());
        let bytes = to_bytes(body, self.limits.server.rest.max_body_bytes)
            .await
            .map_err(|_| Error::Forbidden)?;
        if sha256_hex(&bytes) != action.body_sha256 {
            return Err(Error::Forbidden);
        }
        *request.body_mut() = Body::from(bytes);
        let age = Timestamp::now()
            .as_second()
            .saturating_sub(stored.issued_at)
            .max(0);
        Ok(Some(SpentPasskeyProof {
            age_s: age,
            backup_eligible: stored.backup_eligible,
        }))
    }
}

pub(super) fn proof_key(session: &Session, id: &str) -> Result<String, Error> {
    if !valid_id(id) {
        return Err(Error::Invalid);
    }
    Ok(format!(
        "pending/webauthn/proof/{}",
        sha256_hex(format!("{}/{id}", session.csrf).as_bytes())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthPlane;
    use crate::bff::{Account, CSRF_HEADER, random};
    use crate::store::organisation_tests::FIXTURE_ID;
    use crate::store::{AppState, StorageBackend};

    const ORIGIN: &str = "https://console.example.test";
    const PATH: &str = "/v1/policy-changes/change:apply";

    #[tokio::test]
    async fn a_proof_cannot_authorize_a_different_body_or_be_reused() {
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let bff = Bff::new(app, AuthPlane::Console, ORIGIN.parse().unwrap()).unwrap();
        let issued = bff
            .issue(Account {
                id: "acc_author".into(),
                tenant: FIXTURE_ID.into(),
                roles: vec![],
            })
            .unwrap();
        let cookie = issued.to_str().unwrap().split(';').next().unwrap();
        let mut session_request = Request::builder()
            .uri("/bff/session")
            .header(header::HOST, "console.example.test")
            .header("sec-fetch-site", "same-origin")
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
        let session = bff.require_session(&session_request, false).unwrap().value;
        let body = br#"{"version":1}"#;
        let action = Action {
            path: PATH.into(),
            method: "POST".into(),
            if_match: "rev1".into(),
            content_type: "application/json".into(),
            body_sha256: sha256_hex(body),
        };
        let attempt = |proof: &str, contents: &'static [u8]| {
            Request::builder()
                .method(Method::POST)
                .uri(PATH)
                .header(header::HOST, "console.example.test")
                .header("sec-fetch-site", "same-origin")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::IF_MATCH, "rev1")
                .header(header::CONTENT_TYPE, "application/json")
                .header(CSRF_HEADER, &session.csrf)
                .header(PROOF_HEADER, proof)
                .body(Body::from(contents))
                .unwrap()
        };
        let proof = random().unwrap();
        let stored = StoredProof {
            action,
            issued_at: Timestamp::now().as_second(),
            backup_eligible: false,
        };
        bff.save_pending(&proof_key(&session, &proof).unwrap(), &stored, 30)
            .unwrap();
        assert_eq!(
            bff.spend_passkey_proof(&mut attempt(&proof, b"{}"), &session)
                .await,
            Err(Error::Forbidden)
        );
        assert_eq!(
            bff.spend_passkey_proof(&mut attempt(&proof, body), &session)
                .await,
            Err(Error::Invalid)
        );

        let proof = random().unwrap();
        let stored = StoredProof {
            action: stored.action,
            issued_at: Timestamp::now().as_second(),
            backup_eligible: false,
        };
        bff.save_pending(&proof_key(&session, &proof).unwrap(), &stored, 30)
            .unwrap();
        let mut different_encoding = attempt(&proof, body);
        different_encoding
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/proto".parse().unwrap());
        assert_eq!(
            bff.spend_passkey_proof(&mut different_encoding, &session)
                .await,
            Err(Error::Forbidden)
        );

        let proof = random().unwrap();
        let stored = StoredProof {
            action: stored.action,
            issued_at: Timestamp::now().as_second(),
            backup_eligible: false,
        };
        bff.save_pending(&proof_key(&session, &proof).unwrap(), &stored, 30)
            .unwrap();
        session_request = attempt(&proof, body);
        let auth = bff
            .auth(&mut session_request, AuthPlane::Console)
            .await
            .unwrap()
            .unwrap();
        assert!(auth.confirmation.is_step_up());
        assert_eq!(
            bff.auth(&mut attempt(&proof, body), AuthPlane::Console)
                .await,
            Err(Error::Invalid)
        );
    }
}
