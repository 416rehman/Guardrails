// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A person in a browser session on either plane: signed in, with a registered passkey, and able
//! to prove it for one request.

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use grdr_crypto::sha256_hex;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::soft_passkey_tests::SoftPasskey;
use super::{Account, Bff, CSRF_HEADER, FETCH_SITE};

pub(crate) struct BrowserPerson {
    pub(crate) cookie: String,
    pub(crate) csrf: String,
    pub(super) passkey: std::sync::Mutex<SoftPasskey>,
    pub(crate) host: String,
}

pub(crate) fn browser(
    host: &str,
    method: Method,
    path: &str,
    cookie: &str,
) -> axum::http::request::Builder {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(path)
        .header(header::HOST, host)
        .header(header::COOKIE, cookie)
        .header(FETCH_SITE, "same-origin");
    if method == Method::POST {
        builder = builder
            .header(header::ORIGIN, format!("https://{host}"))
            .header(header::CONTENT_TYPE, "application/json");
    }
    builder
}

pub(crate) async fn send(
    router: &Router,
    request: axum::http::request::Builder,
    body: String,
) -> (StatusCode, Value, HeaderMap) {
    let response = router
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        headers,
    )
}

impl BrowserPerson {
    /// Opens a session for `account` on `bff`'s plane and registers a passkey in it.
    pub(crate) async fn sign_in(router: &Router, bff: &Bff, host: &str, account: Account) -> Self {
        let set_cookie = bff.issue(account).unwrap();
        let cookie = set_cookie
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        Self::with_session(router, host, cookie).await
    }

    /// Registers a passkey in an existing browser session.
    pub(crate) async fn with_session(router: &Router, host: &str, cookie: String) -> Self {
        let (status, session, _) = send(
            router,
            browser(host, Method::GET, "/bff/session", &cookie),
            String::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{session}");
        let csrf = session["csrf_token"].as_str().unwrap().to_owned();
        let passkey = SoftPasskey::generate();
        let (status, start, _) = send(
            router,
            browser(host, Method::POST, "/auth/webauthn/register/start", &cookie)
                .header(CSRF_HEADER, &csrf),
            json!({"label": "laptop"}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{start}");
        let challenge = start["options"]["publicKey"]["challenge"].as_str().unwrap();
        let credential = passkey.registration_json(challenge, host, &format!("https://{host}"));
        let (status, _, _) = send(
            router,
            browser(
                host,
                Method::POST,
                "/auth/webauthn/register/finish",
                &cookie,
            )
            .header(CSRF_HEADER, &csrf),
            json!({"id": start["id"], "credential": credential}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        Self {
            cookie,
            csrf,
            passkey: std::sync::Mutex::new(passkey),
            host: host.to_owned(),
        }
    }

    /// Proves the passkey for exactly this request and returns the one-use proof.
    pub(crate) async fn prove(&self, router: &Router, path: &str, body: &str) -> String {
        let host = self.host.as_str();
        let action = json!({
            "method": "POST",
            "path": path,
            "if_match": "",
            "content_type": "application/json",
            "body_sha256": sha256_hex(body.as_bytes()),
        });
        let (status, start, _) = send(
            router,
            browser(
                host,
                Method::POST,
                "/auth/webauthn/step-up/start",
                &self.cookie,
            )
            .header(CSRF_HEADER, &self.csrf),
            action.to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{start}");
        let challenge = start["options"]["publicKey"]["challenge"].as_str().unwrap();
        let assertion = self.passkey.lock().unwrap().assertion_json(
            challenge,
            host,
            &format!("https://{host}"),
        );
        let (status, finish, _) = send(
            router,
            browser(
                host,
                Method::POST,
                "/auth/webauthn/step-up/finish",
                &self.cookie,
            )
            .header(CSRF_HEADER, &self.csrf),
            json!({"id": start["id"], "credential": assertion}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{finish}");
        finish["proof"].as_str().unwrap().to_owned()
    }

    /// Posts a confirmed RPC from this session, with a fresh passkey proof when `proved`.
    pub(crate) async fn post(
        &self,
        router: &Router,
        path: &str,
        body: &Value,
        proved: bool,
    ) -> (StatusCode, Value) {
        let body = body.to_string();
        let origin = format!("https://{}", self.host);
        let src = crate::confirm::test_support::pair_headers(&[
            ("host", &self.host),
            ("cookie", &self.cookie),
            ("sec-fetch-site", "same-origin"),
            ("origin", &origin),
            ("content-type", "application/json"),
            ("x-grdr-csrf", &self.csrf),
        ]);
        let confirm = crate::confirm::test_support::preview_confirm_headers(
            router,
            Method::POST,
            path,
            &src,
            body.as_bytes(),
        )
        .await;
        let mut request =
            browser(&self.host, Method::POST, path, &self.cookie).header(CSRF_HEADER, &self.csrf);
        for (k, v) in confirm {
            request = request.header(k, v);
        }
        if proved {
            let proof = self.prove(router, path, &body).await;
            request = request.header("x-grdr-passkey-proof", proof);
        }
        let (status, body, _) = send(router, request, body).await;
        (status, body)
    }
}
