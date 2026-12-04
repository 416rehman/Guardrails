// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::body::to_bytes;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use grdr_crypto::{
    SHA256_DIGEST_LEN, constant_time_eq, encode_lower_hex, fill_random, sha256_digest,
};
use grdr_schema::limits::ServerRestLimits;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, single_header};
use crate::auth_principals::parse_confirm_assertion;

#[cfg(test)]
#[path = "console_launch_tests.rs"]
mod tests;

const LAUNCH_PATH: &str = "/_grdr/console/launch";
pub(crate) const LAUNCH_PRINCIPAL_ID: &str = "console-launch";
const FETCH_SITE: &str = "sec-fetch-site";
const CODE_LAUNCH_DENIED: &str = "GRDR-AUTH-0001";
const TOKEN_BYTES: usize = 32;
const TOKEN_LENGTH: usize = TOKEN_BYTES * 2;
const BROWSER_SESSION: &str = include_str!("../../../contracts/interface/browser-session.json");
const LAUNCH_STYLE: &str = "pre { white-space: pre-wrap; overflow-wrap: anywhere; }";
const LOCAL_SCOPES: &[&str] = &[
    "activity:read",
    "audit:read",
    "compliance:read",
    "integrations:read",
    "inventory:read",
    "keys:read",
    "overview:read",
    "policy:read",
    crate::routes::gitops::PROPOSAL_SCOPE,
    "privacy:read",
    "response:read",
    "review:read",
    "users:read",
];
const LAUNCH_SCRIPT: &str = r##"
const token = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
const status = document.querySelector("#status");
async function signIn() {
  try {
    const response = await fetch(location.pathname, { method: "POST", mode: "same-origin", redirect: "error", body: token });
    if (!response.ok) {
      status.textContent = await response.text();
      return;
    }
    const { session, storageKey, overview } = await response.json();
    if (!overview) {
      sessionStorage.setItem(storageKey, session);
      location.replace("/");
      return;
    }
    const result = await fetch(overview, {
      mode: "same-origin", redirect: "error", headers: { Authorization: `Bearer ${session}` }
    });
    status.textContent = result.ok ? "Signed in to Guardrails. Console overview follows." : "Could not open the Console overview.";
    if (result.ok) document.querySelector("pre").textContent = JSON.stringify(await result.json(), null, 2);
  } catch {
    status.textContent = "Could not reach Guardrails. Check that the server is running.";
  }
}
signIn();
"##;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowserSession {
    console_token_storage_key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionResponse<'a> {
    session: &'a str,
    storage_key: &'a str,
    overview: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub(crate) struct LocalSessionDeadline(pub Instant);

enum Access {
    Launch {
        digest: [u8; SHA256_DIGEST_LEN],
        expires_at: Instant,
    },
    Session {
        digest: [u8; SHA256_DIGEST_LEN],
        expires_at: Instant,
        last_seen: Instant,
    },
    Expired,
}

pub struct ConsoleLaunch {
    host: String,
    origin: String,
    storage_key: String,
    session_lifetime: Duration,
    session_idle: Duration,
    overview: Option<String>,
    access: Mutex<Access>,
}

impl ConsoleLaunch {
    pub fn new(
        address: SocketAddr,
        https: bool,
        limits: &ServerRestLimits,
        overview: Option<String>,
    ) -> Option<(Self, Zeroizing<String>)> {
        if !address.ip().is_loopback() {
            return None;
        }
        let token = new_token()?;
        let storage = serde_json::from_str::<BrowserSession>(BROWSER_SESSION).ok()?;
        let scheme = if https { "https" } else { "http" };
        let origin = url::Url::parse(&format!("{scheme}://{address}"))
            .ok()?
            .origin()
            .ascii_serialization();
        let host = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))?
            .to_owned();
        let access = Access::Launch {
            digest: sha256_digest(token.as_bytes()),
            expires_at: Instant::now()
                .checked_add(Duration::from_secs(limits.console_launch_secs))?,
        };
        Some((
            Self {
                host,
                origin,
                storage_key: storage.console_token_storage_key,
                session_lifetime: Duration::from_secs(limits.console_session_secs),
                session_idle: Duration::from_secs(limits.console_session_idle_secs),
                overview,
                access: Mutex::new(access),
            },
            token,
        ))
    }

    pub fn link(&self, token: &str) -> Zeroizing<String> {
        Zeroizing::new(format!("{}{LAUNCH_PATH}#{token}", self.origin))
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(LAUNCH_PATH, get(launch_page).post(exchange_launch))
            .with_state(self)
    }

    fn on_listener(&self, request: &Request) -> bool {
        request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .is_some_and(|peer| peer.0.ip().is_loopback())
            && single_header(request.headers(), header::HOST.as_str()) == Some(self.host.as_str())
            && request
                .uri()
                .authority()
                .is_none_or(|a| a.as_str() == self.host)
    }

    fn same_origin(&self, request: &Request) -> bool {
        if !self.on_listener(request)
            || single_header(request.headers(), FETCH_SITE) != Some("same-origin")
        {
            return false;
        }
        if matches!(*request.method(), Method::GET | Method::HEAD)
            && !request.headers().contains_key(header::ORIGIN)
        {
            return true;
        }
        single_header(request.headers(), header::ORIGIN.as_str()) == Some(self.origin.as_str())
    }

    fn exchange(&self, token: &[u8]) -> Option<Zeroizing<String>> {
        let mut access = self.access.lock().ok()?;
        let Access::Launch { digest, expires_at } = &*access else {
            return None;
        };
        let now = Instant::now();
        if now >= *expires_at {
            *access = Access::Expired;
            return None;
        }
        if token.len() != TOKEN_LENGTH || !constant_time_eq(digest, &sha256_digest(token)) {
            return None;
        }
        let session = new_token()?;
        *access = Access::Session {
            digest: sha256_digest(session.as_bytes()),
            expires_at: now.checked_add(self.session_lifetime)?,
            last_seen: now,
        };
        Some(session)
    }

    pub fn authenticate(&self, request: &Request, token: &str) -> Option<AuthContext> {
        if token.len() != TOKEN_LENGTH || !self.same_origin(request) {
            return None;
        }
        let mut access = self.access.lock().ok()?;
        let Access::Session {
            digest,
            expires_at,
            last_seen,
        } = &mut *access
        else {
            return None;
        };
        let now = Instant::now();
        if now >= *expires_at || now.duration_since(*last_seen) >= self.session_idle {
            *access = Access::Expired;
            return None;
        }
        if !constant_time_eq(digest, &sha256_digest(token.as_bytes())) {
            return None;
        }
        *last_seen = now;
        Some(AuthContext {
            principal_id: LAUNCH_PRINCIPAL_ID.into(),
            tenant_id: DEFAULT_TENANT.into(),
            plane: AuthPlane::Console,
            scopes: LOCAL_SCOPES.iter().map(ToString::to_string).collect(),
            confirmation: parse_confirm_assertion(request.headers(), ConfirmAssertion::None),
        })
    }

    pub(crate) fn live_deadline(&self, request: &Request) -> Option<LocalSessionDeadline> {
        if !self.same_origin(request) {
            return None;
        }
        let access = self.access.lock().ok()?;
        let Access::Session {
            expires_at,
            last_seen,
            ..
        } = *access
        else {
            return None;
        };
        let deadline = expires_at.min(last_seen.checked_add(self.session_idle)?);
        (Instant::now() < deadline).then_some(LocalSessionDeadline(deadline))
    }
}

fn new_token() -> Option<Zeroizing<String>> {
    let mut raw = Zeroizing::new([0; TOKEN_BYTES]);
    fill_random(raw.as_mut()).ok()?;
    Some(Zeroizing::new(encode_lower_hex(raw.as_ref())))
}

async fn launch_page(State(launch): State<Arc<ConsoleLaunch>>, request: Request) -> Response {
    if !launch.on_listener(&request)
        || request.headers().contains_key(header::ORIGIN)
        || !matches!(
            single_header(request.headers(), FETCH_SITE),
            Some("none" | "same-origin")
        )
    {
        return denied(
            StatusCode::FORBIDDEN,
            "Open the link from the server terminal.",
        );
    }
    let hash = |content: &str| {
        base64::engine::general_purpose::STANDARD.encode(sha256_digest(content.as_bytes()))
    };
    let Ok(csp) = HeaderValue::from_str(&format!(
        "default-src 'none'; script-src 'sha256-{}'; style-src 'sha256-{}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        hash(LAUNCH_SCRIPT),
        hash(LAUNCH_STYLE)
    )) else {
        return denied(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The sign-in page could not be opened.",
        );
    };
    let html = format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width, initial-scale=1\"><title>Guardrails Console sign-in</title><style>{LAUNCH_STYLE}</style><p id=status>Signing in to Guardrails…</p><noscript>Enable JavaScript to use this link.</noscript><pre></pre><script>{LAUNCH_SCRIPT}</script></html>"
    );
    private_response(([(header::CONTENT_SECURITY_POLICY, csp)], Html(html)))
}

async fn exchange_launch(State(launch): State<Arc<ConsoleLaunch>>, request: Request) -> Response {
    if !launch.same_origin(&request) {
        return denied(
            StatusCode::FORBIDDEN,
            "Open the link from the server terminal.",
        );
    }
    let Ok(body) = to_bytes(request.into_body(), TOKEN_LENGTH).await else {
        return denied(
            StatusCode::BAD_REQUEST,
            "Use the full link from the server terminal.",
        );
    };
    let Some(session) = launch.exchange(&body) else {
        return denied(
            StatusCode::UNAUTHORIZED,
            "This sign-in link is invalid, expired or already used. Restart the server for a new link.",
        );
    };
    private_response(Json(SessionResponse {
        session: session.as_str(),
        storage_key: &launch.storage_key,
        overview: launch.overview.as_deref(),
    }))
}

fn denied(status: StatusCode, message: &str) -> Response {
    private_response((status, format!("{CODE_LAUNCH_DENIED} {message}")))
}

fn private_response(response: impl IntoResponse) -> Response {
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        response,
    )
        .into_response()
}
