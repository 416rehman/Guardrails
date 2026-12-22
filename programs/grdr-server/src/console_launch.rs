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
use axum::response::{Html, Response};
use base64::Engine as _;
use grdr_crypto::{
    SHA256_DIGEST_LEN, constant_time_eq, encode_lower_hex, fill_random, sha256_digest,
};
use grdr_schema::limits::ServerRestLimits;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::auth::{LifecycleClass, single_header, with_lifecycle};
use crate::bff::{Account, Bff, SignIn, private_response};
use crate::http_routes::{
    ListenerKind, OwnerModule, RouteBinding, RouteCondition, RouteHandlerTable, RoutePlane,
    RouteTableError, binding_from_table, ids_from_table, mount_owner_routes, try_path_for,
};

#[cfg(test)]
#[path = "console_launch_tests.rs"]
mod tests;

const HANDLERS: RouteHandlerTable<Arc<ConsoleLaunch>> = &[("launch", || {
    RouteBinding::get(launch_page).and_post(exchange_launch)
})];
pub(crate) const LAUNCH_PRINCIPAL_ID: &str = "acc_local_console";
const FETCH_SITE: &str = "sec-fetch-site";
const CODE_LAUNCH_DENIED: &str = "GRDR-AUTH-0001";
const TOKEN_BYTES: usize = 32;
const TOKEN_LENGTH: usize = TOKEN_BYTES * 2;
const LAUNCH_STYLE: &str = "pre { white-space: pre-wrap; overflow-wrap: anywhere; }";
/// The local Console reads everything and proposes policy changes; it never approves or acts.
const LOCAL_ROLES: &[&str] = &["auditor", "policy-contributor"];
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
    const { overview } = await response.json();
    if (!overview) {
      location.replace("/");
      return;
    }
    const result = await fetch(overview, {
      mode: "same-origin", redirect: "error"
    });
    status.textContent = result.ok ? "Signed in to Guardrails. Console overview follows." : "Could not open the Console overview.";
    if (result.ok) document.querySelector("pre").textContent = JSON.stringify(await result.json(), null, 2);
  } catch {
    status.textContent = "Could not reach Guardrails. Check that the server is running.";
  }
}
signIn();
"##;

#[derive(Serialize)]
struct SessionResponse<'a> {
    overview: Option<&'a str>,
}

struct LaunchToken {
    digest: [u8; SHA256_DIGEST_LEN],
    lifetime: Duration,
    expires_at: Instant,
}

/// A one-time launch token drawn before any port opens, so a start never refuses after bind
/// because the random source failed.
pub struct LaunchCode {
    token: Zeroizing<String>,
    access: LaunchToken,
}

pub struct ConsoleLaunch {
    organisation: grdr_ports::OrgId,
    host: String,
    origin: String,
    launch_path: &'static str,
    bff: Arc<Bff>,
    overview: Option<String>,
    access: Mutex<Option<LaunchToken>>,
}

impl ConsoleLaunch {
    pub fn new(
        address: SocketAddr,
        organisation: grdr_ports::OrgId,
        code: LaunchCode,
        overview: Option<String>,
        bff: Arc<Bff>,
    ) -> Option<(Self, Zeroizing<String>)> {
        if !launch_reaches(bff.origin(), address) {
            return None;
        }
        let launch_path = try_path_for("console_launch.launch").ok()?;
        let origin = bff.origin().origin().ascii_serialization();
        let host = origin.strip_prefix("http://")?.to_owned();
        bff.bind_sign_in(&launch_account(&organisation), &SignIn::LocalConsole)
            .ok()?;
        Some((
            Self {
                organisation,
                host,
                origin,
                launch_path,
                bff,
                overview,
                access: Mutex::new(Some(code.access)),
            },
            code.token,
        ))
    }

    pub fn link(&self, token: &str) -> Zeroizing<String> {
        Zeroizing::new(format!("{}{}#{token}", self.origin, self.launch_path))
    }

    /// Restarts the link's lifetime as it is shown, so the work between drawing the token and
    /// showing it does not shorten the window the operator is told about.
    pub(crate) fn start_expiry(&self) {
        if let Ok(mut access) = self.access.lock()
            && let Some(pending) = access.as_mut()
            && let Some(expires_at) = Instant::now().checked_add(pending.lifetime)
        {
            pending.expires_at = expires_at;
        }
    }

    pub(crate) fn prepare_for_server(
        address: SocketAddr,
        code: LaunchCode,
        web_dir: Option<&std::path::Path>,
        organisation: grdr_ports::OrgId,
        bff: Option<Arc<Bff>>,
    ) -> Option<(Arc<Self>, Zeroizing<String>)> {
        let overview = if web_dir.is_some_and(crate::routes::has_web_index) {
            None
        } else {
            tracing::info!(
                "Set --web-dir to the built Console to open the web app. The launch link opens the Console API."
            );
            Some(format!(
                "{}?encoding=json",
                crate::routes::CONSOLE_OVERVIEW_PATH
            ))
        };
        let bff = bff?;
        let (launch, token) = Self::new(address, organisation, code, overview, bff)?;
        let link = launch.link(&token);
        Some((Arc::new(launch), link))
    }

    pub fn try_router(self: Arc<Self>) -> Result<Router, RouteTableError> {
        let mut router = mount_owner_routes(
            OwnerModule::ConsoleLaunch,
            ListenerKind::Api,
            RoutePlane::Console,
            |spec| matches!(spec.condition, None | Some(RouteCondition::ConsoleLaunch)),
            binding_for,
        )?;
        if let Some(app) = self.bff.console() {
            router = with_lifecycle(router, app.clone(), LifecycleClass::Read);
        }
        Ok(router.with_state(self))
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

    fn exchange(&self, token: &[u8]) -> Option<HeaderValue> {
        let mut access = self.access.lock().ok()?;
        let pending = access.as_ref()?;
        if Instant::now() >= pending.expires_at {
            *access = None;
            return None;
        }
        if token.len() != TOKEN_LENGTH || !constant_time_eq(&pending.digest, &sha256_digest(token))
        {
            return None;
        }
        let cookie = self
            .bff
            .issue_session(
                Account {
                    id: LAUNCH_PRINCIPAL_ID.into(),
                    tenant: self.organisation.to_string(),
                    roles: LOCAL_ROLES.iter().map(|role| (*role).to_string()).collect(),
                },
                SignIn::LocalConsole,
            )
            .ok()?;
        *access = None;
        Some(cookie)
    }
}

impl LaunchCode {
    /// Draws the token; its lifetime starts now and again when `ConsoleLaunch::start_expiry`
    /// shows it.
    pub fn new(limits: &ServerRestLimits) -> Option<Self> {
        let mut raw = Zeroizing::new([0; TOKEN_BYTES]);
        fill_random(raw.as_mut()).ok()?;
        let token = Zeroizing::new(encode_lower_hex(raw.as_ref()));
        let lifetime = Duration::from_secs(limits.console_launch_secs);
        let access = LaunchToken {
            digest: sha256_digest(token.as_bytes()),
            lifetime,
            expires_at: Instant::now().checked_add(lifetime)?,
        };
        Some(Self { token, access })
    }
}

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<Arc<ConsoleLaunch>>> {
    binding_from_table(HANDLERS, id)
}

fn launch_account(organisation: &grdr_ports::OrgId) -> Account {
    Account {
        id: LAUNCH_PRINCIPAL_ID.into(),
        tenant: organisation.to_string(),
        roles: LOCAL_ROLES.iter().map(ToString::to_string).collect(),
    }
}

/// Whether a launch link on `origin` reaches the Console listening on `address`: plain HTTP
/// to `localhost` or the listen's own loopback IP, on its port. Port 0 is never reachable.
pub(crate) fn launch_reaches(origin: &url::Url, address: SocketAddr) -> bool {
    let local_host = match origin.host() {
        Some(url::Host::Domain("localhost")) => true,
        Some(url::Host::Ipv4(ip)) => address.ip() == ip,
        Some(url::Host::Ipv6(ip)) => address.ip() == ip,
        _ => false,
    };
    address.ip().is_loopback()
        && local_host
        && origin.scheme() == "http"
        && origin
            .port_or_known_default()
            .is_some_and(|port| port != 0 && port == address.port())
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
    let Some(cookie) = launch.exchange(&body) else {
        return denied(
            StatusCode::UNAUTHORIZED,
            "This sign-in link is invalid, expired or already used. Restart the server for a new link.",
        );
    };
    private_response((
        [(header::SET_COOKIE, cookie)],
        Json(SessionResponse {
            overview: launch.overview.as_deref(),
        }),
    ))
}

fn denied(status: StatusCode, message: &str) -> Response {
    private_response((status, format!("{CODE_LAUNCH_DENIED} {message}")))
}
