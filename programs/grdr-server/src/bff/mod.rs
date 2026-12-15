// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod bootstrap;
mod bootstrap_delivery;
#[cfg(test)]
mod break_glass_tests;
#[cfg(test)]
pub(crate) mod browser_support_tests;
pub(crate) mod config;
mod oidc;
pub(crate) mod operator_policy;
mod passkey_proof;
mod passkeys;
mod pending;
mod saml;
mod session;
#[cfg(test)]
pub(crate) mod soft_passkey_tests;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
pub(crate) use bootstrap::{BOOTSTRAP_PRINCIPAL_ID, first_operator_enrolled};
pub(crate) use bootstrap_delivery::Notice;
use grdr_crypto::{AeadKey, encode_lower_hex, fill_random};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::auth::{
    AuthContext, AuthPlane, ConfirmAssertion, LifecycleClass, PrincipalKind, single_header,
    with_lifecycle,
};
use crate::auth_principals::parse_confirm_assertion;
use crate::routes::rest::rate_limit::{RateLimitConfig, TenantRateLimiter};
use crate::store::AppState;
use crate::store::kv::DurableKv;

const CSRF_HEADER: &str = "x-grdr-csrf";
const FETCH_SITE: &str = "sec-fetch-site";
const CONSOLE_REALM: &str = "bff.console.v1";
const OPERATOR_REALM: &str = grdr_ports::operator_namespaces::BFF_OPERATOR_REALM;
const CONSOLE_COOKIE: &str = "__Host-grdr_console_session";
const OPERATOR_COOKIE: &str = "__Host-grdr_operator_session";
pub(crate) const OPERATOR_TENANT: &str = "operator-realm";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Account {
    pub id: String,
    pub tenant: String,
    /// Built-in or custom roles bound to the account.
    pub roles: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum SignIn {
    LocalConsole,
    OperatorBootstrap,
    Oidc(String),
    Saml(String),
    #[cfg(test)]
    Test,
}

#[derive(Clone, Copy)]
pub(crate) struct OperatorBrowser;

/// Marks a Console request made in a person's browser session rather than with a bearer token.
#[derive(Clone, Copy)]
pub(crate) struct ConsoleBrowser;

/// The age in seconds of the passkey proof this browser request spent.
#[derive(Clone, Copy)]
pub(crate) struct PasskeyProof {
    pub(crate) age_s: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BrowserPlane {
    Console,
    Operator,
}

#[derive(Clone)]
pub(crate) struct Bff {
    limits: Arc<grdr_schema::limits::LimitsConfig>,
    console: Option<AppState>,
    role_bindings: Arc<crate::access::RoleBindings>,
    kv: DurableKv,
    plane: BrowserPlane,
    origin: Url,
    origin_text: String,
    authority: String,
    realm: &'static str,
    cookie_name: &'static str,
    key: AeadKey,
    rate_limit: TenantRateLimiter,
    oidc: Option<Arc<oidc::Rp>>,
    saml: Option<Arc<saml::Service>>,
    bootstrap: Option<bootstrap::Delivery>,
    configured_origin: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Invalid,
    BootstrapExpired,
    Forbidden,
    Unavailable,
}

// grdr:allow-s4 independent sign-in capability flags returned by /bff/auth-methods
#[derive(Serialize)]
struct AuthMethods {
    oidc: bool,
    saml: bool,
    bootstrap_available: bool,
    passkey_login: bool,
}

impl BrowserPlane {
    fn from_auth_plane(plane: AuthPlane) -> Result<Self, Error> {
        match plane {
            AuthPlane::Console => Ok(Self::Console),
            AuthPlane::Operator => Ok(Self::Operator),
            AuthPlane::Device => Err(Error::Invalid),
        }
    }

    pub(super) fn as_auth_plane(self) -> AuthPlane {
        match self {
            Self::Console => AuthPlane::Console,
            Self::Operator => AuthPlane::Operator,
        }
    }
}

impl SignIn {
    pub(super) fn label(&self) -> &'static str {
        match self {
            Self::LocalConsole => "local_console",
            Self::OperatorBootstrap => "passkey",
            Self::Oidc(_) => "oidc",
            Self::Saml(_) => "saml",
            #[cfg(test)]
            Self::Test => "test",
        }
    }
}

impl Bff {
    pub(crate) fn new(app: AppState, plane: AuthPlane, origin: Url) -> Result<Self, Error> {
        let plane = BrowserPlane::from_auth_plane(plane)?;
        let (realm, cookie_name) = match plane {
            BrowserPlane::Console => (CONSOLE_REALM, CONSOLE_COOKIE),
            BrowserPlane::Operator => (OPERATOR_REALM, OPERATOR_COOKIE),
        };
        let origin_text = origin.origin().ascii_serialization();
        let (_, authority) = origin_text.split_once("://").ok_or(Error::Invalid)?;
        let (key, kv, console, role_bindings) = match plane {
            BrowserPlane::Console => (
                app.signing_key.derive_aead_key(realm),
                app.kv.clone(),
                Some(app.clone()),
                Arc::clone(&app.role_bindings),
            ),
            BrowserPlane::Operator => (
                app.operator_plane.cookie_key.clone(),
                app.operator_plane.kv.clone(),
                None,
                Arc::clone(&app.operator_plane.role_bindings),
            ),
        };
        Ok(Self {
            key,
            kv,
            rate_limit: TenantRateLimiter::new(RateLimitConfig::from_limits(&app.limits)),
            limits: app.limits,
            console,
            role_bindings,
            plane,
            authority: authority.to_owned(),
            origin_text,
            origin,
            realm,
            cookie_name,
            oidc: None,
            saml: None,
            bootstrap: None,
            configured_origin: true,
        })
    }

    pub(crate) fn for_organisation(base: &Self, app: AppState) -> Result<Self, Error> {
        if base.plane != BrowserPlane::Console {
            return Err(Error::Invalid);
        }
        Ok(Self {
            key: base.key.clone(),
            kv: app.kv.clone(),
            role_bindings: Arc::clone(&base.role_bindings),
            rate_limit: TenantRateLimiter::new(RateLimitConfig::from_limits(&app.limits)),
            limits: app.limits.clone(),
            console: Some(app),
            plane: BrowserPlane::Console,
            authority: base.authority.clone(),
            origin_text: base.origin_text.clone(),
            origin: base.origin.clone(),
            realm: base.realm,
            cookie_name: base.cookie_name,
            oidc: base.oidc.clone(),
            saml: base.saml.clone(),
            bootstrap: base.bootstrap.clone(),
            configured_origin: base.configured_origin,
        })
    }

    pub(crate) fn owns_session(&self, headers: &HeaderMap) -> bool {
        let Ok(token) = self.session_token(headers) else {
            return false;
        };
        let Ok(key) = self.open_session_key(token) else {
            return false;
        };
        self.read_session(&key).is_ok()
    }

    #[cfg(test)]
    pub(crate) fn shares_role_bindings(&self, expected: &Arc<crate::access::RoleBindings>) -> bool {
        Arc::ptr_eq(&self.role_bindings, expected)
    }

    pub(crate) fn router(self: Arc<Self>, plane: AuthPlane) -> Router {
        if self.plane.as_auth_plane() != plane {
            return Router::new();
        }
        let mut routes = Router::new()
            .route("/bff/auth-methods", get(auth_methods))
            .route("/bff/session", get(session::session_info))
            .route("/auth/logout", post(session::logout));
        if self.plane == BrowserPlane::Console {
            routes = routes.route("/bff/live", get(session::live));
        }
        let mut router = routes.with_state(self.clone());
        if self.origin.domain().is_some() {
            router = router.merge(passkeys::router(self.clone()));
        }
        if let Some(rp) = &self.oidc {
            router = router.merge(oidc::router(self.clone(), rp.clone()));
        }
        if let Some(sp) = &self.saml {
            router = router.merge(saml::router(self.clone(), sp.clone()));
        }
        let console = self.console.clone();
        let router = router.route_layer(axum::middleware::from_fn_with_state(
            self,
            pending::limit_ceremony_requests,
        ));
        match console {
            Some(app) => with_lifecycle(router, app, LifecycleClass::Read),
            None => router,
        }
    }

    /// The organisation a console-plane browser realm signs in to.
    pub(crate) fn console(&self) -> Option<&AppState> {
        self.console.as_ref()
    }

    pub(crate) fn has_sign_in(&self) -> bool {
        self.oidc.is_some() || self.saml.is_some() || self.bootstrap.is_some()
    }

    pub(crate) fn bootstrap_notice(&self) -> Result<Option<bootstrap::Notice>, Error> {
        bootstrap::initialize(self)
    }

    pub(crate) fn check_bootstrap_record(&self) -> Result<(), Error> {
        bootstrap::check_readable(self)
    }

    pub(crate) async fn auth(
        &self,
        request: &mut Request,
        plane: AuthPlane,
    ) -> Result<Option<AuthContext>, Error> {
        if self.plane.as_auth_plane() != plane {
            return Err(Error::Forbidden);
        }
        let Some(token) = cookie(request.headers(), self.cookie_name)? else {
            return Ok(None);
        };
        if request.headers().contains_key(header::AUTHORIZATION) {
            return Err(Error::Forbidden);
        }
        if plane == AuthPlane::Operator
            && !operator_policy::allows_browser_route(request.uri().path())
        {
            return Err(Error::Forbidden);
        }
        let session = self.authenticate(request, token, true)?;
        let is_preview = crate::confirm::is_preview_request(request.headers());
        let passkey_header = single_header(request.headers(), "x-grdr-passkey-proof")
            .map(|id| format!("passkey:{id}"));
        let proof_age = if is_preview {
            None
        } else {
            self.spend_passkey_proof(request, &session.value).await?
        };
        if let Some(age_s) = proof_age {
            request.extensions_mut().insert(PasskeyProof { age_s });
        }
        let base_confirm = parse_confirm_assertion(request.headers(), ConfirmAssertion::None);
        let confirmation = if proof_age.is_some() {
            base_confirm.with_step_up_proof(passkey_header.unwrap_or_else(|| "passkey".to_owned()))
        } else {
            base_confirm
        };
        let account = session.value.account;
        let roles = self.role_bindings.roles(&account.tenant, &account.id);
        let auth = AuthContext {
            principal_id: account.id,
            tenant_id: account.tenant,
            plane,
            kind: PrincipalKind::Person,
            roles,
            token_scopes: None,
            sponsor: None,
            confirmation,
        };
        if !is_preview
            && plane == AuthPlane::Operator
            && operator_policy::requires_passkey(request.uri().path())
        {
            operator_policy::authorize_passkey_action(
                &self.kv,
                &auth,
                request.uri().path(),
                proof_age,
            )?;
        }
        Ok(Some(auth))
    }

    fn same_host(&self, request: &Request) -> bool {
        let headers = request.headers();
        let host = single_header(headers, header::HOST.as_str());
        let authority = request.uri().authority().map(|value| value.as_str());
        (!headers.contains_key(header::HOST) || host == Some(self.authority.as_str()))
            && authority.is_none_or(|value| value == self.authority)
            && (host.is_some() || authority.is_some())
    }

    fn same_origin(&self, request: &Request, mutation: bool) -> bool {
        self.same_host(request)
            && single_header(request.headers(), FETCH_SITE) == Some("same-origin")
            && ((!mutation && !request.headers().contains_key(header::ORIGIN))
                || single_header(request.headers(), header::ORIGIN.as_str())
                    == Some(self.origin_text.as_str()))
    }

    pub(super) fn expected_tenant(&self) -> Option<&str> {
        match self.plane {
            BrowserPlane::Console => self.console.as_ref().map(|app| app.org_id().as_str()),
            BrowserPlane::Operator => Some(OPERATOR_TENANT),
        }
    }

    fn accepts_account(&self, account: &Account) -> bool {
        self.expected_tenant()
            .is_some_and(|tenant| account.tenant == tenant)
    }

    /// Registers the roles of the account a sign-in names in the one binding store. Accounts of
    /// the sign-in providers were registered when their configuration loaded, so this only adds
    /// the built-in sign-ins, and refuses an account whose roles differ from its binding.
    pub(crate) fn bind_sign_in(&self, account: &Account, source: &SignIn) -> Result<(), Error> {
        let binding = crate::access::Binding {
            kind: PrincipalKind::Person,
            roles: account.roles.clone(),
        };
        let source = match source {
            SignIn::LocalConsole => crate::access::BindingSource::LocalConsole,
            SignIn::OperatorBootstrap => crate::access::BindingSource::OperatorBootstrap,
            SignIn::Oidc(_) | SignIn::Saml(_) => crate::access::BindingSource::BrowserSignIn,
            #[cfg(test)]
            SignIn::Test => {
                self.role_bindings
                    .rebind(&account.tenant, &account.id, binding);
                return Ok(());
            }
        };
        self.role_bindings
            .bind(source, &account.tenant, &account.id, binding)
            .map_err(|conflict| {
                tracing::error!(
                    code = crate::access::CODE_ROLE_BINDING_CONFLICT,
                    %conflict,
                    "Refused a sign-in"
                );
                Error::Forbidden
            })
    }

    fn accepts_sign_in(&self, account: &Account, source: &SignIn) -> bool {
        self.accepts_account(account)
            && match source {
                SignIn::LocalConsole => {
                    self.plane == BrowserPlane::Console
                        && self.origin.scheme() == "http"
                        && !self.has_sign_in()
                        && account.id == crate::console_launch::LAUNCH_PRINCIPAL_ID
                }
                SignIn::OperatorBootstrap => {
                    self.bootstrap.is_some() && bootstrap::is_bootstrap_account(account)
                }
                SignIn::Oidc(binding) => {
                    self.oidc.as_ref().and_then(|rp| rp.account(binding)) == Some(account)
                }
                SignIn::Saml(binding) => {
                    self.saml.as_ref().and_then(|sp| sp.account(binding)) == Some(account)
                }
                #[cfg(test)]
                SignIn::Test => true,
            }
    }

    pub(crate) fn origin(&self) -> &Url {
        &self.origin
    }

    /// This realm on `address`, refused when its origin cannot take an IP host and a port.
    pub(super) fn on_address(&self, address: std::net::SocketAddr) -> Result<Self, Error> {
        let mut moved = self.clone();
        moved
            .origin
            .set_ip_host(address.ip())
            .map_err(|()| Error::Invalid)?;
        moved
            .origin
            .set_port(Some(address.port()))
            .map_err(|()| Error::Invalid)?;
        moved.origin_text = moved.origin.origin().ascii_serialization();
        let (_, authority) = moved.origin_text.split_once("://").ok_or(Error::Invalid)?;
        moved.authority = authority.to_owned();
        Ok(moved)
    }

    fn cookie_header(
        &self,
        name: &str,
        value: &str,
        same_site: &str,
        max_age: u64,
    ) -> Result<HeaderValue, Error> {
        HeaderValue::from_str(&format!(
            "{name}={value}; Path=/; Secure; HttpOnly; SameSite={same_site}; Max-Age={max_age}"
        ))
        .map_err(|_| Error::Unavailable)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Invalid => (
                StatusCode::UNAUTHORIZED,
                grdr_model::error::CODE_UNAUTHORIZED,
                "Sign-in required.",
            ),
            Self::BootstrapExpired => (
                StatusCode::UNAUTHORIZED,
                bootstrap::CODE_BOOTSTRAP_TOKEN,
                "The bootstrap token has expired. The server issues a new one shortly; read the token again.",
            ),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                crate::rpc::CODE_PERMISSION_DENIED,
                "The browser request was denied.",
            ),
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                crate::connect_error::CODE_API_INTERNAL,
                "Sign-in service unavailable.",
            ),
        };
        private_response((
            status,
            Json(serde_json::json!({ "code": code, "message": message })),
        ))
    }
}

async fn auth_methods(State(bff): State<Arc<Bff>>, request: Request) -> Result<Response, Error> {
    if !bff.same_host(&request) {
        return Err(Error::Forbidden);
    }
    let (bootstrap_available, passkey_login) = bootstrap::availability(&bff)?;
    Ok(private_response(Json(AuthMethods {
        oidc: bff.oidc.is_some(),
        saml: bff.saml.is_some(),
        bootstrap_available,
        passkey_login,
    })))
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, Error> {
    let mut found = None;
    for field in headers.get_all(header::COOKIE) {
        let field = field.to_str().map_err(|_| Error::Invalid)?;
        for pair in field.split(';') {
            if let Some((key, value)) = pair.trim().split_once('=')
                && key == name
                && (value.is_empty() || found.replace(value).is_some())
            {
                return Err(Error::Invalid);
            }
        }
    }
    Ok(found)
}

fn random() -> Result<String, Error> {
    let mut bytes = zeroize::Zeroizing::new([0; 32]);
    fill_random(bytes.as_mut()).map_err(|_| Error::Unavailable)?;
    Ok(encode_lower_hex(bytes.as_ref()))
}

pub(crate) fn private_response(response: impl IntoResponse) -> Response {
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

fn is_mutation(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD)
}
