// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Query, Request, State};
use axum::response::Response;
use axum::routing::MethodRouter;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use grdr_crypto::sha256_digest;
use jiff::Timestamp;
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{JwkSet, KeyOperations, PublicKeyUse},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::Url;
use zeroize::Zeroizing;

use crate::auth::constant_time_eq;
use crate::http_routes::{
    ListenerKind, OwnerModule, RouteBinding, RouteCondition, RouteHandlerTable, RoutePlane,
    binding_from_table, ids_from_table, mount_owner_routes, try_path_for,
};

use super::pending::{begin_flow, flow_key, redirect};
use super::{Account, Bff, Error, SignIn, random};

const PROTOCOL: &str = "oidc";
const MAX_PROVIDER_RESPONSE: usize = 128 * 1024;

const HANDLERS: RouteHandlerTable<(Arc<Bff>, Arc<Rp>)> = &[
    ("login", || RouteBinding::get(login)),
    ("callback", || RouteBinding::get(callback)),
];

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<(Arc<Bff>, Arc<Rp>)>> {
    binding_from_table(HANDLERS, id)
}

#[allow(dead_code)]
pub(crate) fn handler_for(id: &str) -> Option<MethodRouter<(Arc<Bff>, Arc<Rp>)>> {
    binding_for(id).map(|binding| binding.router)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub issuer: String,
    pub(super) authorization_endpoint: Url,
    pub(super) token_endpoint: Url,
    pub(super) jwks_uri: Url,
    pub(super) client_id: String,
    pub(super) client_secret_env: Option<String>,
    #[serde(default)]
    pub(super) client_secret_method: ClientSecretMethod,
    #[serde(default)]
    pub(super) accounts: BTreeMap<String, Account>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ClientSecretMethod {
    #[default]
    Basic,
    Post,
}

struct CachedJwks {
    keys: JwkSet,
    fetched_at: i64,
}

pub(crate) struct Rp {
    config: Config,
    http: reqwest::Client,
    secret: Option<Zeroizing<String>>,
    callback: Url,
    jwks_cache: tokio::sync::RwLock<Option<CachedJwks>>,
    jwks_refresh: tokio::sync::Mutex<()>,
    jwks_cache_secs: i64,
    clock_skew_secs: i64,
}

#[derive(Serialize, Deserialize)]
struct Login {
    verifier: String,
    nonce: String,
}

#[derive(Deserialize)]
struct Callback {
    #[serde(rename = "state")]
    correlation: String,
    code: String,
    iss: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Client(String),
    Clients(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    aud: Audience,
    exp: i64,
    iat: i64,
    nonce: String,
    azp: Option<String>,
}

impl Rp {
    pub(super) fn new(bff: &Bff, config: Config) -> Result<Self, Error> {
        Self::build(bff, config, false)
    }

    #[cfg(test)]
    pub(super) fn new_for_local_idp_test(bff: &Bff, config: Config) -> Result<Self, Error> {
        Self::build(bff, config, true)
    }

    fn build(bff: &Bff, mut config: Config, allow_loopback_http: bool) -> Result<Self, Error> {
        let issuer = Url::parse(&config.issuer).map_err(|_| Error::Invalid)?;
        let valid_endpoint = |url: &Url| {
            super::config::https_endpoint(url)
                || (allow_loopback_http
                    && url.scheme() == "http"
                    && url.host_str().is_some_and(|host| {
                        host.eq_ignore_ascii_case("localhost")
                            || host
                                .parse::<std::net::IpAddr>()
                                .is_ok_and(|ip| ip.is_loopback())
                    }))
        };
        if config.client_id.is_empty()
            || config.authorization_endpoint.query().is_some()
            || issuer.query().is_some()
            || (!allow_loopback_http && !super::config::https_endpoint(&issuer))
            || [
                &config.authorization_endpoint,
                &config.token_endpoint,
                &config.jwks_uri,
            ]
            .into_iter()
            .any(|url| !valid_endpoint(url))
        {
            return Err(Error::Invalid);
        }
        super::config::validate_accounts(bff, &config.accounts)?;
        config.accounts =
            super::config::bind_accounts(&[&config.issuer, &config.client_id], config.accounts)?;
        let secret = config
            .client_secret_env
            .as_ref()
            .map(|name| {
                std::env::var(name)
                    .ok()
                    .filter(|value| !value.is_empty())
                    .map(Zeroizing::new)
                    .ok_or(Error::Invalid)
            })
            .transpose()?;
        let callback_path = try_path_for("oidc.callback").map_err(|_| Error::Invalid)?;
        let callback = bff
            .origin()
            .join(callback_path)
            .map_err(|_| Error::Invalid)?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| Error::Unavailable)?;
        let jwks_cache_secs = i64::from(bff.app.limits.server.federation.jwks_cache_secs);
        let clock_skew_secs = i64::try_from(bff.app.limits.server.preflight.clock_skew_http_fail_s)
            .unwrap_or(i64::MAX);
        Ok(Self {
            config,
            http,
            secret,
            callback,
            jwks_cache: tokio::sync::RwLock::new(None),
            jwks_refresh: tokio::sync::Mutex::new(()),
            jwks_cache_secs,
            clock_skew_secs,
        })
    }

    #[cfg(test)]
    pub(super) async fn age_jwks_cache(&self, secs: i64) {
        if let Some(cached) = self.jwks_cache.write().await.as_mut() {
            cached.fetched_at = cached.fetched_at.saturating_sub(secs);
        }
    }

    pub(super) fn account(&self, binding: &str) -> Option<&Account> {
        self.config.accounts.get(binding)
    }

    async fn fetch_jwks(&self, required_kid: Option<&str>) -> Result<JwkSet, Error> {
        let kid = required_kid.filter(|id| !id.is_empty());
        let has_kid = |keys: &JwkSet| {
            kid.is_none_or(|id| {
                keys.keys
                    .iter()
                    .any(|key| key.common.key_id.as_deref() == Some(id))
            })
        };
        let now = Timestamp::now().as_second();
        if let Some(cached) = self.jwks_cache.read().await.as_ref()
            && now.saturating_sub(cached.fetched_at) < self.jwks_cache_secs
            && has_kid(&cached.keys)
        {
            return Ok(cached.keys.clone());
        }
        let _refresh = self.jwks_refresh.lock().await;
        let now = Timestamp::now().as_second();
        if let Some(cached) = self.jwks_cache.read().await.as_ref()
            && now.saturating_sub(cached.fetched_at) < self.jwks_cache_secs
        {
            let cooldown = self.clock_skew_secs.min(self.jwks_cache_secs);
            if has_kid(&cached.keys) || now.saturating_sub(cached.fetched_at) < cooldown {
                return Ok(cached.keys.clone());
            }
        }
        let jwks: JwkSet = read_json(
            self.http
                .get(self.config.jwks_uri.clone())
                .send()
                .await
                .map_err(|_| Error::Unavailable)?,
        )
        .await?;
        let fetched_at = Timestamp::now().as_second();
        *self.jwks_cache.write().await = Some(CachedJwks {
            keys: jwks.clone(),
            fetched_at,
        });
        Ok(jwks)
    }

    async fn exchange(&self, code: &str, login: &Login) -> Result<(String, Account), Error> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.callback.as_str()),
            ("code_verifier", &login.verifier),
        ];
        let mut request = self.http.post(self.config.token_endpoint.clone());
        match (&self.secret, &self.config.client_secret_method) {
            (None, _) => form.push(("client_id", &self.config.client_id)),
            (Some(secret), ClientSecretMethod::Post) => {
                form.push(("client_id", &self.config.client_id));
                form.push(("client_secret", secret.as_str()));
            }
            (Some(secret), ClientSecretMethod::Basic) => {
                let client = form_component(&self.config.client_id);
                let secret = Zeroizing::new(form_component(secret));
                request = request.basic_auth(client, Some(secret.as_str()));
            }
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let token: TokenResponse = read_json(
            request
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(body)
                .send()
                .await
                .map_err(|_| Error::Unavailable)?,
        )
        .await?;
        let header = decode_header(&token.id_token).map_err(|_| Error::Invalid)?;
        let jwks = self.fetch_jwks(header.kid.as_deref()).await?;
        self.verify(&token.id_token, &login.nonce, &jwks)
    }

    fn verify(&self, token: &str, nonce: &str, jwks: &JwkSet) -> Result<(String, Account), Error> {
        let header = decode_header(token).map_err(|_| Error::Invalid)?;
        if !matches!(
            header.alg,
            Algorithm::RS256 | Algorithm::ES256 | Algorithm::EdDSA
        ) || header.crit.is_some()
        {
            return Err(Error::Invalid);
        }
        let id = header
            .kid
            .as_deref()
            .filter(|id| !id.is_empty())
            .ok_or(Error::Invalid)?;
        let mut keys = jwks
            .keys
            .iter()
            .filter(|key| key.common.key_id.as_deref() == Some(id));
        let key = keys.next().ok_or(Error::Invalid)?;
        if keys.next().is_some()
            || key
                .common
                .key_algorithm
                .is_some_and(|algorithm| algorithm != header.alg.into())
            || key
                .common
                .public_key_use
                .as_ref()
                .is_some_and(|usage| *usage != PublicKeyUse::Signature)
            || key
                .common
                .key_operations
                .as_ref()
                .is_some_and(|operations| !operations.contains(&KeyOperations::Verify))
        {
            return Err(Error::Invalid);
        }
        let key = DecodingKey::from_jwk(key).map_err(|_| Error::Invalid)?;
        let mut validation = Validation::new(header.alg);
        validation.set_audience(&[&self.config.client_id]);
        validation.set_issuer(&[self.config.issuer.as_str()]);
        validation.set_required_spec_claims(&["exp", "sub", "iss", "aud"]);
        validation.validate_nbf = true;
        validation.leeway = u64::try_from(self.clock_skew_secs).unwrap_or(0);
        let claims = decode::<Claims>(token, &key, &validation)
            .map_err(|_| Error::Invalid)?
            .claims;
        let audience_matches = match &claims.aud {
            Audience::Client(client) => client == &self.config.client_id,
            Audience::Clients(clients) => clients.as_slice() == [self.config.client_id.as_str()],
        };
        let now = Timestamp::now().as_second();
        if !audience_matches
            || !constant_time_eq(&claims.nonce, nonce)
            || claims.exp <= now.saturating_sub(self.clock_skew_secs)
            || claims.iat > now.saturating_add(self.clock_skew_secs)
            || claims.sub.is_empty()
            || claims.sub.len() > 255
            || !claims.sub.is_ascii()
            || claims
                .azp
                .as_ref()
                .is_some_and(|azp| azp != &self.config.client_id)
        {
            return Err(Error::Invalid);
        }
        let binding = super::config::binding_key(
            &[&self.config.issuer, &self.config.client_id],
            &claims.sub,
        )?;
        let account = self.account(&binding).cloned().ok_or(Error::Forbidden)?;
        Ok((binding, account))
    }
}

fn form_component(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

pub(super) fn router(bff: Arc<Bff>, rp: Arc<Rp>, plane: RoutePlane) -> Router {
    mount_owner_routes(
        OwnerModule::Oidc,
        ListenerKind::Api,
        plane,
        |spec| matches!(spec.condition, None | Some(RouteCondition::Oidc)),
        binding_for,
    )
    .with_state((bff, rp))
}

async fn login(
    State((bff, rp)): State<(Arc<Bff>, Arc<Rp>)>,
    request: Request,
) -> Result<Response, Error> {
    bff.begin_login(&request)?;
    let (state, browser) = begin_flow()?;
    let login = Login {
        verifier: random()?,
        nonce: random()?,
    };
    let challenge = URL_SAFE_NO_PAD.encode(sha256_digest(login.verifier.as_bytes()));
    let mut endpoint = rp.config.authorization_endpoint.clone();
    endpoint.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("scope", "openid"),
        ("client_id", rp.config.client_id.as_str()),
        ("redirect_uri", rp.callback.as_str()),
        ("state", &state),
        ("nonce", &login.nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    let lifetime = bff.flow_lifetime();
    bff.save_pending(&flow_key(PROTOCOL, &state, &browser), &login, lifetime)?;
    redirect(
        endpoint.as_str(),
        [bff.flow_cookie(PROTOCOL, &browser, "Lax", lifetime)?],
    )
}

async fn callback(
    State((bff, rp)): State<(Arc<Bff>, Arc<Rp>)>,
    Query(query): Query<Callback>,
    request: Request,
) -> Result<Response, Error> {
    let key = bff.login_finish(&request, PROTOCOL, &query.correlation)?;
    let login: Login = bff.take_pending(&key)?;
    if query.code.is_empty()
        || query
            .iss
            .as_deref()
            .is_some_and(|iss| iss != rp.config.issuer.as_str())
    {
        return Err(Error::Invalid);
    }
    let (binding, account) = rp.exchange(&query.code, &login).await?;
    redirect(
        "/",
        [
            bff.issue_session(account, SignIn::Oidc(binding))?,
            bff.flow_cookie(PROTOCOL, "", "Lax", 0)?,
        ],
    )
}

async fn read_json<T: DeserializeOwned>(response: reqwest::Response) -> Result<T, Error> {
    let mut response = response.error_for_status().map_err(|_| Error::Invalid)?;
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
        if bytes.len().saturating_add(chunk.len()) > MAX_PROVIDER_RESPONSE {
            return Err(Error::Invalid);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
}

#[cfg(test)]
mod tests {
    use grdr_identity::jwt_keys::TokenKeyRing;
    use serde_json::json;

    use super::*;
    use crate::auth::{AuthPlane, DEFAULT_TENANT};
    use crate::store::{AppState, StorageBackend};

    #[test]
    fn a_signed_id_token_must_match_the_client_issuer_and_browser_nonce() {
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let mut bff = Bff::new(
            app,
            AuthPlane::Console,
            "https://console.example.test".parse().unwrap(),
        )
        .unwrap();
        let issuer = "https://login.example.test";
        let rp = Rp::new(
            &bff,
            Config {
                issuer: issuer.into(),
                authorization_endpoint: format!("{issuer}/authorize").parse().unwrap(),
                token_endpoint: format!("{issuer}/token").parse().unwrap(),
                jwks_uri: format!("{issuer}/keys").parse().unwrap(),
                client_id: "console-client".into(),
                client_secret_env: None,
                client_secret_method: ClientSecretMethod::default(),
                accounts: BTreeMap::from([(
                    "idp-subject".into(),
                    Account {
                        id: "acc_signed_in".into(),
                        tenant: DEFAULT_TENANT.into(),
                        scopes: vec![],
                    },
                )]),
            },
        )
        .unwrap();

        let trusted = TokenKeyRing::generate().unwrap();
        let untrusted = TokenKeyRing::generate().unwrap();
        let jwks: JwkSet =
            serde_json::from_value(serde_json::to_value(trusted.jwk_set()).unwrap()).unwrap();
        let now = Timestamp::now().as_second();
        let expected_nonce =
            crate::auth::random_csprng_hex("bff.oidc.test.nonce", b"expected").unwrap();
        let mismatch_nonce =
            crate::auth::random_csprng_hex("bff.oidc.test.nonce", b"mismatch").unwrap();
        assert_ne!(expected_nonce, mismatch_nonce);
        let claims = json!({
            "iss": issuer, "aud": "console-client", "sub": "idp-subject",
            "iat": now, "exp": now.saturating_add(60), "nonce": expected_nonce
        });
        let mut shared = claims.clone();
        shared["aud"] = json!(["operator-client", "console-client"]);
        shared["azp"] = json!("console-client");
        let signed = trusted.sign_jwt("JWT", &shared).unwrap();
        assert_eq!(
            rp.verify(&signed, &expected_nonce, &jwks).unwrap_err(),
            Error::Invalid
        );
        let signed = trusted.sign_jwt("JWT", &claims).unwrap();
        assert_eq!(
            rp.verify(&signed, &expected_nonce, &jwks).unwrap().1.id,
            "acc_signed_in"
        );
        assert_eq!(
            rp.verify(&signed, &mismatch_nonce, &jwks).unwrap_err(),
            Error::Invalid
        );
        let signed = untrusted.sign_jwt("JWT", &claims).unwrap();
        assert_eq!(
            rp.verify(&signed, &expected_nonce, &jwks).unwrap_err(),
            Error::Invalid
        );

        for (name, value, error) in [
            ("sub", json!("unknown-subject"), Error::Forbidden),
            ("aud", json!("operator-client"), Error::Invalid),
            (
                "aud",
                json!(["operator-client", "console-client"]),
                Error::Invalid,
            ),
            (
                "iss",
                json!("https://operator-sso.example.test/"),
                Error::Invalid,
            ),
            (
                "exp",
                json!(now.saturating_sub(rp.clock_skew_secs.saturating_add(1))),
                Error::Invalid,
            ),
            (
                "iat",
                json!(now.saturating_add(rp.clock_skew_secs.saturating_add(5))),
                Error::Invalid,
            ),
        ] {
            let mut claims = claims.clone();
            claims[name] = value;
            let token = trusted.sign_jwt("JWT", &claims).unwrap();
            assert_eq!(
                rp.verify(&token, &expected_nonce, &jwks).unwrap_err(),
                error
            );
        }
        let mut skewed_claims = claims.clone();
        skewed_claims["iat"] = json!(now.saturating_add(5));
        let skewed = trusted.sign_jwt("JWT", &skewed_claims).unwrap();
        assert_eq!(
            rp.verify(&skewed, &expected_nonce, &jwks).unwrap().1.id,
            "acc_signed_in"
        );

        let signed = trusted.sign_jwt("JWT", &claims).unwrap();
        let (binding, account) = rp.verify(&signed, &expected_nonce, &jwks).unwrap();
        bff.oidc = Some(Arc::new(rp));
        let cookie = bff.issue_session(account, SignIn::Oidc(binding)).unwrap();
        let cookie = cookie.to_str().unwrap().split(';').next().unwrap();
        let request = Request::builder()
            .uri("/bff/session")
            .header("host", "console.example.test")
            .header("sec-fetch-site", "same-origin")
            .header("cookie", cookie)
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(bff.require_session(&request, false).is_ok());
        bff.oidc = None;
        assert!(matches!(
            bff.require_session(&request, false),
            Err(Error::Invalid)
        ));
    }
}
