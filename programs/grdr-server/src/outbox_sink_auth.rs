// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::sha256_hex;
use grdr_egress::{DeliveryOutcome, EgressPolicy, HttpRequest, is_valid_dns_suffix, send};
use grdr_export::ExportError;
use grdr_integrations::manifest::SecretRef;
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::deliver::DispatchError;
use super::sink_manifest::{DEFAULT_AUTHORIZATION_WORD, check_header_name};
use super::tuning::seconds_to_ms;

const API_KEY_WORD: &str = "ApiKey";
const BASIC_WORD: &str = "Basic";
const AUTHORIZATION: &str = "authorization";
const TOKEN_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
const TOKEN_GRANT: &str = "client_credentials";

static TOKENS: LazyLock<Mutex<BTreeMap<String, CachedToken>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// The authentication schemes a sink manifest can allow and a destination can choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    None,
    Bearer,
    ApiKey,
    Basic,
    Header,
    Oauth2ClientCredentials,
    AwsSigv4,
}

/// How a destination proves itself to its receiver. Every secret is a reference resolved through
/// the outbox keystore at delivery time, so no value is stored here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scheme", rename_all = "snake_case", deny_unknown_fields)]
pub enum SinkAuth {
    #[default]
    None,
    Bearer {
        secret_ref: SecretRef,
    },
    ApiKey {
        secret_ref: SecretRef,
    },
    Basic {
        username: String,
        secret_ref: SecretRef,
    },
    Header {
        name: String,
        secret_ref: SecretRef,
    },
    Oauth2ClientCredentials {
        token_url: String,
        client_id: String,
        secret_ref: SecretRef,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
    },
    AwsSigv4 {
        access_key_id: SecretRef,
        secret_access_key: SecretRef,
        region: String,
    },
}

struct CachedToken {
    token: Zeroizing<String>,
    refresh_at_ms: i64,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// What the headers of one HTTP delivery are built from.
pub(super) struct HttpAuthContext<'a> {
    pub(super) secrets: &'a BTreeMap<String, String>,
    pub(super) egress: &'a EgressPolicy,
    pub(super) authorization_word: Option<&'a str>,
    pub(super) now: Timestamp,
}

impl SinkAuth {
    pub(super) fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    pub(super) fn kind(&self) -> AuthKind {
        match self {
            Self::None => AuthKind::None,
            Self::Bearer { .. } => AuthKind::Bearer,
            Self::ApiKey { .. } => AuthKind::ApiKey,
            Self::Basic { .. } => AuthKind::Basic,
            Self::Header { .. } => AuthKind::Header,
            Self::Oauth2ClientCredentials { .. } => AuthKind::Oauth2ClientCredentials,
            Self::AwsSigv4 { .. } => AuthKind::AwsSigv4,
        }
    }

    pub(super) fn secret_refs(&self) -> Vec<&SecretRef> {
        match self {
            Self::None => Vec::new(),
            Self::Bearer { secret_ref }
            | Self::ApiKey { secret_ref }
            | Self::Basic { secret_ref, .. }
            | Self::Header { secret_ref, .. }
            | Self::Oauth2ClientCredentials { secret_ref, .. } => vec![secret_ref],
            Self::AwsSigv4 {
                access_key_id,
                secret_access_key,
                ..
            } => vec![access_key_id, secret_access_key],
        }
    }

    /// The part of the auth that decides where an item is sent. Secret references are left out:
    /// changing which secret signs a request does not change its recipient.
    pub(super) fn route_part(&self) -> Value {
        match self {
            Self::None => json!({ "scheme": AuthKind::None }),
            Self::Bearer { .. } => json!({ "scheme": AuthKind::Bearer }),
            Self::ApiKey { .. } => json!({ "scheme": AuthKind::ApiKey }),
            Self::Basic { username, .. } => {
                json!({ "scheme": AuthKind::Basic, "username": username })
            }
            Self::Header { name, .. } => json!({ "scheme": AuthKind::Header, "name": name }),
            Self::Oauth2ClientCredentials {
                token_url,
                client_id,
                scope,
                ..
            } => json!({
                "scheme": AuthKind::Oauth2ClientCredentials,
                "token_url": token_url,
                "client_id": client_id,
                "scope": scope,
            }),
            Self::AwsSigv4 { region, .. } => {
                json!({ "scheme": AuthKind::AwsSigv4, "region": region })
            }
        }
    }

    pub(super) fn validate(&self) -> Result<(), CodedError> {
        match self {
            Self::Header { name, .. } => {
                check_header_name(name, true)?;
            }
            Self::Basic { username, .. } if username.is_empty() || username.contains(':') => {
                return Err(invalid(
                    "Basic authentication needs a user name without a colon.",
                ));
            }
            Self::Oauth2ClientCredentials {
                token_url,
                client_id,
                ..
            } => {
                let parsed = url::Url::parse(token_url)
                    .ok()
                    .filter(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some());
                if parsed.is_none() || client_id.is_empty() {
                    return Err(invalid(
                        "OAuth 2 client credentials need an http or https token URL and a client id.",
                    ));
                }
            }
            Self::AwsSigv4 { region, .. } if region.is_empty() => {
                return Err(invalid("AWS Signature V4 authentication needs a region."));
            }
            _ => {}
        }
        Ok(())
    }

    /// The headers this scheme adds to an HTTP request. Signature V4 signs the whole request, so
    /// the object transport handles it and it adds none here.
    pub(super) async fn http_headers(
        &self,
        ctx: &HttpAuthContext<'_>,
    ) -> Result<BTreeMap<String, String>, DispatchError> {
        let word = ctx.authorization_word.unwrap_or(DEFAULT_AUTHORIZATION_WORD);
        let (name, value) = match self {
            Self::None | Self::AwsSigv4 { .. } => return Ok(BTreeMap::new()),
            Self::Bearer { secret_ref } => (
                AUTHORIZATION.to_owned(),
                format!("{word} {}", header_secret(ctx.secrets, secret_ref)?),
            ),
            Self::ApiKey { secret_ref } => (
                AUTHORIZATION.to_owned(),
                format!("{API_KEY_WORD} {}", header_secret(ctx.secrets, secret_ref)?),
            ),
            Self::Basic {
                username,
                secret_ref,
            } => {
                let secret = require_secret(ctx.secrets, secret_ref)?;
                let credentials = STANDARD.encode(format!("{username}:{secret}"));
                (
                    AUTHORIZATION.to_owned(),
                    format!("{BASIC_WORD} {credentials}"),
                )
            }
            Self::Header { name, secret_ref } => {
                let header = check_header_name(name, true)?;
                (
                    header.as_str().to_owned(),
                    header_secret(ctx.secrets, secret_ref)?.to_owned(),
                )
            }
            Self::Oauth2ClientCredentials {
                token_url,
                client_id,
                secret_ref,
                scope,
            } => {
                let client_secret = require_secret(ctx.secrets, secret_ref)?;
                let token = client_credentials_token(
                    token_url,
                    client_id,
                    client_secret,
                    scope.as_deref(),
                    ctx,
                )
                .await?;
                (
                    AUTHORIZATION.to_owned(),
                    format!("{word} {}", token.as_str()),
                )
            }
        };
        Ok(BTreeMap::from([(name, value)]))
    }
}

pub(super) fn require_secret<'a>(
    org_secrets: &'a BTreeMap<String, String>,
    secret_ref: &SecretRef,
) -> Result<&'a String, DispatchError> {
    org_secrets.get(&secret_ref.key).ok_or_else(|| {
        DispatchError::SecretUnresolved(format!(
            "secret `{}` is not provisioned for this destination",
            secret_ref.key
        ))
    })
}

fn header_secret<'a>(
    org_secrets: &'a BTreeMap<String, String>,
    secret_ref: &SecretRef,
) -> Result<&'a str, DispatchError> {
    let secret = require_secret(org_secrets, secret_ref)?;
    if secret.chars().any(char::is_control) {
        return Err(DispatchError::Permanent(format!(
            "secret `{}` cannot be sent in a header: it holds control characters",
            secret_ref.key
        )));
    }
    Ok(secret)
}

/// Fetches an access token for the OAuth 2 client credentials grant, reusing one until half of
/// its lifetime has passed. The cache key holds a digest of the client secret, so two
/// organisations that name the same client never share a token unless they share the secret.
async fn client_credentials_token(
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    scope: Option<&str>,
    ctx: &HttpAuthContext<'_>,
) -> Result<Zeroizing<String>, DispatchError> {
    let now_ms = ctx.now.as_millisecond();
    let cache_key = sha256_hex(
        json!([
            token_url,
            client_id,
            scope,
            sha256_hex(client_secret.as_bytes())
        ])
        .to_string()
        .as_bytes(),
    );
    if let Some(token) = cached_token(&cache_key, now_ms) {
        return Ok(token);
    }
    let body = token_request_body(client_id, client_secret, scope);
    let request = HttpRequest {
        method: "POST".to_owned(),
        url: token_url.to_owned(),
        content_type: TOKEN_CONTENT_TYPE.to_owned(),
        headers: BTreeMap::new(),
        body,
    };
    let response = send(&request, &token_endpoint_policy(token_url, ctx.egress))
        .await
        .map_err(|err| DispatchError::from(ExportError::from(err)))?;
    match DeliveryOutcome::from_http(&response, 0) {
        DeliveryOutcome::Delivered { .. } => {}
        DeliveryOutcome::RetryableFailure { reason, .. } => {
            return Err(DispatchError::Transient(format!(
                "token endpoint unavailable: {reason}"
            )));
        }
        other => {
            return Err(DispatchError::Permanent(format!(
                "token endpoint refused the client credentials: {other:?}"
            )));
        }
    }
    let parsed: TokenResponse = serde_json::from_slice(&response.body).map_err(|_| {
        DispatchError::Permanent("token endpoint returned an unreadable response".to_owned())
    })?;
    let token = Zeroizing::new(parsed.access_token);
    if token.is_empty() || token.chars().any(char::is_control) {
        return Err(DispatchError::Permanent(
            "token endpoint returned an unusable access token".to_owned(),
        ));
    }
    if let Some(lifetime_secs) = parsed.expires_in {
        let expires_at_ms = now_ms.saturating_add(seconds_to_ms(lifetime_secs));
        store_token(
            cache_key,
            CachedToken {
                token: token.clone(),
                refresh_at_ms: now_ms.midpoint(expires_at_ms),
            },
            now_ms,
        );
    }
    Ok(token)
}

fn token_request_body(client_id: &str, client_secret: &str, scope: Option<&str>) -> Vec<u8> {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("grant_type", TOKEN_GRANT)
        .append_pair("client_id", client_id)
        .append_pair("client_secret", client_secret);
    if let Some(scope) = scope {
        form.append_pair("scope", scope);
    }
    form.finish().into_bytes()
}

/// The token endpoint belongs to the identity provider, not the destination, so it is held to
/// its own host while the organisation's address rules still apply.
fn token_endpoint_policy(token_url: &str, egress: &EgressPolicy) -> EgressPolicy {
    let host = url::Url::parse(token_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
        .filter(|host| is_valid_dns_suffix(host))
        .into_iter()
        .collect();
    egress.clone().with_host_constraints(host)
}

fn cached_token(key: &str, now_ms: i64) -> Option<Zeroizing<String>> {
    let tokens = TOKENS.lock().ok()?;
    tokens
        .get(key)
        .filter(|cached| now_ms < cached.refresh_at_ms)
        .map(|cached| cached.token.clone())
}

fn store_token(key: String, token: CachedToken, now_ms: i64) {
    if let Ok(mut tokens) = TOKENS.lock() {
        tokens.retain(|_, cached| now_ms < cached.refresh_at_ms);
        tokens.insert(key, token);
    }
}

fn invalid(message: &str) -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        message,
        "Fix the destination's `auth` block.",
    )
}
