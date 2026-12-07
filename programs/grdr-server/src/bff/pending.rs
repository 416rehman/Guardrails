// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use grdr_crypto::{open_token, seal_token, sha256_hex};
use jiff::Timestamp;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::auth::single_header;
use crate::routes::rest::rate_limit::{TrafficClass, rate_limited_response};
use crate::store::kv::{Expect, KvError, Versioned};

use super::session::add_duration;
use super::{Bff, BrowserPlane, Error, FETCH_SITE, cookie, private_response, random};

#[derive(Serialize, Deserialize)]
struct Pending {
    expires_at: i64,
    sealed: String,
}

impl Bff {
    pub(crate) fn start_expiry_worker(self: &Arc<Self>) {
        let realm = Arc::downgrade(self);
        let interval = Duration::from_secs(self.flow_lifetime().max(1));
        tokio::spawn(async move {
            while let Some(bff) = realm.upgrade() {
                if !matches!(
                    tokio::task::spawn_blocking(move || bff.purge_expired()).await,
                    Ok(Ok(()))
                ) {
                    tracing::warn!(
                        code = grdr_model::error::CODE_STORE_IO,
                        "Browser authentication record cleanup failed"
                    );
                }
                tokio::time::sleep(interval).await;
            }
        });
    }

    pub(super) fn purge_expired(&self) -> Result<(), KvError> {
        let now = Timestamp::now().as_second();
        for (key, stored) in self.kv.list::<serde_json::Value>(self.realm, "")? {
            let is_ephemeral = key.starts_with("pending/")
                || key.starts_with(super::session::SESSION_PREFIX)
                || key.starts_with(super::saml::REPLAY_PREFIX);
            if is_ephemeral && stored.value.is_null() {
                self.kv.delete(self.realm, &key)?;
                continue;
            }
            let expires_at =
                if key.starts_with("pending/") || key.starts_with(super::session::SESSION_PREFIX) {
                    stored
                        .value
                        .get("expires_at")
                        .and_then(serde_json::Value::as_i64)
                } else if key.starts_with(super::saml::REPLAY_PREFIX) {
                    stored.value.as_i64()
                } else {
                    None
                };
            if expires_at.is_none_or(|expires_at| expires_at >= now) {
                continue;
            }
            if key.starts_with(super::saml::REPLAY_PREFIX)
                && !self.kv.replace_if_unchanged(
                    self.realm,
                    &key,
                    &stored,
                    serde_json::Value::Null,
                )?
            {
                continue;
            }
            self.kv.delete(self.realm, &key)?;
        }
        Ok(())
    }

    pub(super) fn begin_login(&self, request: &Request) -> Result<(), Error> {
        if !self.same_host(request)
            || !matches!(
                single_header(request.headers(), FETCH_SITE),
                Some("none" | "same-origin")
            )
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn flow_cookie_for_test(
        &self,
        protocol: &str,
        browser: &str,
    ) -> Result<HeaderValue, Error> {
        self.flow_cookie(protocol, browser, "Lax", 300)
    }

    pub(super) fn flow_cookie(
        &self,
        protocol: &str,
        browser: &str,
        same_site: &str,
        lifetime: u64,
    ) -> Result<HeaderValue, Error> {
        let value = if browser.is_empty() {
            Zeroizing::new(String::new())
        } else {
            let tenant = self.expected_tenant().ok_or(Error::Unavailable)?;
            let payload = Zeroizing::new(format!("{tenant}|{browser}").into_bytes());
            Zeroizing::new(
                seal_token(&self.key, self.realm, protocol.as_bytes(), &payload)
                    .map_err(|_| Error::Unavailable)?,
            )
        };
        self.cookie_header(
            &self.flow_cookie_name(protocol),
            &value,
            same_site,
            lifetime,
        )
    }

    pub(super) fn login_finish(
        &self,
        request: &Request,
        protocol: &str,
        state: &str,
    ) -> Result<String, Error> {
        if !valid_id(state) {
            return Err(Error::Invalid);
        }
        let browser = self.flow_browser(request, protocol)?;
        Ok(flow_key(protocol, state, &browser))
    }

    pub(crate) fn flow_organisation(
        &self,
        headers: &HeaderMap,
        path: &str,
    ) -> Option<grdr_ports::OrgId> {
        let protocol = match path {
            "/auth/callback" => "oidc",
            "/auth/saml/acs" => "saml",
            _ => return None,
        };
        let (tenant, _) = self.open_flow_payload(headers, protocol).ok()?;
        grdr_ports::OrgId::new(tenant).ok()
    }

    fn open_flow_payload(
        &self,
        headers: &HeaderMap,
        protocol: &str,
    ) -> Result<(String, String), Error> {
        let raw = cookie(headers, &self.flow_cookie_name(protocol))?.ok_or(Error::Invalid)?;
        if raw.len() > 512 {
            return Err(Error::Invalid);
        }
        let plain = Zeroizing::new(
            open_token(&self.key, self.realm, protocol.as_bytes(), raw)
                .map_err(|_| Error::Invalid)?,
        );
        let text = std::str::from_utf8(&plain).map_err(|_| Error::Invalid)?;
        let (tenant, browser) = text.split_once('|').ok_or(Error::Invalid)?;
        if tenant.is_empty() || !valid_id(browser) {
            return Err(Error::Invalid);
        }
        Ok((tenant.to_owned(), browser.to_owned()))
    }

    pub(super) fn flow_browser(&self, request: &Request, protocol: &str) -> Result<String, Error> {
        if !self.same_host(request) {
            return Err(Error::Forbidden);
        }
        let (tenant, browser) = self.open_flow_payload(request.headers(), protocol)?;
        if Some(tenant.as_str()) != self.expected_tenant() {
            return Err(Error::Invalid);
        }
        Ok(browser)
    }

    fn flow_cookie_name(&self, protocol: &str) -> String {
        let realm = match self.plane {
            BrowserPlane::Console => "console",
            BrowserPlane::Operator => "operator",
        };
        format!("__Host-grdr_{realm}_{protocol}")
    }

    pub(super) fn save_pending<T: Serialize>(
        &self,
        key: &str,
        value: &T,
        lifetime: u64,
    ) -> Result<(), Error> {
        let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::Unavailable)?);
        let sealed = seal_token(&self.key, self.realm, key.as_bytes(), &bytes)
            .map_err(|_| Error::Unavailable)?;
        let expires_at = add_duration(Timestamp::now().as_second(), lifetime);
        self.kv
            .put(
                self.realm,
                key,
                Expect::Absent,
                &Some(Pending { expires_at, sealed }),
            )
            .map_err(|_| Error::Unavailable)?;
        Ok(())
    }

    pub(super) fn take_pending<T: DeserializeOwned>(&self, key: &str) -> Result<T, Error> {
        let Some(Versioned {
            version,
            value: Some(pending),
        }) = self
            .kv
            .get::<Option<Pending>>(self.realm, key)
            .map_err(|_| Error::Unavailable)?
        else {
            return Err(Error::Invalid);
        };
        self.kv
            .put(
                self.realm,
                key,
                Expect::Version(version),
                &Option::<Pending>::None,
            )
            .map_err(|error| match error {
                KvError::Mismatch { .. } => Error::Invalid,
                KvError::Storage(_) => Error::Unavailable,
            })?;
        self.kv
            .delete(self.realm, key)
            .map_err(|_| Error::Unavailable)?;
        if Timestamp::now().as_second() >= pending.expires_at {
            return Err(Error::Invalid);
        }
        let bytes = Zeroizing::new(
            open_token(&self.key, self.realm, key.as_bytes(), &pending.sealed)
                .map_err(|_| Error::Unavailable)?,
        );
        serde_json::from_slice(&bytes).map_err(|_| Error::Unavailable)
    }

    pub(super) fn flow_lifetime(&self) -> u64 {
        self.limits.server.rest.console_launch_secs
    }
}

pub(super) async fn limit_ceremony_requests(
    State(bff): State<Arc<Bff>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if path.starts_with("/auth/") && path != "/auth/logout" {
        let bucket = request
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map_or_else(
                || "browser-auth:local".to_owned(),
                |axum::extract::ConnectInfo(addr)| format!("browser-auth:{}", addr.ip()),
            );
        let decision = bff
            .rate_limit
            .check(bff.realm, &bucket, TrafficClass::Critical)
            .await;
        if !decision.allowed {
            let window =
                i64::try_from(bff.limits.server.rest.rate_limit_window_secs).unwrap_or(i64::MAX);
            return private_response(rate_limited_response(&decision, window));
        }
    }
    next.run(request).await
}

pub(super) fn flow_key(protocol: &str, state: &str, browser: &str) -> String {
    format!(
        "pending/{protocol}/{}",
        sha256_hex(format!("{state}/{browser}").as_bytes())
    )
}

pub(super) fn valid_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn begin_flow() -> Result<(String, String), Error> {
    Ok((random()?, random()?))
}

pub(super) fn redirect(
    location: &str,
    cookies: impl IntoIterator<Item = HeaderValue>,
) -> Result<Response, Error> {
    let location = HeaderValue::from_str(location).map_err(|_| Error::Unavailable)?;
    let mut response = private_response((StatusCode::SEE_OTHER, [(header::LOCATION, location)]));
    for cookie in cookies {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthPlane;
    use crate::store::{AppState, StorageBackend};

    #[test]
    fn cleanup_removes_expired_pending_and_replay_records_only() {
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let bff = Bff::new(
            app,
            AuthPlane::Console,
            "https://console.example.test".parse().unwrap(),
        )
        .unwrap();
        let now = Timestamp::now().as_second();
        let expired = now.saturating_sub(10);
        bff.kv
            .put(
                bff.realm,
                "pending/expired",
                Expect::Absent,
                &Pending {
                    expires_at: expired,
                    sealed: String::new(),
                },
            )
            .unwrap();
        bff.save_pending("pending/live", &"challenge", 60).unwrap();
        bff.kv
            .put(bff.realm, "replay/saml/expired", Expect::Absent, &expired)
            .unwrap();
        bff.kv
            .put(bff.realm, "epoch/current", Expect::Absent, &1)
            .unwrap();

        bff.purge_expired().unwrap();
        assert!(
            bff.kv
                .get::<Pending>(bff.realm, "pending/expired")
                .unwrap()
                .is_none()
        );
        assert!(
            bff.kv
                .get::<i64>(bff.realm, "replay/saml/expired")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            bff.take_pending::<String>("pending/live").unwrap(),
            "challenge"
        );
        assert_eq!(
            bff.kv
                .get::<u64>(bff.realm, "epoch/current")
                .unwrap()
                .unwrap()
                .value,
            1
        );
    }
}
