// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::StreamExt as _;
use grdr_crypto::{open_token, seal_token, sha256_hex};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio_stream::wrappers::BroadcastStream;

use crate::auth::{
    AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind, constant_time_eq, single_header,
};
use crate::store::kv::{Expect, KvError, Versioned};

use super::{
    Account, Bff, CSRF_HEADER, Error, SignIn, cookie, is_mutation, private_response, random,
};

pub(super) const SESSION_PREFIX: &str = "session/";
const EPOCH_PREFIX: &str = "epoch/";
const LIVE_RECHECK: Duration = Duration::from_secs(1);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Logout {
    #[serde(default)]
    all_sessions: bool,
}

#[derive(Serialize)]
struct SessionInfo<'a> {
    account: &'a Account,
    sign_in_method: &'static str,
    csrf_token: &'a str,
    expires_at: i64,
    idle_expires_at: i64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Session {
    pub account: Account,
    pub(super) source: SignIn,
    pub csrf: String,
    pub expires_at: i64,
    pub idle_expires_at: i64,
    pub(super) authenticated_at: i64,
    epoch: u64,
}

impl Bff {
    pub(super) fn session_token<'a>(&self, headers: &'a HeaderMap) -> Result<&'a str, Error> {
        cookie(headers, self.cookie_name)?.ok_or(Error::Invalid)
    }

    #[cfg(test)]
    pub(crate) fn issue(&self, account: Account) -> Result<HeaderValue, Error> {
        self.issue_session(account, SignIn::Test)
    }

    #[cfg(test)]
    pub(super) fn backdate_session(&self, cookie: &str, secs_ago: i64) -> Result<(), Error> {
        let (_, token) = cookie.split_once('=').ok_or(Error::Invalid)?;
        let key = self.open_session_key(token)?;
        let mut stored = self.read_session(&key)?;
        stored.value.authenticated_at = stored.value.authenticated_at.saturating_sub(secs_ago);
        self.kv
            .put(
                self.realm,
                &key,
                Expect::Version(stored.version),
                &stored.value,
            )
            .map_err(|_| Error::Unavailable)?;
        Ok(())
    }

    pub(crate) fn issue_session(
        &self,
        account: Account,
        source: SignIn,
    ) -> Result<HeaderValue, Error> {
        if !self.accepts_sign_in(&account, &source) {
            return Err(Error::Forbidden);
        }
        self.bind_sign_in(&account, &source)?;
        super::bootstrap::record_operator_sign_in(self)?;
        let limits = &self.limits.server.rest;
        let lifetime = limits.console_session_secs;
        let now = Timestamp::now().as_second();
        let id = zeroize::Zeroizing::new(random()?);
        let expires_at = add_duration(now, lifetime);
        let session = Session {
            epoch: self.epoch(&account)?,
            account,
            source,
            csrf: random()?,
            expires_at,
            idle_expires_at: expires_at.min(add_duration(now, limits.console_session_idle_secs)),
            authenticated_at: now,
        };
        let payload = zeroize::Zeroizing::new(
            format!("{}|{}", session.account.tenant, id.as_str()).into_bytes(),
        );
        let token = zeroize::Zeroizing::new(
            seal_token(&self.key, self.realm, self.origin_text.as_bytes(), &payload)
                .map_err(|_| Error::Unavailable)?,
        );
        let header = self.cookie_header(self.cookie_name, &token, "Lax", lifetime)?;
        self.kv
            .put(
                self.realm,
                &session_key(id.as_bytes()),
                Expect::Absent,
                &session,
            )
            .map_err(|_| Error::Unavailable)?;
        Ok(header)
    }

    pub(super) fn require_session(
        &self,
        request: &Request,
        touch: bool,
    ) -> Result<Versioned<Session>, Error> {
        self.authenticate(request, self.session_token(request.headers())?, touch)
    }

    pub(super) fn authenticate(
        &self,
        request: &Request,
        token: &str,
        touch: bool,
    ) -> Result<Versioned<Session>, Error> {
        let mutation = is_mutation(request.method());
        if !self.same_origin(request, mutation) {
            return Err(Error::Forbidden);
        }
        let key = self.open_session_key(token)?;
        loop {
            let mut stored = self.read_session(&key)?;
            if mutation
                && !single_header(request.headers(), CSRF_HEADER)
                    .is_some_and(|value| constant_time_eq(value, &stored.value.csrf))
            {
                return Err(Error::Forbidden);
            }
            let idle_expires_at = stored.value.expires_at.min(add_duration(
                Timestamp::now().as_second(),
                self.limits.server.rest.console_session_idle_secs,
            ));
            if !touch || idle_expires_at <= stored.value.idle_expires_at {
                return Ok(stored);
            }
            stored.value.idle_expires_at = idle_expires_at;
            match self.kv.put(
                self.realm,
                &key,
                Expect::Version(stored.version),
                &stored.value,
            ) {
                Ok(version) => {
                    stored.version = version;
                    return Ok(stored);
                }
                Err(KvError::Mismatch { .. }) => {}
                Err(KvError::Storage(_)) => return Err(Error::Unavailable),
            }
        }
    }

    pub(crate) fn session_organisation(&self, headers: &HeaderMap) -> Option<grdr_ports::OrgId> {
        let token = self.session_token(headers).ok()?;
        let (tenant, _) = self.open_session_payload(token).ok()?;
        grdr_ports::OrgId::new(tenant).ok()
    }

    fn open_session_payload(
        &self,
        token: &str,
    ) -> Result<(String, zeroize::Zeroizing<Vec<u8>>), Error> {
        if token.len() > 512 {
            return Err(Error::Invalid);
        }
        let plain = zeroize::Zeroizing::new(
            open_token(&self.key, self.realm, self.origin_text.as_bytes(), token)
                .map_err(|_| Error::Invalid)?,
        );
        let text = std::str::from_utf8(&plain).map_err(|_| Error::Invalid)?;
        let (tenant, id) = text.split_once('|').ok_or(Error::Invalid)?;
        if tenant.is_empty() || id.is_empty() {
            return Err(Error::Invalid);
        }
        Ok((
            tenant.to_owned(),
            zeroize::Zeroizing::new(id.as_bytes().to_vec()),
        ))
    }

    pub(super) fn open_session_key(&self, token: &str) -> Result<String, Error> {
        let (tenant, id) = self.open_session_payload(token)?;
        if Some(tenant.as_str()) != self.expected_tenant() {
            return Err(Error::Invalid);
        }
        Ok(session_key(&id))
    }

    pub(super) fn read_session(&self, key: &str) -> Result<Versioned<Session>, Error> {
        let Some(stored) = self
            .kv
            .get::<Session>(self.realm, key)
            .map_err(|_| Error::Unavailable)?
        else {
            return Err(Error::Invalid);
        };
        let value = &stored.value;
        let now = Timestamp::now().as_second();
        if !self.accepts_sign_in(&value.account, &value.source)
            || now >= value.expires_at
            || now >= value.idle_expires_at
            || value.epoch != self.epoch(&value.account)?
        {
            return Err(Error::Invalid);
        }
        Ok(stored)
    }

    pub(super) fn revoke(&self, token: &str, account: &Account, all: bool) -> Result<(), Error> {
        if all {
            self.kv
                .update::<u64, _>(self.realm, &epoch_key(account), |epoch| {
                    epoch.saturating_add(1)
                })
                .map_err(|_| Error::Unavailable)?;
        }
        self.kv
            .delete(self.realm, &self.open_session_key(token)?)
            .map_err(|_| Error::Unavailable)?;
        Ok(())
    }

    fn epoch(&self, account: &Account) -> Result<u64, Error> {
        self.kv
            .get::<u64>(self.realm, &epoch_key(account))
            .map(|epoch| epoch.map_or(0, |stored| stored.value))
            .map_err(|_| Error::Unavailable)
    }
}

fn session_key(id: &[u8]) -> String {
    format!("{SESSION_PREFIX}{}", sha256_hex(id))
}

fn epoch_key(account: &Account) -> String {
    format!(
        "{EPOCH_PREFIX}{}/{}",
        account.tenant,
        sha256_hex(account.id.as_bytes())
    )
}

pub(super) fn add_duration(epoch: i64, seconds: u64) -> i64 {
    epoch.saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX))
}

pub(super) async fn live(State(bff): State<Arc<Bff>>, request: Request) -> Result<Response, Error> {
    let session = bff.require_session(&request, false)?.value;
    let key = bff.open_session_key(bff.session_token(request.headers())?)?;
    let Some(app) = bff.console.as_ref() else {
        return Err(Error::Forbidden);
    };
    let check_org = app.org_id().clone();
    let check_dir = app.organisation_directory.clone();
    let org_stream_open = move || {
        check_dir
            .current(&check_org)
            .is_ok_and(|org| org.is_some_and(|o| o.has_tenant_data()))
    };
    if !org_stream_open() {
        return Err(Error::Forbidden);
    }
    let rx = app.live_tx.subscribe();
    let mut lifecycle_rx = app.operator_plane.org_lifecycle_tx.subscribe();
    let roles = bff
        .role_bindings
        .roles(&session.account.tenant, &session.account.id);
    let auth = AuthContext {
        principal_id: session.account.id,
        tenant_id: session.account.tenant,
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles,
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    };
    let active = Arc::clone(&bff);
    let app = app.clone();
    let active_key = key.clone();
    let stream = BroadcastStream::new(rx).filter_map(move |message| {
        let event = message.ok().filter(|event| {
            event.tenant == auth.tenant_id && crate::access::permits(&app, &auth, event.permission)
        });
        let event = event.and_then(|event| {
            active.read_session(&active_key).ok()?;
            let topic = event.event.topic.clone();
            let payload = grdr_model::proto_conv::live_event_to_proto(&event.event);
            let json = serde_json::to_string(&payload).ok()?;
            Some(Ok::<_, Infallible>(
                Event::default().event(topic).data(json),
            ))
        });
        std::future::ready(event)
    });
    let stream = stream.take_until(async move {
        while bff.read_session(&key).is_ok() && org_stream_open() {
            tokio::select! {
                _ = lifecycle_rx.recv() => {}
                _ = tokio::time::sleep(LIVE_RECHECK) => {}
            }
        }
    });
    Ok(private_response(
        Sse::new(stream).keep_alive(KeepAlive::default()),
    ))
}

pub(super) async fn session_info(
    State(bff): State<Arc<Bff>>,
    request: Request,
) -> Result<Response, Error> {
    let session = bff.require_session(&request, true)?;
    let session = &session.value;
    Ok(private_response(Json(SessionInfo {
        account: &session.account,
        sign_in_method: session.source.label(),
        csrf_token: &session.csrf,
        expires_at: session.expires_at,
        idle_expires_at: session.idle_expires_at,
    })))
}

pub(super) async fn logout(
    State(bff): State<Arc<Bff>>,
    request: Request,
) -> Result<Response, Error> {
    let session = bff.require_session(&request, false)?;
    let token = bff.session_token(request.headers())?.to_owned();
    let Json(input) = <Json<Logout> as axum::extract::FromRequest<()>>::from_request(request, &())
        .await
        .map_err(|_| Error::Forbidden)?;
    bff.revoke(&token, &session.value.account, input.all_sessions)?;
    let clear = bff.cookie_header(bff.cookie_name, "", "Lax", 0)?;
    Ok(private_response((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, clear)],
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::organisation_tests::FIXTURE_ID;
    use crate::store::{AppState, StorageBackend};

    #[test]
    fn an_expired_idle_or_absolute_deadline_refuses_an_otherwise_valid_session() {
        let app = AppState::init(StorageBackend::Memory, false).unwrap();
        let bff = Bff::new(
            app,
            AuthPlane::Console,
            "https://console.example.test".parse().unwrap(),
        )
        .unwrap();
        for idle_expiry in [false, true] {
            let issued = bff
                .issue(Account {
                    id: "acc_user".into(),
                    tenant: FIXTURE_ID.into(),
                    roles: vec![],
                })
                .unwrap();
            let cookie = issued.to_str().unwrap().split(';').next().unwrap();
            let (_, token) = cookie.split_once('=').unwrap();
            let key = bff.open_session_key(token).unwrap();
            let Versioned { version, mut value } = bff.read_session(&key).unwrap();
            let now = Timestamp::now().as_second();
            if idle_expiry {
                value.idle_expires_at = now;
            } else {
                value.expires_at = now;
            }
            bff.kv
                .put(bff.realm, &key, Expect::Version(version), &value)
                .unwrap();
            assert!(matches!(bff.read_session(&key), Err(Error::Invalid)));
        }
    }
}
