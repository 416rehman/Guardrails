// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::Response;
use futures_util::StreamExt as _;
use grdr_crypto::{open_token, seal_token, sha256_hex};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::auth::{
    AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind, constant_time_eq, single_header,
};
use crate::rpc::live_sse::{last_event_id, live_event_stream, sse_response};
use crate::store::kv::{Expect, KvError, Versioned};
use crate::store::live::LiveScope;

use super::{
    Account, Bff, CSRF_HEADER, Error, SignIn, cookie, is_mutation, private_response, random,
};

pub(super) const SESSION_PREFIX: &str = "session/";
const EPOCH_PREFIX: &str = "epoch/";
const LIVE_RECHECK: Duration = Duration::from_secs(1);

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
        let limits = &self.app.limits.server.rest;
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
        let token = zeroize::Zeroizing::new(
            seal_token(
                &self.key,
                self.realm,
                self.origin_text.as_bytes(),
                id.as_bytes(),
            )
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
                self.app.limits.server.rest.console_session_idle_secs,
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

    fn open_session_key(&self, token: &str) -> Result<String, Error> {
        if token.len() > 256 {
            return Err(Error::Invalid);
        }
        let id = zeroize::Zeroizing::new(
            open_token(&self.key, self.realm, self.origin_text.as_bytes(), token)
                .map_err(|_| Error::Invalid)?,
        );
        Ok(session_key(&id))
    }

    fn read_session(&self, key: &str) -> Result<Versioned<Session>, Error> {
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

fn session_live_valid(
    bff: &Bff,
    key: &str,
    tenant: &str,
    principal: &str,
    roles: &[String],
) -> bool {
    bff.read_session(key).is_ok() && bff.app.role_bindings.roles(tenant, principal) == roles
}

pub(super) async fn live(State(bff): State<Arc<Bff>>, request: Request) -> Result<Response, Error> {
    let session = bff.require_session(&request, false)?.value;
    let key = bff.open_session_key(bff.session_token(request.headers())?)?;
    let plane = bff.plane.as_auth_plane();
    let tenant = session.account.tenant;
    let principal = session.account.id;
    let roles = bff.app.role_bindings.roles(&tenant, &principal);
    let auth = AuthContext {
        principal_id: principal.clone(),
        tenant_id: tenant.clone(),
        plane,
        kind: PrincipalKind::Person,
        roles: roles.clone(),
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    };
    let scope = match plane {
        AuthPlane::Console => LiveScope::Organisation(auth.tenant_id.clone()),
        AuthPlane::Operator => LiveScope::Operator,
        AuthPlane::Device => return Err(Error::Forbidden),
    };
    let last_seen = last_event_id(&request);
    let active = Arc::clone(&bff);
    let active_key = key.clone();
    let active_tenant = tenant.clone();
    let active_principal = principal.clone();
    let active_roles = roles.clone();
    let app = bff.app.clone();
    let stream = live_event_stream(app.clone(), auth, scope, last_seen)
        .filter(move |_| {
            std::future::ready(session_live_valid(
                &active,
                &active_key,
                &active_tenant,
                &active_principal,
                &active_roles,
            ))
        })
        .take_until(async move {
            while session_live_valid(&bff, &key, &tenant, &principal, &roles) {
                tokio::time::sleep(LIVE_RECHECK).await;
            }
        });
    Ok(private_response(sse_response(&app, stream)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::DEFAULT_TENANT;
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
                    tenant: DEFAULT_TENANT.into(),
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
