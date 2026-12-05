// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::header;
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use grdr_crypto::sha256_hex;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::*;
use zeroize::Zeroizing;

use crate::auth::constant_time_eq;
use crate::store::kv::{Expect, KvError, Versioned};

use super::bootstrap_delivery::Located;
pub(super) use super::bootstrap_delivery::{Delivery, Notice};
use super::passkeys::{Challenge, Finish, PendingAssertion, json, write_error};
use super::pending::{begin_flow, flow_key, redirect, valid_id};
use super::session::add_duration;
use super::{Account, Bff, BrowserPlane, Error, OPERATOR_TENANT, SignIn, private_response, random};

const SLOT: &str = "bootstrap";
pub(crate) const BOOTSTRAP_PRINCIPAL_ID: &str = "opr_bootstrap_owner";
const ENROLLMENT_FLOW: &str = "bootstrap";
pub(super) const CODE_BOOTSTRAP_TOKEN: &str = "GRDR-AUTH-0004";

#[derive(Deserialize, Serialize)]
enum Bootstrap {
    Available {
        digest: String,
        expires_at: i64,
        /// The replica holding the token file, when several share the store.
        holder: Option<String>,
    },
    Enrolled(Box<Passkey>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    token: String,
}

#[derive(Deserialize, Serialize)]
struct Registration {
    digest: String,
    state: PasskeyRegistration,
}

pub(super) fn router() -> Router<Arc<Bff>> {
    Router::new()
        .route("/auth/operator/bootstrap/start", post(enroll_start))
        .route("/auth/operator/bootstrap/finish", post(enroll_finish))
        .route("/auth/webauthn/login/start", post(login_start))
        .route("/auth/webauthn/login/finish", post(login_finish))
}

pub(crate) fn initialize(bff: &Bff) -> Result<Option<Notice>, Error> {
    let Some(delivery) = bff.bootstrap.as_ref() else {
        return Ok(None);
    };
    if bff.plane != BrowserPlane::Operator {
        return Err(Error::Forbidden);
    }
    let expect = match read(bff)? {
        None => Expect::Absent,
        Some(Versioned {
            version,
            value:
                Bootstrap::Available {
                    digest,
                    expires_at,
                    holder,
                },
        }) => match locate(delivery, &digest, expires_at, holder.as_deref())? {
            Located::Readable(notice) => return Ok(Some(notice)),
            Located::Shown => return Ok(None),
            Located::Lost => Expect::Version(version),
        },
        Some(Versioned {
            value: Bootstrap::Enrolled(_),
            ..
        }) => {
            delivery.discard();
            return Ok(None);
        }
    };
    issue(bff, delivery, expect)
}

fn read(bff: &Bff) -> Result<Option<Versioned<Bootstrap>>, Error> {
    bff.kv
        .get::<Bootstrap>(bff.realm, SLOT)
        .map_err(|_| Error::Unavailable)
}

fn locate(
    delivery: &Delivery,
    digest: &str,
    expires_at: i64,
    holder: Option<&str>,
) -> Result<Located, Error> {
    if expired(expires_at) {
        return Ok(Located::Lost);
    }
    let expiry = Timestamp::from_second(expires_at).map_err(|_| Error::Unavailable)?;
    Ok(delivery.locate(digest, expiry, holder))
}

fn issue(bff: &Bff, delivery: &Delivery, expect: Expect) -> Result<Option<Notice>, Error> {
    let token = Zeroizing::new(random()?);
    let digest = sha256_hex(token.as_bytes());
    let issued_at = Timestamp::now().as_second();
    let expires_at = add_duration(issued_at, bff.app.limits.server.operator.bootstrap_ttl_s);
    let expiry = Timestamp::from_second(expires_at).map_err(|_| Error::Unavailable)?;
    let record = Bootstrap::Available {
        digest: digest.clone(),
        expires_at,
        holder: delivery.holder(),
    };
    let version = match bff.kv.put(bff.realm, SLOT, expect, &record) {
        Ok(version) => version,
        Err(KvError::Mismatch { .. }) => return issued_elsewhere(bff, delivery),
        Err(KvError::Storage(_)) => return Err(Error::Unavailable),
    };
    match delivery.deliver(token, expiry) {
        Ok(notice) => Ok(Some(notice)),
        Err(error) => {
            let undelivered = Bootstrap::Available {
                digest,
                expires_at: issued_at,
                holder: delivery.holder(),
            };
            bff.kv
                .put(bff.realm, SLOT, Expect::Version(version), &undelivered)
                .map_err(|_| Error::Unavailable)?;
            Err(error)
        }
    }
}

/// Another replica issued a token first: name where it is instead of replacing it.
fn issued_elsewhere(bff: &Bff, delivery: &Delivery) -> Result<Option<Notice>, Error> {
    let Some(Versioned {
        value:
            Bootstrap::Available {
                digest,
                expires_at,
                holder,
            },
        ..
    }) = read(bff)?
    else {
        return Ok(None);
    };
    match locate(delivery, &digest, expires_at, holder.as_deref())? {
        Located::Readable(notice) => Ok(Some(notice)),
        Located::Shown | Located::Lost => Ok(None),
    }
}

fn expired(expires_at: i64) -> bool {
    Timestamp::now().as_second() >= expires_at
}

pub(super) fn is_bootstrap_account(account: &Account) -> bool {
    account.tenant.eq_ignore_ascii_case(OPERATOR_TENANT)
        && account.id.eq_ignore_ascii_case(BOOTSTRAP_PRINCIPAL_ID)
}

pub(super) fn availability(bff: &Bff) -> Result<(bool, bool), Error> {
    if bff.bootstrap.is_none() || bff.plane != BrowserPlane::Operator {
        return Ok((false, false));
    }
    match read(bff)?.map(|record| record.value) {
        Some(Bootstrap::Available { .. }) | None => Ok((true, false)),
        Some(Bootstrap::Enrolled(_)) => Ok((false, true)),
    }
}

pub(super) fn passkey(bff: &Bff) -> Result<Versioned<Passkey>, Error> {
    match read(bff)? {
        Some(Versioned {
            version,
            value: Bootstrap::Enrolled(passkey),
        }) => Ok(Versioned {
            version,
            value: *passkey,
        }),
        _ => Err(Error::Invalid),
    }
}

pub(super) fn update_passkey(
    bff: &Bff,
    credential_version: u64,
    result: &AuthenticationResult,
) -> Result<(), Error> {
    let mut record = read(bff)?.ok_or(Error::Invalid)?;
    if record.version != credential_version {
        return Err(Error::Invalid);
    }
    let Bootstrap::Enrolled(passkey) = &mut record.value else {
        return Err(Error::Invalid);
    };
    if passkey.update_credential(result).ok_or(Error::Invalid)? {
        bff.kv
            .put(
                bff.realm,
                SLOT,
                Expect::Version(record.version),
                &record.value,
            )
            .map_err(write_error)?;
    }
    Ok(())
}

fn account() -> Account {
    Account {
        id: BOOTSTRAP_PRINCIPAL_ID.into(),
        tenant: OPERATOR_TENANT.into(),
        scopes: vec!["operator:*".into(), "keys:read".into()],
    }
}

fn unauthenticated_post(bff: &Bff, request: &Request) -> Result<(), Error> {
    if bff.plane != BrowserPlane::Operator || !bff.same_origin(request, true) {
        return Err(Error::Forbidden);
    }
    Ok(())
}

async fn enroll_start(State(bff): State<Arc<Bff>>, request: Request) -> Result<Response, Error> {
    unauthenticated_post(&bff, &request)?;
    let token = Zeroizing::new(json::<Token>(request).await?.token);
    let Some(Bootstrap::Available {
        digest, expires_at, ..
    }) = read(&bff)?.map(|record| record.value)
    else {
        return Err(Error::Invalid);
    };
    if !valid_id(&token) || !constant_time_eq(&digest, &sha256_hex(token.as_bytes())) {
        return Err(Error::Invalid);
    }
    if expired(expires_at) {
        return Err(Error::BootstrapExpired);
    }
    let (options, state) = bff.start_passkey(&account(), None)?;
    let (id, browser) = begin_flow()?;
    let lifetime = bff.passkey_lifetime();
    bff.save_pending(
        &flow_key(ENROLLMENT_FLOW, &id, &browser),
        &Registration { digest, state },
        lifetime,
    )?;
    let cookie = bff.flow_cookie(ENROLLMENT_FLOW, &browser, "Strict", lifetime)?;
    Ok(private_response((
        [(header::SET_COOKIE, cookie)],
        Json(Challenge { id, options }),
    )))
}

async fn enroll_finish(State(bff): State<Arc<Bff>>, request: Request) -> Result<Response, Error> {
    unauthenticated_post(&bff, &request)?;
    let browser = bff.flow_browser(&request, ENROLLMENT_FLOW)?.to_owned();
    let finish: Finish<RegisterPublicKeyCredential> = json(request).await?;
    if !valid_id(&finish.id) {
        return Err(Error::Invalid);
    }
    let registration: Registration =
        bff.take_pending(&flow_key(ENROLLMENT_FLOW, &finish.id, &browser))?;
    let record = read(&bff)?.ok_or(Error::Invalid)?;
    let Bootstrap::Available {
        digest, expires_at, ..
    } = record.value
    else {
        return Err(Error::Invalid);
    };
    if !constant_time_eq(&digest, &registration.digest) {
        return Err(Error::Invalid);
    }
    if expired(expires_at) {
        return Err(Error::BootstrapExpired);
    }
    let passkey = bff
        .webauthn()?
        .finish_passkey_registration(&finish.credential, &registration.state)
        .map_err(|_| Error::Invalid)?;
    bff.kv
        .put(
            bff.realm,
            SLOT,
            Expect::Version(record.version),
            &Bootstrap::Enrolled(Box::new(passkey)),
        )
        .map_err(write_error)?;
    if let Some(delivery) = &bff.bootstrap {
        delivery.discard();
    }
    redirect(
        "/",
        [
            bff.issue_session(account(), SignIn::OperatorBootstrap)?,
            bff.flow_cookie(ENROLLMENT_FLOW, "", "Strict", 0)?,
        ],
    )
}

async fn login_start(State(bff): State<Arc<Bff>>, request: Request) -> Result<Response, Error> {
    unauthenticated_post(&bff, &request)?;
    let (options, state) = bff.start_assertion(vec![passkey(&bff)?])?;
    let id = random()?;
    let browser = random()?;
    let lifetime = bff.passkey_lifetime();
    bff.save_pending(
        &super::pending::flow_key("passkey", &id, &browser),
        &state,
        lifetime,
    )?;
    let cookie = bff.flow_cookie("passkey", &browser, "Strict", lifetime)?;
    Ok(private_response((
        [(axum::http::header::SET_COOKIE, cookie)],
        Json(Challenge { id, options }),
    )))
}

async fn login_finish(State(bff): State<Arc<Bff>>, request: Request) -> Result<Response, Error> {
    unauthenticated_post(&bff, &request)?;
    let browser = bff.flow_browser(&request, "passkey")?.to_owned();
    let finish: Finish<PublicKeyCredential> = json(request).await?;
    if !valid_id(&finish.id) {
        return Err(Error::Invalid);
    }
    let assertion: PendingAssertion =
        bff.take_pending(&super::pending::flow_key("passkey", &finish.id, &browser))?;
    let result = bff
        .webauthn()?
        .finish_passkey_authentication(&finish.credential, &assertion.ceremony)
        .map_err(|_| Error::Invalid)?;
    if !result.user_verified() {
        return Err(Error::Invalid);
    }
    update_passkey(&bff, assertion.credential_version, &result)?;
    redirect(
        "/",
        [
            bff.issue_session(account(), SignIn::OperatorBootstrap)?,
            bff.flow_cookie("passkey", "", "Strict", 0)?,
        ],
    )
}

#[cfg(test)]
#[path = "bootstrap_tests.rs"]
mod tests;
