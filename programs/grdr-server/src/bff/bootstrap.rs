// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "bootstrap_lease.rs"]
mod lease;

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::header;
use axum::response::Response;
use axum::routing::MethodRouter;
use axum::{Json, Router};
use grdr_crypto::sha256_hex;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::*;
use zeroize::Zeroizing;

use crate::auth::constant_time_eq;
use crate::http_routes::{
    ListenerKind, OwnerModule, RouteBinding, RouteCondition, RouteHandlerTable, RoutePlane,
    binding_from_table, ids_from_table, mount_owner_routes,
};
use crate::store::kv::{Expect, KvError, Versioned};

pub(super) use super::bootstrap_delivery::{Delivery, Notice};
use super::bootstrap_delivery::{Holder, Located};
use super::passkeys::{Challenge, Finish, PendingAssertion, json, write_error};
use super::pending::{begin_flow, flow_key, redirect, valid_id};
use super::session::add_duration;
use super::{Account, Bff, BrowserPlane, Error, OPERATOR_TENANT, SignIn, private_response, random};

const SLOT: &str = "bootstrap";
/// Set when the first operator session is issued, whatever the sign-in: OIDC, SAML or passkey.
const SIGNED_IN_SLOT: &str = "operator_signed_in";
pub(crate) const BOOTSTRAP_PRINCIPAL_ID: &str = "opr_bootstrap_owner";
const ENROLLMENT_FLOW: &str = "bootstrap";
pub(super) const CODE_BOOTSTRAP_TOKEN: &str = "GRDR-AUTH-0004";

#[derive(Deserialize, Serialize)]
enum Bootstrap {
    Available {
        digest: String,
        expires_at: i64,
        /// The replica holding the token file, when several share the store. It renews its
        /// lease by rewriting the record; see `lease::Watch` for how the others time it.
        holder: Option<Holder>,
    },
    Enrolled(Box<Passkey>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    token: String,
}

/// The open token as the shared record holds it.
struct Live {
    digest: String,
    expires_at: i64,
}

/// The open token after an issue attempt, whichever replica won the write.
struct Issued {
    /// Absent once the slot is spent.
    live: Option<Live>,
    notice: Option<Notice>,
}

#[derive(Deserialize, Serialize)]
struct Registration {
    digest: String,
    state: PasskeyRegistration,
}

const HANDLERS: RouteHandlerTable<Arc<Bff>> = &[
    ("enroll_start", || RouteBinding::post(enroll_start)),
    ("enroll_finish", || RouteBinding::post(enroll_finish)),
    ("login_start", || RouteBinding::post(login_start)),
    ("login_finish", || RouteBinding::post(login_finish)),
];

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<Arc<Bff>>> {
    binding_from_table(HANDLERS, id)
}

#[allow(dead_code)]
pub(crate) fn handler_for(id: &str) -> Option<MethodRouter<Arc<Bff>>> {
    binding_for(id).map(|binding| binding.router)
}

pub(super) fn router() -> Router<Arc<Bff>> {
    mount_owner_routes(
        OwnerModule::Bootstrap,
        ListenerKind::Operator,
        RoutePlane::Operator,
        |spec| {
            matches!(
                spec.condition,
                None | Some(RouteCondition::OperatorBootstrap)
            )
        },
        binding_for,
    )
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
        }) => match locate(delivery, &digest, expires_at, holder.as_ref())? {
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
    issue(bff, delivery, expect).map(|issued| issued.notice)
}

/// Reads the stored bootstrap record and writes nothing, so a record that cannot be read
/// refuses the start before bind rather than after it.
pub(crate) fn check_readable(bff: &Bff) -> Result<(), Error> {
    if bff.bootstrap.is_none() {
        return Ok(());
    }
    read(bff).map(drop)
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
    holder: Option<&Holder>,
) -> Result<Located, Error> {
    if expired(expires_at) {
        return Ok(Located::Lost);
    }
    let expiry = Timestamp::from_second(expires_at).map_err(|_| Error::Unavailable)?;
    Ok(delivery.locate(digest, expiry, holder))
}

/// Issues a new token against `expect`. A write lost to a lease renewal that landed after the
/// token expired leaves that expired token in place, so it is replaced once more against the
/// version just read.
fn issue(bff: &Bff, delivery: &Delivery, expect: Expect) -> Result<Issued, Error> {
    if let Some(issued) = write_token(bff, delivery, expect)? {
        return Ok(issued);
    }
    let found = read(bff)?;
    if let Some(Versioned {
        version,
        value: Bootstrap::Available { expires_at, .. },
    }) = &found
        && expired(*expires_at)
    {
        if let Some(issued) = write_token(bff, delivery, Expect::Version(*version))? {
            return Ok(issued);
        }
        return issued_elsewhere(delivery, read(bff)?);
    }
    issued_elsewhere(delivery, found)
}

/// Delivers a new token, then publishes it, or `None` when another write moved the record
/// first. The file is written before the record names this replica as its holder, so no other
/// replica can name a holder whose file was never written.
fn write_token(bff: &Bff, delivery: &Delivery, expect: Expect) -> Result<Option<Issued>, Error> {
    let token = Zeroizing::new(random()?);
    let digest = sha256_hex(token.as_bytes());
    let expires_at = add_duration(
        Timestamp::now().as_second(),
        bff.app.limits.server.operator.bootstrap_ttl_s,
    );
    let expiry = Timestamp::from_second(expires_at).map_err(|_| Error::Unavailable)?;
    let notice = delivery.deliver(token, expiry)?;
    let record = Bootstrap::Available {
        digest: digest.clone(),
        expires_at,
        holder: delivery.holder().cloned(),
    };
    match bff.kv.put(bff.realm, SLOT, expect, &record) {
        Ok(_) => Ok(Some(Issued {
            live: Some(Live { digest, expires_at }),
            notice: Some(notice),
        })),
        Err(KvError::Mismatch { .. }) => {
            delivery.discard();
            Ok(None)
        }
        Err(KvError::Storage(_)) => {
            delivery.discard();
            Err(Error::Unavailable)
        }
    }
}

/// Another replica issued a token first: name where it is instead of replacing it.
fn issued_elsewhere(
    delivery: &Delivery,
    found: Option<Versioned<Bootstrap>>,
) -> Result<Issued, Error> {
    let Some(Versioned {
        value:
            Bootstrap::Available {
                digest,
                expires_at,
                holder,
            },
        ..
    }) = found
    else {
        return Ok(Issued {
            live: None,
            notice: None,
        });
    };
    let notice = match locate(delivery, &digest, expires_at, holder.as_ref())? {
        Located::Readable(notice) => Some(notice),
        Located::Shown | Located::Lost => None,
    };
    Ok(Issued {
        live: Some(Live { digest, expires_at }),
        notice,
    })
}

/// The record version while `digest` is still the live, unexpired token.
fn open_version(bff: &Bff, digest: &str) -> Result<u64, Error> {
    let record = read(bff)?.ok_or(Error::Invalid)?;
    let Bootstrap::Available {
        digest: live,
        expires_at,
        ..
    } = record.value
    else {
        return Err(Error::Invalid);
    };
    if !constant_time_eq(&live, digest) {
        return Err(Error::Invalid);
    }
    if expired(expires_at) {
        return Err(Error::BootstrapExpired);
    }
    Ok(record.version)
}

/// Spends the open token `digest`, read at `version`, on the first passkey. The holder's lease
/// renewal moves the version without changing the token, so a moved version is read once more.
fn enroll(bff: &Bff, version: u64, digest: &str, passkey: Passkey) -> Result<(), Error> {
    let enrolled = Bootstrap::Enrolled(Box::new(passkey));
    let version = match bff
        .kv
        .put(bff.realm, SLOT, Expect::Version(version), &enrolled)
    {
        Err(KvError::Mismatch { .. }) => open_version(bff, digest)?,
        result => return result.map(|_| ()).map_err(write_error),
    };
    bff.kv
        .put(bff.realm, SLOT, Expect::Version(version), &enrolled)
        .map(|_| ())
        .map_err(write_error)
}

fn expired(expires_at: i64) -> bool {
    Timestamp::now().as_second() >= expires_at
}

pub(super) fn is_bootstrap_account(account: &Account) -> bool {
    account.tenant.eq_ignore_ascii_case(OPERATOR_TENANT)
        && account.id.eq_ignore_ascii_case(BOOTSTRAP_PRINCIPAL_ID)
}

/// Whether a named operator account exists: the bootstrap passkey is enrolled, or any operator
/// has signed in. A store that cannot be read counts as enrolled, so the shared operator token
/// is refused, not trusted.
pub(crate) fn first_operator_enrolled(bff: &Bff) -> bool {
    bff.plane == BrowserPlane::Operator
        && (!matches!(
            bff.kv.get::<Bootstrap>(bff.realm, SLOT),
            Ok(None
                | Some(Versioned {
                    value: Bootstrap::Available { .. },
                    ..
                }))
        ) || !matches!(bff.kv.get::<bool>(bff.realm, SIGNED_IN_SLOT), Ok(None)))
}

/// Records that an operator signed in with their own account. A sign-in whose record cannot be
/// written is refused, so the shared operator token never outlives the first named session.
pub(super) fn record_operator_sign_in(bff: &Bff) -> Result<(), Error> {
    if bff.plane != BrowserPlane::Operator {
        return Ok(());
    }
    match bff.kv.put(bff.realm, SIGNED_IN_SLOT, Expect::Absent, &true) {
        Ok(_) | Err(KvError::Mismatch { .. }) => Ok(()),
        Err(KvError::Storage(_)) => Err(Error::Unavailable),
    }
}

pub(super) fn availability(bff: &Bff) -> Result<(bool, bool), Error> {
    if bff.bootstrap.is_none() || bff.plane != BrowserPlane::Operator {
        return Ok((false, false));
    }
    match read(bff)?.map(|record| record.value) {
        Some(Bootstrap::Available { expires_at, .. }) if expired(expires_at) => Ok((false, false)),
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
        scopes: vec!["operator:*".into()],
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
    let version = open_version(&bff, &registration.digest)?;
    let passkey = bff
        .webauthn()?
        .finish_passkey_registration(&finish.credential, &registration.state)
        .map_err(|_| Error::Invalid)?;
    enroll(&bff, version, &registration.digest, passkey)?;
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
