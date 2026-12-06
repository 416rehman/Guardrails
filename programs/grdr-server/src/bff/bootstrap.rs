// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::header;
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use grdr_crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::*;
use zeroize::Zeroizing;

use crate::auth::constant_time_eq;
use crate::store::kv::{Expect, KvError, Versioned};

use super::passkeys::{Challenge, Finish, PendingAssertion, json, write_error};
use super::pending::{begin_flow, flow_key, redirect, valid_id};
use super::{Account, Bff, BrowserPlane, Error, OPERATOR_TENANT, SignIn, private_response, random};

const SLOT: &str = "bootstrap";
/// Set when the first operator session is issued, whatever the sign-in: OIDC, SAML or passkey.
const SIGNED_IN_SLOT: &str = "operator_signed_in";
pub(crate) const BOOTSTRAP_PRINCIPAL_ID: &str = "opr_bootstrap_owner";
const ENROLLMENT_FLOW: &str = "bootstrap";

#[derive(Deserialize, Serialize)]
enum Bootstrap {
    Available { digest: String },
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

pub(crate) fn initialize(bff: &Bff) -> Result<Option<Zeroizing<String>>, Error> {
    if bff.plane != BrowserPlane::Operator {
        return Err(Error::Forbidden);
    }
    if bff
        .kv
        .get::<Bootstrap>(bff.realm, SLOT)
        .map_err(|_| Error::Unavailable)?
        .is_some()
    {
        return Ok(None);
    }
    let token = Zeroizing::new(random()?);
    let record = Bootstrap::Available {
        digest: sha256_hex(token.as_bytes()),
    };
    match bff.kv.put(bff.realm, SLOT, Expect::Absent, &record) {
        Ok(_) => Ok(Some(token)),
        Err(KvError::Mismatch { .. }) => Ok(None),
        Err(KvError::Storage(_)) => Err(Error::Unavailable),
    }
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
    if !bff.bootstrap_enabled || bff.plane != BrowserPlane::Operator {
        return Ok((false, false));
    }
    match bff
        .kv
        .get::<Bootstrap>(bff.realm, SLOT)
        .map_err(|_| Error::Unavailable)?
        .map(|record| record.value)
    {
        Some(Bootstrap::Available { .. }) | None => Ok((true, false)),
        Some(Bootstrap::Enrolled(_)) => Ok((false, true)),
    }
}

pub(super) fn passkey(bff: &Bff) -> Result<Versioned<Passkey>, Error> {
    let record = bff
        .kv
        .get::<Bootstrap>(bff.realm, SLOT)
        .map_err(|_| Error::Unavailable)?;
    match record {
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
    let mut record = bff
        .kv
        .get::<Bootstrap>(bff.realm, SLOT)
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Invalid)?;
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
    let record = bff
        .kv
        .get::<Bootstrap>(bff.realm, SLOT)
        .map_err(|_| Error::Unavailable)?;
    let Some(Bootstrap::Available { digest }) = record.map(|record| record.value) else {
        return Err(Error::Invalid);
    };
    if !valid_id(&token) || !constant_time_eq(&digest, &sha256_hex(token.as_bytes())) {
        return Err(Error::Invalid);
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
    let record = bff
        .kv
        .get::<Bootstrap>(bff.realm, SLOT)
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Invalid)?;
    let Bootstrap::Available { digest } = record.value else {
        return Err(Error::Invalid);
    };
    if !constant_time_eq(&digest, &registration.digest) {
        return Err(Error::Invalid);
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
