// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::time::Duration;

use axum::body::to_bytes;
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::{Json, Router};
use grdr_crypto::sha256_hex;
use grdr_strings::sanitize_untrusted_text;
use jiff::Timestamp;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::auth::{LifecycleClass, with_lifecycle};
use crate::http_routes::{
    HttpRouteSpec, ListenerKind, OwnerModule, RouteBinding, RouteCondition, RouteHandlerTable,
    RoutePlane, RouteTableError, binding_from_table, ids_from_table, mount_owner_routes,
};
use crate::store::kv::{Expect, KvError, Versioned};

use super::passkey_proof::{Action, StoredProof};
use super::pending::valid_id;
use super::session::Session;
use super::{Account, Bff, BrowserPlane, Error, private_response, random};

const MAX_PASSKEYS_PER_ACCOUNT: usize = 8;

const HANDLERS: RouteHandlerTable<Arc<Bff>> = &[
    ("list_credentials", || RouteBinding::get(list_credentials)),
    ("delete_credential", || {
        RouteBinding::delete(delete_credential)
    }),
    ("register_start", || RouteBinding::post(register_start)),
    ("register_finish", || RouteBinding::post(register_finish)),
    ("step_up_start", || RouteBinding::post(step_up_start)),
    ("step_up_finish", || RouteBinding::post(step_up_finish)),
];

#[derive(Deserialize)]
pub(super) struct Finish<T> {
    pub id: String,
    pub credential: T,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterStart {
    #[serde(default)]
    label: String,
}

#[derive(Serialize)]
pub(super) struct Challenge<T> {
    pub id: String,
    pub options: T,
}

#[derive(Deserialize, Serialize)]
struct PendingRegistration {
    label: String,
    ceremony: PasskeyRegistration,
}

#[derive(Clone, Deserialize, Serialize)]
struct StoredPasskey {
    id: String,
    label: String,
    created_at: i64,
    passkey: Passkey,
}

#[derive(Serialize)]
struct CredentialSummary {
    id: String,
    label: String,
    created_at: i64,
    removable: bool,
}

#[derive(Deserialize, Serialize)]
struct StepUp {
    assertion: PendingAssertion,
    action: Action,
}

#[derive(Deserialize, Serialize)]
pub(super) struct PendingAssertion {
    pub(super) ceremony: PasskeyAuthentication,
    pub(super) credential_version: u64,
}

impl Bff {
    pub(super) fn webauthn(&self) -> Result<Webauthn, Error> {
        let rp_id = self.origin().domain().ok_or(Error::Unavailable)?;
        WebauthnBuilder::new(rp_id, self.origin())
            .and_then(|builder| {
                builder
                    .timeout(Duration::from_secs(self.passkey_lifetime()))
                    .build()
            })
            .map_err(|_| Error::Unavailable)
    }

    pub(super) fn passkey_lifetime(&self) -> u64 {
        self.limits.server.rest.step_up_challenge_secs
    }

    pub(super) fn start_assertion(
        &self,
        credentials: Vec<Versioned<Passkey>>,
    ) -> Result<(RequestChallengeResponse, PendingAssertion), Error> {
        let Some(first) = credentials.first() else {
            return Err(Error::Forbidden);
        };
        let credential_version = first.version;
        let passkeys: Vec<Passkey> = credentials.into_iter().map(|entry| entry.value).collect();
        let (options, ceremony) = self
            .webauthn()?
            .start_passkey_authentication(&passkeys)
            .map_err(|_| Error::Unavailable)?;
        Ok((
            options,
            PendingAssertion {
                ceremony,
                credential_version,
            },
        ))
    }

    pub(super) fn start_passkey(
        &self,
        account: &Account,
        exclude_credentials: Option<Vec<CredentialID>>,
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), Error> {
        self.webauthn()?
            .start_passkey_registration(
                Uuid::now_v7(),
                &account.id,
                &account.id,
                exclude_credentials,
            )
            .map_err(|_| Error::Unavailable)
    }
}

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<Arc<Bff>>> {
    binding_from_table(HANDLERS, id)
}

fn is_change(spec: &HttpRouteSpec) -> bool {
    matches!(
        spec.id.as_str(),
        "passkeys.credentials.delete" | "passkeys.register.start" | "passkeys.register.finish"
    )
}

pub(super) fn try_router(bff: Arc<Bff>, plane: RoutePlane) -> Result<Router, RouteTableError> {
    let mut changes = mount_owner_routes(
        OwnerModule::Passkeys,
        ListenerKind::Api,
        plane,
        |spec| matches!(spec.condition, None | Some(RouteCondition::Passkeys)) && is_change(spec),
        binding_for,
    )?;
    if let Some(app) = bff.console.clone() {
        changes = with_lifecycle(changes, app, LifecycleClass::Change);
    }
    let mut router = mount_owner_routes(
        OwnerModule::Passkeys,
        ListenerKind::Api,
        plane,
        |spec| matches!(spec.condition, None | Some(RouteCondition::Passkeys)) && !is_change(spec),
        binding_for,
    )?
    .merge(changes);
    if bff.plane == BrowserPlane::Operator && bff.bootstrap.is_some() {
        router = router.merge(super::bootstrap::try_router()?);
    }
    Ok(router.with_state(bff))
}

pub(super) async fn json<T: DeserializeOwned>(request: Request) -> Result<T, Error> {
    Json::<T>::from_request(request, &())
        .await
        .map(|Json(input)| input)
        .map_err(|_| Error::Forbidden)
}

async fn parse_register_start(request: Request, max_bytes: usize) -> Result<RegisterStart, Error> {
    let bytes = to_bytes(request.into_body(), max_bytes)
        .await
        .map_err(|_| Error::Forbidden)?;
    if bytes.is_empty() {
        return Ok(RegisterStart::default());
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::Forbidden)
}

async fn list_credentials(
    State(bff): State<Arc<Bff>>,
    request: Request,
) -> Result<Response, Error> {
    let session = bff.require_session(&request, true)?.value;
    if super::bootstrap::is_bootstrap_account(&session.account) {
        let bootstrap_ok = super::bootstrap::passkey(&bff).is_ok();
        let items = if bootstrap_ok {
            vec![CredentialSummary {
                id: "bootstrap".into(),
                label: "Primary operator passkey".into(),
                created_at: 0,
                removable: false,
            }]
        } else {
            Vec::new()
        };
        return Ok(private_response(Json(items)));
    }
    let stored = load_stored_list(&bff, &session.account)?;
    let items: Vec<CredentialSummary> = stored
        .map(|entry| entry.value)
        .unwrap_or_default()
        .into_iter()
        .map(|cred| CredentialSummary {
            id: cred.id,
            label: cred.label,
            created_at: cred.created_at,
            removable: true,
        })
        .collect();
    Ok(private_response(Json(items)))
}

async fn delete_credential(
    State(bff): State<Arc<Bff>>,
    Path(target_id): Path<String>,
    mut request: Request,
) -> Result<Response, Error> {
    let session = bff.require_session(&request, false)?.value;
    if super::bootstrap::is_bootstrap_account(&session.account)
        || bff
            .spend_passkey_proof(&mut request, &session)
            .await?
            .is_none()
    {
        return Err(Error::Forbidden);
    }
    let key = credential_key(&session.account);
    let mut stored = load_stored_list(&bff, &session.account)?.ok_or(Error::Invalid)?;
    let before = stored.value.len();
    stored.value.retain(|cred| cred.id != target_id);
    if stored.value.len() == before {
        return Err(Error::Invalid);
    }
    bff.kv
        .put(
            bff.realm,
            &key,
            Expect::Version(stored.version),
            &stored.value,
        )
        .map_err(write_error)?;
    Ok(private_response(StatusCode::NO_CONTENT))
}

async fn register_start(
    State(bff): State<Arc<Bff>>,
    mut request: Request,
) -> Result<Response, Error> {
    let session = bff.require_session(&request, false)?.value;
    if super::bootstrap::is_bootstrap_account(&session.account) {
        return Err(Error::Forbidden);
    }
    let existing = load_stored_list(&bff, &session.account)?
        .map(|entry| entry.value)
        .unwrap_or_default();
    if existing.len() >= MAX_PASSKEYS_PER_ACCOUNT {
        return Err(Error::Forbidden);
    }
    if existing.is_empty() {
        let elapsed = Timestamp::now()
            .as_second()
            .saturating_sub(session.authenticated_at);
        let max_age = i64::try_from(bff.passkey_lifetime()).unwrap_or(i64::MAX);
        if elapsed < 0 || elapsed > max_age {
            return Err(Error::Forbidden);
        }
    } else if bff
        .spend_passkey_proof(&mut request, &session)
        .await?
        .is_none()
    {
        return Err(Error::Forbidden);
    }
    let input = parse_register_start(request, bff.limits.server.rest.max_body_bytes).await?;
    let sanitized = sanitize_untrusted_text(input.label.trim());
    let label = if sanitized.is_empty() {
        format!("Passkey {}", existing.len().saturating_add(1))
    } else {
        sanitized
    };
    let excluded = (!existing.is_empty()).then(|| {
        existing
            .iter()
            .map(|c| c.passkey.cred_id().clone())
            .collect()
    });
    let (options, ceremony) = bff.start_passkey(&session.account, excluded)?;
    ceremony_options(
        &bff,
        &session,
        "register",
        options,
        &PendingRegistration { label, ceremony },
    )
}

async fn register_finish(State(bff): State<Arc<Bff>>, request: Request) -> Result<Response, Error> {
    let session = bff.require_session(&request, false)?.value;
    if super::bootstrap::is_bootstrap_account(&session.account) {
        return Err(Error::Forbidden);
    }
    let key = credential_key(&session.account);
    let finish: Finish<RegisterPublicKeyCredential> = json(request).await?;
    let pending: PendingRegistration =
        bff.take_pending(&ceremony_key(&session, "register", &finish.id)?)?;
    let passkey = bff
        .webauthn()?
        .finish_passkey_registration(&finish.credential, &pending.ceremony)
        .map_err(|_| Error::Invalid)?;
    let existing = load_stored_list(&bff, &session.account)?;
    let (expect, mut items) = match existing {
        Some(versioned) => (Expect::Version(versioned.version), versioned.value),
        None => (Expect::Absent, Vec::new()),
    };
    if items.len() >= MAX_PASSKEYS_PER_ACCOUNT
        || items
            .iter()
            .any(|item| item.passkey.cred_id() == passkey.cred_id())
    {
        return Err(Error::Forbidden);
    }
    let id = sha256_hex(passkey.cred_id().as_ref());
    items.push(StoredPasskey {
        id,
        label: pending.label,
        created_at: Timestamp::now().as_second(),
        passkey,
    });
    bff.kv
        .put(bff.realm, &key, expect, &items)
        .map_err(write_error)?;
    Ok(private_response(StatusCode::NO_CONTENT))
}

async fn step_up_start(State(bff): State<Arc<Bff>>, request: Request) -> Result<Response, Error> {
    let session = bff.require_session(&request, false)?.value;
    let action: Action = json(request).await?;
    action.validate()?;
    let credentials = load_credential(&bff, &session.account)?;
    let (options, assertion) = bff.start_assertion(credentials)?;
    ceremony_options(
        &bff,
        &session,
        "assert",
        options,
        &StepUp { assertion, action },
    )
}

async fn step_up_finish(State(bff): State<Arc<Bff>>, request: Request) -> Result<Response, Error> {
    let session = bff.require_session(&request, false)?.value;
    let finish: Finish<PublicKeyCredential> = json(request).await?;
    let step: StepUp = bff.take_pending(&ceremony_key(&session, "assert", &finish.id)?)?;
    let result = bff
        .webauthn()?
        .finish_passkey_authentication(&finish.credential, &step.assertion.ceremony)
        .map_err(|_| Error::Invalid)?;
    if !result.user_verified() {
        return Err(Error::Invalid);
    }
    if super::bootstrap::is_bootstrap_account(&session.account) {
        super::bootstrap::update_passkey(&bff, step.assertion.credential_version, &result)?;
    } else {
        update_passkey(
            &bff,
            &session.account,
            step.assertion.credential_version,
            &result,
        )?;
    }
    let id = random()?;
    let key = super::passkey_proof::proof_key(&session, &id)?;
    let stored = StoredProof {
        action: step.action,
        issued_at: Timestamp::now().as_second(),
        backup_eligible: result.backup_eligible() || result.backup_state(),
    };
    bff.save_pending(&key, &stored, bff.passkey_lifetime())?;
    Ok(private_response(Json(serde_json::json!({ "proof": id }))))
}

fn ceremony_options<T: Serialize>(
    bff: &Bff,
    session: &Session,
    purpose: &str,
    options: T,
    state: &impl Serialize,
) -> Result<Response, Error> {
    let id = random()?;
    bff.save_pending(
        &ceremony_key(session, purpose, &id)?,
        state,
        bff.passkey_lifetime(),
    )?;
    Ok(private_response(Json(Challenge { id, options })))
}

fn ceremony_key(session: &Session, purpose: &str, id: &str) -> Result<String, Error> {
    if !valid_id(id) {
        return Err(Error::Invalid);
    }
    Ok(format!(
        "pending/webauthn/{purpose}/{}",
        sha256_hex(format!("{}/{id}", session.csrf).as_bytes())
    ))
}

/// Whether any account of `tenant` has a stored passkey, or `NotChecked` when the store cannot say.
pub(crate) fn tenant_passkey_reading(
    kv: &crate::store::kv::DurableKv,
    tenant: &str,
) -> grdr_schema::setup::FactReading {
    use grdr_schema::setup::FactReading;
    match kv.list_records(super::CONSOLE_REALM, &format!("passkey/{tenant}/")) {
        Ok(records) if records.is_empty() => FactReading::Unmet,
        Ok(_) => FactReading::Met,
        Err(_) => FactReading::NotChecked,
    }
}

fn credential_key(account: &Account) -> String {
    format!(
        "passkey/{}/{}",
        account.tenant,
        sha256_hex(account.id.as_bytes())
    )
}

fn load_stored_list(
    bff: &Bff,
    account: &Account,
) -> Result<Option<Versioned<Vec<StoredPasskey>>>, Error> {
    bff.kv
        .get::<Vec<StoredPasskey>>(bff.realm, &credential_key(account))
        .map_err(|_| Error::Unavailable)
}

fn load_credential(bff: &Bff, account: &Account) -> Result<Vec<Versioned<Passkey>>, Error> {
    if super::bootstrap::is_bootstrap_account(account) {
        return Ok(vec![super::bootstrap::passkey(bff)?]);
    }
    let stored = load_stored_list(bff, account)?.ok_or(Error::Forbidden)?;
    if stored.value.is_empty() {
        return Err(Error::Forbidden);
    }
    let version = stored.version;
    Ok(stored
        .value
        .into_iter()
        .map(|entry| Versioned {
            version,
            value: entry.passkey,
        })
        .collect())
}

fn update_passkey(
    bff: &Bff,
    account: &Account,
    credential_version: u64,
    result: &AuthenticationResult,
) -> Result<(), Error> {
    let key = credential_key(account);
    let mut record = load_stored_list(bff, account)?.ok_or(Error::Invalid)?;
    if record.version != credential_version {
        return Err(Error::Invalid);
    }
    let Some(slot) = record
        .value
        .iter_mut()
        .find(|entry| entry.passkey.cred_id() == result.cred_id())
    else {
        return Err(Error::Invalid);
    };
    if slot
        .passkey
        .update_credential(result)
        .ok_or(Error::Invalid)?
    {
        bff.kv
            .put(
                bff.realm,
                &key,
                Expect::Version(record.version),
                &record.value,
            )
            .map_err(write_error)?;
    }
    Ok(())
}

pub(super) fn write_error(error: KvError) -> Error {
    match error {
        KvError::Mismatch { .. } => Error::Forbidden,
        KvError::Storage(_) => Error::Unavailable,
    }
}
