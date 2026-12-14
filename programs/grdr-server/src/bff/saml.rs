// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::{DefaultBodyLimit, Form, FromRequest, Request, State};
use axum::http::header;
use axum::response::Response;
use axum::routing::MethodRouter;
use grdr_crypto::sha256_hex;
use jiff::Timestamp;
use saml_rs::constants::CertUse;
use saml_rs::{
    AcsEndpoint, AssertionSignaturePolicy, AudienceValidationPolicy, AuthnRequest, BrowserInput,
    EntityId, FormField, IdpDescriptor, MetadataTrustPolicy, NameIdFormat, PendingAuthnRequest,
    PendingSnapshot, RelayStateParam, ReplayCache, ReplayKey, ReplayPolicy, Saml, SamlError,
    SamlInstant, SamlValidationContext, Sp, SpConfig, SpValidationPolicy, SsoResponse, StartSso,
    XmlSignatureProfile,
};
use serde::{Deserialize, Serialize};

use crate::http_routes::{
    ListenerKind, OwnerModule, RouteBinding, RouteCondition, RouteHandlerTable, RoutePlane,
    binding_from_table, ids_from_table, mount_owner_routes, try_path_for,
};
use crate::store::kv::{Expect, KvError};

use super::pending::{begin_flow, flow_key, redirect};
use super::session::add_duration;
use super::{Account, Bff, Error, SignIn, private_response};

const PROTOCOL: &str = "saml";
const MAX_FORM_BYTES: usize = 512 * 1024;
pub(super) const REPLAY_PREFIX: &str = "replay/saml/";

const HANDLERS: RouteHandlerTable<(Arc<Bff>, Arc<Service>)> = &[
    ("login", || RouteBinding::get(login)),
    ("acs", || {
        RouteBinding::post(callback)
            .map_router(|router| router.layer(DefaultBodyLimit::max(MAX_FORM_BYTES)))
    }),
    ("metadata", || RouteBinding::get(metadata)),
];

pub(crate) fn handler_ids() -> impl Iterator<Item = &'static str> {
    ids_from_table(HANDLERS)
}

pub(crate) fn binding_for(id: &str) -> Option<RouteBinding<(Arc<Bff>, Arc<Service>)>> {
    binding_from_table(HANDLERS, id)
}

#[allow(dead_code)]
pub(crate) fn handler_for(id: &str) -> Option<MethodRouter<(Arc<Bff>, Arc<Service>)>> {
    binding_for(id).map(|binding| binding.router)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub idp_entity_id: String,
    pub(super) idp_metadata_file: PathBuf,
    #[serde(default)]
    pub(super) accounts: BTreeMap<String, Account>,
}

pub(crate) struct Service {
    sp: Saml<Sp>,
    idp: IdpDescriptor,
    entity: EntityId,
    acs: String,
    accounts: BTreeMap<String, Account>,
}

#[derive(Serialize, Deserialize)]
struct Login {
    request_id: String,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Deserialize)]
struct Callback {
    #[serde(rename = "SAMLResponse")]
    response: String,
    #[serde(rename = "RelayState")]
    relay_state: String,
}

pub(super) struct Replay<'a>(pub(super) &'a Bff);

impl Service {
    pub(super) fn new(bff: &Bff, config: Config) -> Result<Self, Error> {
        super::config::validate_accounts(bff, &config.accounts)?;
        let acs_path = try_path_for("saml.acs").map_err(|_| Error::Invalid)?;
        let metadata_path = try_path_for("saml.metadata").map_err(|_| Error::Invalid)?;
        let acs = bff
            .origin()
            .join(acs_path)
            .map_err(|_| Error::Invalid)?
            .to_string();
        let entity = bff
            .origin()
            .join(metadata_path)
            .map_err(|_| Error::Invalid)?;
        let entity = EntityId::try_new(entity.to_string()).map_err(|_| Error::Invalid)?;
        let endpoint = AcsEndpoint::post(&acs).map_err(|_| Error::Invalid)?;
        let policy = SpValidationPolicy {
            assertions: AssertionSignaturePolicy::RequireSigned,
            audience: AudienceValidationPolicy::Validate,
            xml_signatures: XmlSignatureProfile::StrictRsaSha2,
            ..SpValidationPolicy::recommended()
        };
        let sp = SpConfig::builder(entity.clone())
            .acs_endpoint(endpoint)
            .name_id_format(NameIdFormat::Persistent)
            .validation(policy)
            .build()
            .and_then(Saml::sp)
            .map_err(|_| Error::Invalid)?;
        let metadata = grdr_server_config::read_trusted_file(
            &config.idp_metadata_file,
            grdr_server_config::BootFileKind::TrustBundle,
            &crate::boot_config::verify_boot_file_trust,
        )
        .map_err(|_| Error::Invalid)?;
        let issuer = EntityId::try_new(config.idp_entity_id).map_err(|_| Error::Invalid)?;
        // This file is administrator-installed, including the IdP signing certificate.
        let idp = IdpDescriptor::from_metadata_xml_for(
            issuer,
            &metadata,
            MetadataTrustPolicy::UnsignedForCompatibility,
        )
        .map_err(|_| Error::Invalid)?;
        if idp
            .metadata()
            .x509_certificates(CertUse::Signing)
            .is_empty()
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            sp,
            accounts: super::config::bind_accounts(
                &[idp.entity_id().as_str(), entity.as_str()],
                config.accounts,
            )?,
            idp,
            entity,
            acs,
        })
    }

    pub(super) fn account(&self, binding: &str) -> Option<&Account> {
        self.accounts.get(binding)
    }
}

impl ReplayCache for Replay<'_> {
    fn check_and_store(&mut self, key: ReplayKey, expires_at: SystemTime) -> Result<(), SamlError> {
        let bff = self.0;
        let key = format!("{REPLAY_PREFIX}{}", sha256_hex(key.cache_key().as_bytes()));
        let expiry = expires_at
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| i64::try_from(duration.as_secs()).ok())
            .ok_or_else(replay_store_error)?;
        match bff.kv.put(bff.realm, &key, Expect::Absent, &expiry) {
            Ok(_) => Ok(()),
            Err(KvError::Mismatch { .. }) => Err(SamlError::ReplayDetected { key }),
            Err(KvError::Storage(_)) => Err(replay_store_error()),
        }
    }
}

pub(super) fn router(bff: Arc<Bff>, sp: Arc<Service>, plane: RoutePlane) -> Router {
    mount_owner_routes(
        OwnerModule::Saml,
        ListenerKind::Api,
        plane,
        |spec| matches!(spec.condition, None | Some(RouteCondition::Saml)),
        binding_for,
    )
    .with_state((bff, sp))
}

async fn metadata(State((_, sp)): State<(Arc<Bff>, Arc<Service>)>) -> Response {
    private_response((
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        sp.sp.metadata_xml().to_owned(),
    ))
}

async fn login(
    State((bff, sp)): State<(Arc<Bff>, Arc<Service>)>,
    request: Request,
) -> Result<Response, Error> {
    bff.begin_login(&request)?;
    let (state, browser) = begin_flow()?;
    let relay =
        RelayStateParam::try_from_option(Some(state.clone())).map_err(|_| Error::Invalid)?;
    let started = sp
        .sp
        .start_sso(&sp.idp, StartSso::redirect().relay_state(relay))
        .map_err(|_| Error::Unavailable)?;
    let location = started
        .outbound
        .redirect_url()
        .map_err(|_| Error::Unavailable)?;
    let endpoint = url::Url::parse(location).map_err(|_| Error::Invalid)?;
    if !super::config::https_endpoint(&endpoint) {
        return Err(Error::Invalid);
    }
    let lifetime = bff.flow_lifetime();
    let now = Timestamp::now().as_second();
    let login = Login {
        request_id: started.pending.request_id().as_str().to_owned(),
        issued_at: now,
        expires_at: add_duration(now, lifetime),
    };
    bff.save_pending(&flow_key(PROTOCOL, &state, &browser), &login, lifetime)?;
    redirect(
        location,
        [bff.flow_cookie(PROTOCOL, &browser, "None", lifetime)?],
    )
}

async fn callback(
    State((bff, sp)): State<(Arc<Bff>, Arc<Service>)>,
    request: Request,
) -> Result<Response, Error> {
    let browser = bff.flow_browser(&request, PROTOCOL)?.to_owned();
    let Form(form) = Form::<Callback>::from_request(request, &())
        .await
        .map_err(|_| Error::Invalid)?;
    if !super::pending::valid_id(&form.relay_state) {
        return Err(Error::Invalid);
    }
    let key = flow_key(PROTOCOL, &form.relay_state, &browser);
    let login: Login = bff.take_pending(&key)?;
    let relay = RelayStateParam::try_from_option(Some(form.relay_state.clone()))
        .map_err(|_| Error::Invalid)?;
    let issued = Timestamp::from_second(login.issued_at).map_err(|_| Error::Unavailable)?;
    let expiry = Timestamp::from_second(login.expires_at).map_err(|_| Error::Unavailable)?;
    let mut snapshot = PendingSnapshot::<AuthnRequest>::authn_request(
        login.request_id,
        relay,
        sp.idp.entity_id().as_str(),
        "post",
        &sp.acs,
        "post",
    );
    snapshot.issued_at =
        Some(SamlInstant::try_new(issued.to_string()).map_err(|_| Error::Unavailable)?);
    snapshot.expires_at =
        Some(SamlInstant::try_new(expiry.to_string()).map_err(|_| Error::Unavailable)?);
    let pending = PendingAuthnRequest::from_snapshot(snapshot).map_err(|_| Error::Unavailable)?;
    let input = BrowserInput::<SsoResponse>::post(vec![
        FormField::new("RelayState", form.relay_state),
        FormField::new("SAMLResponse", form.response),
    ]);
    let mut replay = Replay(&bff);
    let validation =
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::RequireCache(&mut replay))
            .with_replay_retention(Duration::from_secs(bff.flow_lifetime()));
    let session = sp
        .sp
        .finish_sso(&sp.idp, &pending, input, validation)
        .map_err(|_| Error::Invalid)?;
    let name = session.name_id();
    let issuer = sp.idp.entity_id().as_str();
    let entity = sp.entity.as_str();
    if name.format() != Some(&NameIdFormat::Persistent)
        || name.name_qualifier().is_some_and(|value| value != issuer)
        || name
            .sp_name_qualifier()
            .is_some_and(|value| value != entity)
        || name.sp_provided_id().is_some()
    {
        return Err(Error::Forbidden);
    }
    let binding = super::config::binding_key(&[issuer, entity], name.value())?;
    let account = sp.account(&binding).cloned().ok_or(Error::Forbidden)?;
    redirect(
        "/",
        [
            bff.issue_session(account, SignIn::Saml(binding))?,
            bff.flow_cookie(PROTOCOL, "", "None", 0)?,
        ],
    )
}

fn replay_store_error() -> SamlError {
    SamlError::Invalid("Guardrails SAML replay state unavailable".into())
}
