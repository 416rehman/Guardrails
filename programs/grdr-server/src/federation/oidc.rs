// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use axum::extract::{Extension, Query, State};
use axum::http::header;
use axum::response::IntoResponse;
use grdr_crypto::fill_random;
use grdr_identity::jwt_keys::{
    JwkSetDocument, OidcDiscoveryMetadata, ProtectedResourceMetadata, discovery_metadata,
    protected_resource_metadata,
};
use grdr_identity::pseudonym::{derive_device_pseudonym, re_pseudonymize_for_org};
use grdr_identity::standards_adapters::{CimdClientMetadata, ID_JAG_GRANT_TYPE};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::store::kv::{Expect, KvError, Versioned};

use super::runtime::{
    api_bad_request, api_denied, api_internal, api_not_found, auth_actor, random_token_hex,
    require_console_scope,
};
use super::types::{
    DeviceCodeRecord, DeviceFlowStatus, DeviceUserBinding, FedError, FederationState,
};

const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const USER_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const FED_DEVICE_CODE_NS: &str = "federation.device_codes.v1";

#[derive(Debug, Deserialize)]
pub struct DeviceAuthorizationRequest {
    pub client_id: String,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DeviceAuthorizationResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: i64,
    pub interval: u64,
}

#[derive(Debug, Deserialize)]
pub struct DeviceAuthorizeConfirmRequest {
    pub user_code: String,
    pub os_username: String,
    pub idp_subject: String,
    #[serde(default)]
    pub approve: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct DeviceAuthorizeConfirmResponse {
    pub status: DeviceFlowStatus,
    pub org_pseudonym: String,
}

#[derive(Debug, Deserialize)]
pub struct ProtectedResourceQuery {
    pub resource: Option<String>,
}

#[derive(Deserialize)]
pub struct StatusListQuery {
    org_id: Option<String>,
}

pub async fn get_oidc_discovery(
    State(st): State<FederationState>,
) -> Result<Json<OidcDiscoveryMetadata>, FedError> {
    st.ensure_org_non_deleted()?;
    st.ensure_healthy()?;
    let rt = st.runtime.read().await;
    Ok(Json(discovery_metadata(&rt.issuer_url)))
}

pub async fn get_jwks(State(st): State<FederationState>) -> Result<Json<JwkSetDocument>, FedError> {
    st.ensure_org_non_deleted()?;
    st.ensure_healthy()?;
    let rt = st.runtime.read().await;
    Ok(Json(rt.key_ring.jwk_set()))
}

pub async fn get_protected_resource(
    State(st): State<FederationState>,
    Query(q): Query<ProtectedResourceQuery>,
) -> Result<Json<ProtectedResourceMetadata>, FedError> {
    st.ensure_healthy()?;
    let rt = st.runtime.read().await;
    let default_resource = format!("{}/mcp", rt.issuer_url);
    let resource = q.resource.as_deref().unwrap_or(&default_resource);
    if resource != default_resource {
        grdr_identity::http_security::validate_protected_resource_uri(resource)
            .map_err(|e| api_bad_request(&e.to_string()))?;
    }
    Ok(Json(protected_resource_metadata(&rt.issuer_url, resource)))
}

pub async fn get_cimd_document(
    State(st): State<FederationState>,
) -> Result<Json<CimdClientMetadata>, FedError> {
    st.ensure_healthy()?;
    let rt = st.runtime.read().await;
    let base = rt.issuer_url.trim_end_matches('/');
    Ok(Json(CimdClientMetadata {
        client_id: format!("{base}/clients/mcp-broker"),
        client_name: "Guardrails MCP Broker".to_string(),
        grant_types: vec![
            TOKEN_EXCHANGE_GRANT.to_string(),
            ID_JAG_GRANT_TYPE.to_string(),
        ],
        token_endpoint_auth_method: "private_key_jwt".to_string(),
        scope: "broker:lease mcp:invoke identity:read".to_string(),
        jwks_uri: Some(format!("{base}/.well-known/jwks.json")),
        spiffe_trust_domain: None,
    }))
}

pub async fn get_status_list(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Query(query): Query<StatusListQuery>,
) -> Result<impl IntoResponse, FedError> {
    st.ensure_healthy()?;
    let ctx = require_console_scope(auth.as_deref(), "identity:read")?;
    if query
        .org_id
        .as_ref()
        .is_some_and(|org_id| org_id != &ctx.tenant_id)
    {
        return Err(api_denied("cannot read another organisation's status list"));
    }
    let rt = st.runtime.read().await;
    let mut uri = url::Url::parse(&format!("{}/oauth2/status-list", rt.issuer_url))
        .map_err(|_| api_internal("invalid configured status list URL"))?;
    uri.query_pairs_mut().append_pair("org_id", &ctx.tenant_id);
    let status = rt
        .tenant(&ctx.tenant_id)
        .map_or_else(super::types::default_status_list, |tenant| {
            tenant.status_list.clone()
        });
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(status.to_document(&rt.issuer_url, uri.as_str(), Timestamp::now())),
    ))
}

pub async fn post_device_authorization(
    State(st): State<FederationState>,
    Json(req): Json<DeviceAuthorizationRequest>,
) -> Result<Json<DeviceAuthorizationResponse>, FedError> {
    st.ensure_healthy()?;
    if req.client_id.trim().is_empty() {
        return Err(api_bad_request("client_id is required"));
    }
    st.ensure_org_active()?;
    let now_sec = Timestamp::now().as_second();
    let device_code = random_token_hex(
        &format!("dvc_{}_", st.app.fleet_replies.deployment_id()),
        24,
    )?;
    let user_code = random_user_code()?;

    let (
        allowed_scopes,
        default_scopes,
        max_device_codes,
        device_expires_secs,
        poll_interval,
        issuer,
    ) = {
        let rt = st.runtime.read().await;
        (
            rt.limits.federation.allowed_oidc_scopes.clone(),
            rt.limits.federation.default_oidc_scopes.clone(),
            rt.limits.federation.max_device_codes,
            rt.limits.federation.device_expires_secs,
            rt.limits.federation.device_poll_interval_secs,
            rt.issuer_url.trim_end_matches('/').to_owned(),
        )
    };
    let requested_scope = req.scope.unwrap_or_else(|| default_scopes.join(" "));
    let scopes: Vec<&str> = requested_scope.split_whitespace().collect();
    if scopes.is_empty()
        || !scopes
            .iter()
            .all(|s| allowed_scopes.iter().any(|ok| ok == s))
    {
        return Err(api_bad_request(
            "requested device_authorization scope contains disallowed scope",
        ));
    }

    let existing = st
        .app
        .kv
        .list::<DeviceCodeRecord>(FED_DEVICE_CODE_NS, "dvc/")
        .map_err(|_| api_internal("failed listing device_code state"))?;
    let mut active_count = 0_usize;
    for (_, entry) in existing {
        if entry.value.expires_at <= now_sec || entry.value.status == DeviceFlowStatus::Consumed {
            delete_device_code(&st, &entry.value)?;
        } else {
            active_count = active_count.saturating_add(1);
        }
    }
    if active_count >= max_device_codes {
        return Err(api_denied(
            "device authorization capacity reached; retry later",
        ));
    }

    let expires_in = i64::from(device_expires_secs);
    let interval = u64::from(poll_interval);
    let record = DeviceCodeRecord {
        device_code: device_code.clone(),
        user_code: user_code.clone(),
        client_id: req.client_id.trim().to_owned(),
        scope: scopes.join(" "),
        expires_at: now_sec.saturating_add(expires_in),
        status: DeviceFlowStatus::AuthorizationPending,
        tenant_id: None,
        device_pseudonym: None,
        pseudonym_sub: None,
    };
    persist_new_device_code(&st, &record)?;
    let verification_uri = format!("{issuer}/login");
    let verification_uri_complete = format!("{verification_uri}?user_code={user_code}");
    Ok(Json(DeviceAuthorizationResponse {
        device_code,
        user_code,
        verification_uri,
        verification_uri_complete,
        expires_in,
        interval,
    }))
}

pub async fn post_device_authorize(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<DeviceAuthorizeConfirmRequest>,
) -> Result<Json<DeviceAuthorizeConfirmResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = require_console_scope(auth.as_deref(), "identity:write")?;
    if req.os_username.trim().is_empty() || req.idp_subject.trim().is_empty() {
        return Err(api_bad_request("os_username and idp_subject are required"));
    }
    let normalized_user_code = req.user_code.trim().to_ascii_uppercase();
    let now = Timestamp::now();
    let device_code = st
        .app
        .kv
        .get::<String>(FED_DEVICE_CODE_NS, &usr_key(&normalized_user_code))
        .map_err(|_| api_internal("failed loading device user_code"))?
        .map(|entry| entry.value)
        .ok_or_else(|| api_not_found("unknown device user_code"))?;
    let entry = load_device_code_versioned(&st, &device_code)?
        .ok_or_else(|| api_not_found("device_code record missing"))?;
    if entry.value.status == DeviceFlowStatus::Consumed {
        return Err(api_denied("device_code has already been consumed"));
    }
    if entry.value.status == DeviceFlowStatus::Denied {
        return Err(api_denied("device authorization denied by user"));
    }
    if entry.value.status == DeviceFlowStatus::Expired {
        return Err(api_denied("device_code has expired"));
    }
    if entry.value.expires_at <= now.as_second() {
        let mut expired = entry.value.clone();
        expired.status = DeviceFlowStatus::Expired;
        let _updated = cas_update_device_code(&st, entry.version, &expired)?;
        return Err(api_denied("device_code has expired"));
    }
    if req.approve == Some(false) {
        let mut denied = entry.value.clone();
        denied.status = DeviceFlowStatus::Denied;
        if !cas_update_device_code(&st, entry.version, &denied)? {
            return Err(api_denied("device_code state changed concurrently"));
        }
        return Err(api_denied("device authorization denied by user"));
    }
    if entry.value.status != DeviceFlowStatus::AuthorizationPending {
        return Err(api_denied("device_code is no longer pending"));
    }

    let (org_key, dev_key) = {
        let rt = st.runtime.read().await;
        (*rt.org_hmac_key, *rt.device_hmac_key)
    };
    let dev_pseud = derive_device_pseudonym(&dev_key, req.idp_subject.trim());
    let org_pseud = re_pseudonymize_for_org(&org_key, 1, &dev_pseud);

    let mut updated = entry.value;
    updated.status = DeviceFlowStatus::Authorized;
    updated.tenant_id = Some(ctx.tenant_id.clone());
    updated.device_pseudonym = Some(dev_pseud.clone());
    updated.pseudonym_sub = Some(org_pseud.clone());
    if !cas_update_device_code(&st, entry.version, &updated)? {
        return Err(api_denied("device_code state changed concurrently"));
    }

    {
        let mut rt = st.runtime.write().await;
        let tenant = rt.tenant_mut(&ctx.tenant_id);
        tenant.user_bindings.insert(
            dev_pseud.clone(),
            DeviceUserBinding {
                device_pseudonym: dev_pseud,
                org_pseudonym: org_pseud.clone(),
                bound_at: now,
            },
        );
        st.persist_runtime(&rt)?;
    }
    st.append_audit(
        &ctx.tenant_id,
        "identity.device_login.bound",
        auth_actor(auth.as_deref()),
        format!("Bound device login to pseudonymous IdP subject `{org_pseud}`"),
        org_pseud.clone(),
    )
    .await?;

    Ok(Json(DeviceAuthorizeConfirmResponse {
        status: DeviceFlowStatus::Authorized,
        org_pseudonym: org_pseud,
    }))
}

fn random_user_code() -> Result<String, FedError> {
    let mut raw = [0u8; 8];
    let mut chars = Vec::with_capacity(8);
    let alphabet_len = USER_CODE_ALPHABET.len().max(1);
    let max_unbiased = 256_usize
        .checked_rem(alphabet_len)
        .map_or(256, |rem| 256_usize.saturating_sub(rem));
    while chars.len() < 8 {
        fill_random(&mut raw).map_err(|e| api_internal(&format!("entropy failed: {e}")))?;
        for b in raw {
            let val = usize::from(b);
            if val < max_unbiased
                && let Some(idx) = val.checked_rem(alphabet_len)
                && let Some(&ch) = USER_CODE_ALPHABET.get(idx)
            {
                chars.push(char::from(ch));
                if chars.len() == 8 {
                    break;
                }
            }
        }
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().skip(4).take(4).collect();
    Ok(format!("{head}-{tail}"))
}

pub(crate) fn device_code_deployment_id(code: &str) -> Option<&str> {
    code.strip_prefix("dvc_")
        .and_then(|rest| rest.rsplit_once('_'))
        .map(|(dep_id, _)| dep_id)
        .filter(|dep_id| !dep_id.is_empty())
}

pub(crate) fn has_live_device_code(
    st: &FederationState,
    code: &str,
    now_sec: i64,
) -> Result<bool, ApiError> {
    let entry = load_device_code_versioned(st, code).map_err(|err| err.0)?;
    Ok(entry.is_some_and(|rec| {
        rec.value.expires_at > now_sec && rec.value.status != DeviceFlowStatus::Consumed
    }))
}

pub(super) fn load_device_code_versioned(
    st: &FederationState,
    code: &str,
) -> Result<Option<Versioned<DeviceCodeRecord>>, FedError> {
    st.app
        .kv
        .get::<DeviceCodeRecord>(FED_DEVICE_CODE_NS, &dvc_key(code))
        .map_err(|_| api_internal("failed reading device_code"))
}

pub(super) fn cas_update_device_code(
    st: &FederationState,
    version: u64,
    record: &DeviceCodeRecord,
) -> Result<bool, FedError> {
    match st.app.kv.put(
        FED_DEVICE_CODE_NS,
        &dvc_key(&record.device_code),
        Expect::Version(version),
        record,
    ) {
        Ok(_) => Ok(true),
        Err(KvError::Mismatch { .. }) => Ok(false),
        Err(KvError::Storage(_)) => Err(api_internal("failed persisting device_code")),
    }
}

pub(super) fn delete_device_code(
    st: &FederationState,
    record: &DeviceCodeRecord,
) -> Result<(), FedError> {
    st.app
        .kv
        .delete(FED_DEVICE_CODE_NS, &dvc_key(&record.device_code))
        .map_err(|_| api_internal("failed deleting device_code"))?;
    st.app
        .kv
        .delete(FED_DEVICE_CODE_NS, &usr_key(&record.user_code))
        .map_err(|_| api_internal("failed deleting device user_code"))?;
    st.app
        .operator_plane
        .unregister_device_code(st.app.org_id(), &record.device_code)
        .map_err(|_| api_internal("failed unregistering device_code route"))?;
    Ok(())
}

fn persist_new_device_code(
    st: &FederationState,
    record: &DeviceCodeRecord,
) -> Result<(), FedError> {
    st.app
        .kv
        .put(
            FED_DEVICE_CODE_NS,
            &dvc_key(&record.device_code),
            Expect::Absent,
            record,
        )
        .map_err(|_| api_internal("failed persisting device_code"))?;
    if let Err(err) = st.app.kv.put(
        FED_DEVICE_CODE_NS,
        &usr_key(&record.user_code),
        Expect::Absent,
        &record.device_code,
    ) {
        st.app
            .kv
            .delete(FED_DEVICE_CODE_NS, &dvc_key(&record.device_code))
            .map_err(|_| api_internal("failed rolling back device_code after user_code failure"))?;
        return Err(match err {
            KvError::Mismatch { .. } => api_internal("device user_code collision"),
            KvError::Storage(_) => api_internal("failed indexing device user_code"),
        });
    }
    if let Err(_err) = st.app.operator_plane.register_device_code(
        st.app.org_id(),
        &record.device_code,
        record.expires_at,
    ) {
        st.app
            .kv
            .delete(FED_DEVICE_CODE_NS, &dvc_key(&record.device_code))
            .map_err(|_| api_internal("failed rolling back device_code route"))?;
        st.app
            .kv
            .delete(FED_DEVICE_CODE_NS, &usr_key(&record.user_code))
            .map_err(|_| api_internal("failed rolling back device user_code route"))?;
        return Err(api_internal("failed registering device_code route"));
    }
    Ok(())
}

fn dvc_key(code: &str) -> String {
    format!("dvc/{code}")
}

fn usr_key(code: &str) -> String {
    format!("usr/{code}")
}
