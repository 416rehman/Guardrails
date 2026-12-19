// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use grdr_identity::jwt_keys::MAX_ACCESS_TOKEN_TTL_SECS;
use grdr_identity::spiffe::SpiffeId;
use grdr_identity::standards_adapters::{ID_JAG_GRANT_TYPE, MAX_STATUS_LIST_BYTES};
use grdr_identity::token_exchange::{
    DpopCnfClaim, GrdrAccessClaims, VerifiedDpop, verify_dpop_proof_stateless,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::id_jag::handle_id_jag_grant;
use super::issuance::{IssuanceCheck, ensure_still_issuable};
use super::ledger_revocation::{RevokedTarget, RevokedTargetKind};
use super::oidc::{cas_update_device_code, delete_device_code, load_device_code_versioned};
use super::runtime::{api_bad_request, api_denied, api_not_found, api_unauthorized};
use super::token_exchange::handle_token_exchange;
use super::types::{
    ActiveServerLease, DeviceCodeRecord, DeviceFlowStatus, FedError, FederationRuntime,
    FederationState, TenantFederationState,
};
use crate::store::kv::Versioned;

const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

#[derive(Debug, Deserialize)]
pub struct OAuthTokenRequest {
    pub grant_type: String,
    pub client_id: Option<String>,
    pub device_code: Option<String>,
    pub subject_token: Option<String>,
    pub actor_token: Option<String>,
    pub assertion: Option<String>,
    pub resource: Option<String>,
    pub scope: Option<String>,
    pub federated_trust_domain: Option<String>,
    pub requested_ttl_secs: Option<i64>,
    pub instance_agi_id: Option<String>,
    pub device_id: Option<String>,
    pub session_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    pub jti: String,
    pub scope: String,
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf_jkt: Option<String>,
}

pub async fn post_oauth_token(
    State(st): State<FederationState>,
    headers: HeaderMap,
    Json(req): Json<OAuthTokenRequest>,
) -> Result<Json<OAuthTokenResponse>, FedError> {
    st.ensure_healthy()?;
    st.ensure_org_active()?;
    let dpop_hdr = headers
        .get("DPoP")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    match req.grant_type.as_str() {
        DEVICE_CODE_GRANT => handle_device_code_token(&st, &req, dpop_hdr.as_deref()).await,
        TOKEN_EXCHANGE_GRANT => handle_token_exchange(&st, &req, dpop_hdr.as_deref()).await,
        ID_JAG_GRANT_TYPE => handle_id_jag_grant(&st, &req, dpop_hdr.as_deref()).await,
        other => Err(api_bad_request(&format!(
            "unsupported grant_type `{other}`"
        ))),
    }
}

async fn handle_device_code_token(
    st: &FederationState,
    req: &OAuthTokenRequest,
    dpop_hdr: Option<&str>,
) -> Result<Json<OAuthTokenResponse>, FedError> {
    let code = req
        .device_code
        .as_deref()
        .ok_or_else(|| api_bad_request("device_code is required"))?;
    let client_id = req
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| api_bad_request("client_id is required for device_code grant"))?;
    let device_id = normalize_optional_id(req.device_id.as_deref(), "device_id")?;
    let session_id = normalize_optional_id(req.session_id.as_deref(), "session_id")?
        .unwrap_or_else(|| format!("ses_{}", Uuid::now_v7().simple()));
    let requested_agi = normalize_optional_id(req.instance_agi_id.as_deref(), "instance_agi_id")?;
    let (now, now_sec) = (Timestamp::now(), Timestamp::now().as_second());
    let initial = load_device_code_versioned(st, code)?
        .ok_or_else(|| api_not_found("invalid or already consumed device_code"))?;
    validate_device_code_for_poll(st, &initial, client_id, now_sec)?;
    let (
        verified_dpop,
        tenant_id,
        expected_issuer,
        sub,
        ttl,
        rec_client_id,
        rec_scope,
        agi_id,
        registered_sponsor,
        spiffe_str,
    ) = {
        let rt = st.runtime.read().await;
        let expected_issuer = rt.issuer_url.clone();
        let verified_dpop = verify_optional_dpop_stateless(
            &expected_issuer,
            dpop_hdr,
            "POST",
            "/oauth2/token",
            None,
            now,
        )?;
        let rec = &initial.value;
        let tenant_id = rec
            .tenant_id
            .clone()
            .ok_or_else(|| api_denied("device_code has not bound to an authorized tenant"))?;
        let sub = rec
            .pseudonym_sub
            .clone()
            .ok_or_else(|| api_bad_request("missing bound pseudonym"))?;
        let agi_id = requested_agi.unwrap_or_else(|| format!("agi_{}", Uuid::now_v7().simple()));
        ensure_registered_instance_issuable(&rt, &tenant_id, &agi_id, now_sec)?;
        let registered_sponsor = rt
            .tenant(&tenant_id)
            .and_then(|tenant| tenant.instances.get(&agi_id))
            .and_then(|inst| inst.sponsor.as_ref())
            .map(|sp| sp.sponsor_id.clone());
        let org_seg = tenant_id.strip_prefix("org-").unwrap_or(&tenant_id);
        let spiffe = SpiffeId::agent_instance(org_seg, &agi_id)
            .map_err(|e| api_bad_request(&e.to_string()))?;
        let ttl = req
            .requested_ttl_secs
            .unwrap_or(MAX_ACCESS_TOKEN_TTL_SECS)
            .clamp(60, MAX_ACCESS_TOKEN_TTL_SECS);
        (
            verified_dpop,
            tenant_id,
            expected_issuer,
            sub,
            ttl,
            rec.client_id.clone(),
            rec.scope.clone(),
            agi_id,
            registered_sponsor,
            spiffe.as_str().to_owned(),
        )
    };

    if let Some((ref verified, dpop_iat)) = verified_dpop {
        st.ledger
            .consume_dpop(&tenant_id, &sub, verified, dpop_iat, now_sec)
            .await?;
    }

    let mut targets = vec![
        RevokedTarget::new(RevokedTargetKind::Instance, &agi_id),
        RevokedTarget::new(RevokedTargetKind::Session, &session_id),
        RevokedTarget::new(RevokedTargetKind::Sponsor, &sub),
    ];
    if let Some(ref sp_id) = registered_sponsor {
        targets.push(RevokedTarget::new(RevokedTargetKind::Sponsor, sp_id));
    }
    if let Some(ref dev_id) = device_id {
        targets.push(RevokedTarget::new(RevokedTargetKind::Device, dev_id));
    }
    if st
        .ledger
        .is_targets_revoked(&tenant_id, &targets, now_sec)
        .await?
    {
        return Err(api_denied(
            "device_code target instance, session, sponsor, or device is revoked",
        ));
    }

    let mut rt = st.runtime.write().await;
    // The ledger wait released the lock: a denial, issuer change, or concurrent consume may have landed.
    if rt.issuer_url != expected_issuer {
        return Err(api_denied("server issuer changed"));
    }
    let latest = load_device_code_versioned(st, code)?
        .ok_or_else(|| api_not_found("invalid or already consumed device_code"))?;
    validate_device_code_for_poll(st, &latest, client_id, now_sec)?;
    let rec = &latest.value;
    if rec.tenant_id.as_deref() != Some(tenant_id.as_str())
        || rec.pseudonym_sub.as_deref() != Some(sub.as_str())
    {
        return Err(api_denied("device_code authorization changed"));
    }
    ensure_registered_instance_issuable(&rt, &tenant_id, &agi_id, now_sec)?;
    let latest_registered_sponsor = rt
        .tenant(&tenant_id)
        .and_then(|tenant| tenant.instances.get(&agi_id))
        .and_then(|inst| inst.sponsor.as_ref())
        .map(|sp| sp.sponsor_id.as_str());
    if latest_registered_sponsor != registered_sponsor.as_deref() {
        return Err(api_denied("instance sponsor changed"));
    }

    let lease_sponsor = registered_sponsor.unwrap_or_else(|| sub.clone());
    let jti = format!("jti_{}", Uuid::now_v7().simple());
    let exp = now_sec.saturating_add(ttl);
    let dpop_jkt = verified_dpop.as_ref().map(|(v, _)| v.jkt.clone());
    let aud = rt.issuer_url.clone();
    let claims = GrdrAccessClaims {
        iss: rt.issuer_url.clone(),
        sub: sub.clone(),
        aud,
        iat: now_sec,
        exp,
        jti: jti.clone(),
        client_id: rec_client_id,
        scope: rec_scope.clone(),
        agi_id: agi_id.clone(),
        spiffe_id: spiffe_str,
        session_id: session_id.clone(),
        device_id: device_id.clone(),
        sponsor_id: lease_sponsor.clone(),
        act: None,
        cnf: dpop_jkt.clone().map(|jkt| DpopCnfClaim { jkt }),
    };

    let jwt = rt
        .key_ring
        .sign_jwt("at+jwt", &claims)
        .map_err(|e| api_bad_request(&e.to_string()))?;
    let max_leases = rt.limits.federation.max_leases;
    if rt.tenant(&tenant_id).is_some_and(|t| {
        t.leases
            .iter()
            .filter(|lease| lease.expires_at > now_sec)
            .count()
            >= max_leases
    }) {
        return Err(api_denied("tenant active lease capacity reached"));
    }
    let mut consumed = latest.value.clone();
    consumed.status = DeviceFlowStatus::Consumed;
    if !cas_update_device_code(st, latest.version, &consumed)? {
        return Err(api_not_found("invalid or already consumed device_code"));
    }
    delete_device_code(st, &consumed)?;
    let tenant = rt.tenant_mut(&tenant_id);
    record_tenant_lease(
        tenant,
        max_leases,
        &jti,
        &agi_id,
        &session_id,
        device_id.as_deref(),
        &lease_sponsor,
        exp,
        now_sec,
    )?;
    st.persist_runtime(&rt)?;
    st.app
        .bind_session_sponsor(&tenant_id, &session_id, &lease_sponsor);

    Ok(Json(OAuthTokenResponse {
        access_token: jwt,
        token_type: token_type_for_dpop(dpop_jkt.as_deref()),
        expires_in: ttl,
        jti,
        scope: rec_scope,
        sub,
        cnf_jkt: dpop_jkt,
    }))
}

fn validate_device_code_for_poll(
    st: &FederationState,
    entry: &Versioned<DeviceCodeRecord>,
    client_id: &str,
    now_sec: i64,
) -> Result<(), FedError> {
    let rec = &entry.value;
    if rec.client_id != client_id {
        return Err(api_unauthorized("device_code client_id mismatch"));
    }
    if rec.status == DeviceFlowStatus::Consumed {
        return Err(api_not_found("invalid or already consumed device_code"));
    }
    if rec.status == DeviceFlowStatus::Denied {
        return Err(api_bad_request("access_denied"));
    }
    if rec.expires_at <= now_sec || rec.status == DeviceFlowStatus::Expired {
        if rec.status != DeviceFlowStatus::Expired {
            let mut expired = rec.clone();
            expired.status = DeviceFlowStatus::Expired;
            let _updated = cas_update_device_code(st, entry.version, &expired)?;
        }
        return Err(api_bad_request("expired_token"));
    }
    if rec.status != DeviceFlowStatus::Authorized {
        return Err(api_bad_request("authorization_pending"));
    }
    Ok(())
}

/// A device code may name an instance that is not registered yet; one that is must be issuable.
fn ensure_registered_instance_issuable(
    rt: &FederationRuntime,
    tenant_id: &str,
    agi_id: &str,
    now_sec: i64,
) -> Result<(), FedError> {
    let registered = rt
        .tenant(tenant_id)
        .is_some_and(|tenant| tenant.instances.contains_key(agi_id));
    if !registered {
        return Ok(());
    }
    ensure_still_issuable(
        rt,
        &IssuanceCheck {
            tenant_id,
            agi_id,
            spiffe_id: None,
            required_leases: &[],
            unrevoked_jtis: &[],
            now_sec,
        },
    )
}

pub(crate) fn verify_optional_dpop_stateless(
    issuer_url: &str,
    dpop_hdr: Option<&str>,
    method: &str,
    path: &str,
    access_token: Option<&str>,
    now: Timestamp,
) -> Result<Option<(VerifiedDpop, i64)>, FedError> {
    let Some(jwt) = dpop_hdr else {
        return Ok(None);
    };
    let expected_url = format!("{}{path}", issuer_url.trim_end_matches('/'));
    let verified = verify_dpop_proof_stateless(jwt, method, &expected_url, access_token, now)
        .map_err(|e| api_unauthorized(&e.to_string()))?;
    Ok(Some(verified))
}

pub(crate) fn normalize_optional_id(
    raw: Option<&str>,
    field: &str,
) -> Result<Option<String>, FedError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.is_empty() || val.trim() != val || val.chars().any(char::is_control) {
        return Err(api_bad_request(&format!(
            "{field} must be non-empty, trimmed, and free of control characters"
        )));
    }
    Ok(Some(val.to_owned()))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_tenant_lease(
    tenant: &mut TenantFederationState,
    max_leases: usize,
    jti: &str,
    agi_id: &str,
    session_id: &str,
    device_id: Option<&str>,
    sponsor_id: &str,
    expires_at: i64,
    now_sec: i64,
) -> Result<(), FedError> {
    // A revoked token still owns its bit until the token expires.
    let mut reusable = None;
    tenant.leases.retain(|lease| {
        if lease.expires_at > now_sec {
            return true;
        }
        reusable = Some(reusable.map_or(lease.status_index, |index: usize| {
            index.min(lease.status_index)
        }));
        false
    });
    if tenant.leases.len() >= max_leases {
        return Err(api_denied("tenant active lease capacity reached"));
    }
    let max_status_bits = MAX_STATUS_LIST_BYTES.saturating_mul(8);
    let status_idx = if let Some(index) = reusable {
        index
    } else if tenant.next_status_index < max_status_bits {
        let index = tenant.next_status_index;
        tenant.next_status_index = index.saturating_add(1);
        index
    } else {
        let in_use: std::collections::BTreeSet<_> = tenant
            .leases
            .iter()
            .map(|lease| lease.status_index)
            .collect();
        (1..max_status_bits)
            .find(|index| !in_use.contains(index))
            .ok_or_else(|| api_denied("tenant status list capacity reached"))?
    };
    if status_idx / 8 >= tenant.status_list.as_bytes().len()
        || tenant.status_list.is_revoked(status_idx)
    {
        tenant
            .status_list
            .set_revoked(status_idx, false)
            .map_err(|_| super::runtime::api_internal("invalid lease status index"))?;
        tenant.status_list_bytes = tenant.status_list.as_bytes().to_vec();
    }
    let tenant_id = tenant.tenant_id.clone();
    tenant.leases.push(ActiveServerLease {
        lease_id: format!("lse_{}", Uuid::now_v7().simple()),
        jti: jti.to_owned(),
        tenant_id,
        status_index: status_idx,
        session_id: session_id.to_owned(),
        instance_agi_id: agi_id.to_owned(),
        device_id: device_id.map(str::to_owned),
        sponsor_id: sponsor_id.to_owned(),
        expires_at,
        revoked: false,
    });
    Ok(())
}

pub(crate) fn token_type_for_dpop(dpop_jkt: Option<&str>) -> String {
    if dpop_jkt.is_some() {
        "DPoP".to_string()
    } else {
        "Bearer".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_status_indices_recycle_only_after_expiry() {
        let mut tenant = TenantFederationState::new("org-test", &[]);
        record_tenant_lease(
            &mut tenant,
            2,
            "first",
            "agi",
            "ses",
            Some("dev"),
            "acc",
            3,
            1,
        )
        .expect("first lease");
        let lease = tenant.leases.first_mut().expect("recorded lease");
        lease.revoked = true;
        let first = lease.status_index;
        tenant
            .status_list
            .set_revoked(first, true)
            .expect("record revocation");
        record_tenant_lease(
            &mut tenant,
            2,
            "second",
            "agi",
            "ses",
            Some("dev"),
            "acc",
            3,
            2,
        )
        .expect("second lease");
        assert_eq!(tenant.leases.len(), 2);
        assert!(tenant.status_list.is_revoked(first));
        assert!(
            record_tenant_lease(
                &mut tenant,
                2,
                "excess",
                "agi",
                "ses",
                Some("dev"),
                "acc",
                3,
                2,
            )
            .is_err()
        );

        for now in 3..i64::try_from(MAX_STATUS_LIST_BYTES.saturating_mul(8))
            .unwrap_or_default()
            .saturating_add(4)
        {
            record_tenant_lease(
                &mut tenant,
                2,
                "later",
                "agi",
                "ses",
                Some("dev"),
                "acc",
                now.saturating_add(1),
                now,
            )
            .expect("recycle expired index");
        }
        assert_eq!(tenant.leases.len(), 1);
        assert_eq!(
            tenant.leases.first().map(|lease| lease.status_index),
            Some(first)
        );
        assert!(!tenant.status_list.is_revoked(first));
    }
}
