// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `EnrolAttestedHardware`: a machine with a hardware security chip joins with the chip's
//! attestation. No console credential is involved: the attestation must answer a challenge this
//! server issued, end at a root the named organisation pinned, and match a rule the
//! organisation wrote.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::HeaderMap;
use jiff::Timestamp;
use serde::Deserialize;

use super::attestation::{
    self, VerifiedHardware, VerifyInput, attestation_binding, key_protection_for_residency,
    verify_device_pop,
};
use super::enrol::EnrolmentDecisionResponse;
use super::enrol_commit::{
    RuleJoinRequest, audit_text, commit_rule_join, refuse_join, validate_join_fields,
};
use super::enrol_gate::{
    RATE_BUCKET_HARDWARE, admit_peer, attestation_refused, no_rule_matched, open_challenge,
};
use super::enrol_json::has_forbidden_control_bytes;
use super::enrol_rules::matching_hardware_rule;
use super::runtime::{api_bad_request, api_denied, tenant_for_trust_domain};
use super::types::{
    EnrolmentOrigin, FedError, FederationRuntime, FederationState, public_fleet_key_error,
};

const AUDIT_ADMITTED: &str = "connect.enrol.hardware.admitted";
const AUDIT_REFUSED: &str = "connect.enrol.hardware.refused";
const NO_ROOT: &str = "this organisation has pinned no attestation root for that vendor";
const APPLE_SERIAL_HMAC_DOMAIN: &str = "grdr.apple_mda.serial.v1";
const APPLE_UDID_HMAC_DOMAIN: &str = "grdr.apple_mda.udid.v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedEnrolRequest {
    pub trust_domain: String,
    pub device_id: String,
    pub hostname: String,
    pub boot_id: String,
    pub hardware_vendor: String,
    pub public_key_b64: String,
    #[serde(default)]
    pub device_pop_signature_b64: Option<String>,
    /// The challenge from `IssueEnrolmentChallenge`.
    pub challenge: String,
    /// The vendor's attestation evidence as JSON.
    pub attestation_evidence: String,
}

pub async fn enrol_attested_hardware(
    State(st): State<FederationState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<AttestedEnrolRequest>,
) -> Result<Json<EnrolmentDecisionResponse>, FedError> {
    st.ensure_healthy()?;
    let peer_ip = admit_peer(
        &st,
        RATE_BUCKET_HARDWARE,
        &headers,
        peer.as_ref().map(|Extension(info)| info),
    )
    .await?;
    validate_join_fields(
        &st,
        &req.device_id,
        &req.hostname,
        &req.boot_id,
        &req.public_key_b64,
    )?;
    let max_evidence = st.app.limits.server.federation.max_attestation_bytes;
    if req.attestation_evidence.trim().is_empty()
        || req.attestation_evidence.len() > max_evidence
        || has_forbidden_control_bytes(&req.attestation_evidence)
    {
        return Err(api_bad_request(
            "attestation_evidence must be non-empty JSON within the size limit without control bytes",
        ));
    }
    if req.trust_domain.trim().is_empty() || req.trust_domain.chars().any(char::is_control) {
        return Err(api_bad_request("trust_domain is required"));
    }
    let vendor = attestation::vendor(req.hardware_vendor.trim())
        .ok_or_else(|| api_bad_request("hardware_vendor is not a supported attestation vendor"))?;

    let max_property_len = st.app.limits.server.federation.max_rule_text_chars;
    let now = Timestamp::now();
    let (tenant_id, roots, challenge, binding, max_chain, device_hmac_key) = {
        let rt = st.runtime.read().await;
        // Validate the server-issued challenge before disclosing whether the org pins roots.
        let challenge = open_challenge(
            &*rt.enrol_challenge_hmac_key,
            &req.trust_domain,
            vendor.id,
            &req.challenge,
            now.as_second(),
        )?;
        let binding = attestation_binding(
            &challenge.nonce,
            &req.trust_domain,
            vendor.id,
            &req.public_key_b64,
        );
        verify_device_pop(
            &req.public_key_b64,
            &binding,
            req.device_pop_signature_b64.as_deref(),
        )
        .map_err(|error| attestation_refused(error.reason()))?;
        let tenant_id = tenant_for_trust_domain(&rt, &req.trust_domain)
            .ok_or_else(|| api_denied(NO_ROOT))?
            .to_owned();
        let roots = rt
            .tenant(&tenant_id)
            .and_then(|tenant| tenant.trusted_hardware_roots.get(vendor.id))
            .filter(|roots| !roots.is_empty())
            .cloned()
            .ok_or_else(|| api_denied(NO_ROOT))?;
        (
            tenant_id,
            roots,
            challenge,
            binding,
            rt.limits.federation.max_attestation_chain,
            rt.device_hmac_key.clone(),
        )
    };

    let verified = vendor
        .verify(&VerifyInput {
            evidence: &req.attestation_evidence,
            binding,
            roots: &roots,
            now_secs: now.as_second(),
            max_chain,
            max_property_len,
        })
        .map_err(|error| attestation_refused(error.reason()))?;
    st.app
        .fleet_signer()
        .map_err(|_| public_fleet_key_error())?;
    let (key_protection, hardware_key_b64) =
        key_protection_for_residency(&verified.residency, true);
    let (hardware_serial_hmac, hardware_udid_hmac) = match &verified.apple_properties {
        Some(props) => (
            Some(scoped_property_hmac(
                &device_hmac_key,
                APPLE_SERIAL_HMAC_DOMAIN,
                &tenant_id,
                &props.serial,
            )),
            Some(scoped_property_hmac(
                &device_hmac_key,
                APPLE_UDID_HMAC_DOMAIN,
                &tenant_id,
                &props.udid,
            )),
        ),
        None => (None, None),
    };
    let actor = format!("device:{}", audit_text(&req.device_id));
    let Some(rule) = matched_rule(&st, &tenant_id, vendor.id, &verified).await else {
        return Err(refuse_join(
            &st,
            &tenant_id,
            AUDIT_REFUSED,
            &actor,
            &req.device_id,
            format!(
                "Refused hardware enrolment for `{}`: no enrolment rule matched the root or model",
                audit_text(&req.device_id)
            ),
            no_rule_matched(
                "no enrolment rule of this organisation matches the machine's attestation",
            ),
        )
        .await);
    };

    st.ledger
        .consume_hardware_nonce(
            &tenant_id,
            &peer_ip,
            &challenge.nonce_b64,
            challenge.expires_at,
            now.as_second(),
        )
        .await?;

    let summary = match &verified.model {
        Some(model) => format!("{} {model}", vendor.id),
        None => vendor.id.to_owned(),
    };
    commit_rule_join(
        &st,
        RuleJoinRequest {
            tenant_id: &tenant_id,
            rule: &rule,
            origin: EnrolmentOrigin::AttestedHardware {
                rule_id: rule.id.clone(),
            },
            device_id: &req.device_id,
            hostname: req.hostname.trim(),
            boot_id: &req.boot_id,
            public_key_b64: &req.public_key_b64,
            key_protection,
            hardware_key_b64: hardware_key_b64.as_deref(),
            hardware_serial_hmac: hardware_serial_hmac.as_deref(),
            hardware_udid_hmac: hardware_udid_hmac.as_deref(),
            identity_summary: &summary,
            subject: None,
            audit_kind: AUDIT_ADMITTED,
        },
        |rt| root_still_pinned(rt, &tenant_id, vendor.id, &verified.root_id),
    )
    .await
}

async fn matched_rule(
    st: &FederationState,
    tenant_id: &str,
    vendor: &str,
    verified: &VerifiedHardware,
) -> Option<super::enrol_rules::EnrolmentRule> {
    let rt = st.runtime.read().await;
    matching_hardware_rule(
        rt.tenant(tenant_id)?,
        vendor,
        &verified.root_id,
        verified.model.as_deref(),
    )
    .cloned()
}

fn root_still_pinned(
    rt: &FederationRuntime,
    tenant_id: &str,
    vendor: &str,
    root_id: &str,
) -> Result<(), FedError> {
    let pinned = rt
        .tenant(tenant_id)
        .and_then(|tenant| tenant.trusted_hardware_roots.get(vendor))
        .is_some_and(|roots| roots.iter().any(|root| root.id == root_id));
    if pinned {
        Ok(())
    } else {
        Err(api_denied(
            "the attestation root was unpinned while the join was verified",
        ))
    }
}

fn scoped_property_hmac(key: &[u8; 32], domain: &str, tenant_id: &str, value: &str) -> String {
    let mut payload = Vec::with_capacity(
        tenant_id
            .len()
            .saturating_add(value.len())
            .saturating_add(8),
    );
    payload.extend_from_slice(
        &u32::try_from(tenant_id.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    payload.extend_from_slice(tenant_id.as_bytes());
    payload.extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
    payload.extend_from_slice(value.as_bytes());
    grdr_crypto::encode_lower_hex(&grdr_crypto::domain_hmac_sha256(key, domain, &payload))
}
