// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `EnrolAttestedHardware`: a machine with a hardware security chip joins with the chip's
//! attestation. No console credential is involved: the attestation must answer a challenge this
//! server issued, end at a root the named organisation pinned, and match a rule the
//! organisation wrote.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, Extension, State};
use jiff::Timestamp;
use serde::Deserialize;

use super::attestation::{self, VerifiedHardware, VerifyInput, attestation_binding};
use super::enrol::EnrolmentDecisionResponse;
use super::enrol_commit::{
    RuleJoinRequest, audit_text, commit_rule_join, refuse_join, validate_join_fields,
};
use super::enrol_gate::{admit_peer, attestation_refused, no_rule_matched, open_challenge};
use super::enrol_json::has_forbidden_control_bytes;
use super::enrol_rules::matching_hardware_rule;
use super::runtime::{api_bad_request, api_denied, tenant_for_trust_domain};
use super::types::{EnrolmentOrigin, FedError, FederationRuntime, FederationState};

const AUDIT_ADMITTED: &str = "connect.enrol.hardware.admitted";
const AUDIT_REFUSED: &str = "connect.enrol.hardware.refused";
const NO_ROOT: &str = "this organisation has pinned no attestation root for that vendor";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedEnrolRequest {
    pub trust_domain: String,
    pub device_id: String,
    pub hostname: String,
    pub boot_id: String,
    pub hardware_vendor: String,
    pub public_key_b64: String,
    /// The challenge from `IssueEnrolmentChallenge`.
    pub challenge: String,
    /// The vendor's attestation evidence as JSON.
    pub attestation_evidence: String,
}

pub async fn enrol_attested_hardware(
    State(st): State<FederationState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<AttestedEnrolRequest>,
) -> Result<Json<EnrolmentDecisionResponse>, FedError> {
    st.ensure_healthy()?;
    let peer_ip = admit_peer(&st, peer.as_ref().map(|Extension(info)| info)).await?;
    validate_join_fields(&st, &req.device_id, &req.hostname, &req.boot_id)?;
    grdr_crypto::validate_public_key_b64(&req.public_key_b64)
        .map_err(|e| api_bad_request(&format!("invalid device key: {e}")))?;
    let max_evidence = st.app.limits.server.federation.max_attestation_bytes;
    if req.attestation_evidence.trim().is_empty()
        || req.attestation_evidence.len() > max_evidence
        || has_forbidden_control_bytes(&req.attestation_evidence)
    {
        return Err(api_bad_request(
            "attestation_evidence must be non-empty JSON within the size limit without control bytes",
        ));
    }
    let vendor = attestation::vendor(&req.hardware_vendor)
        .ok_or_else(|| api_bad_request("hardware_vendor is not a supported attestation vendor"))?;

    let now = Timestamp::now();
    let (tenant_id, roots, challenge, max_chain) = {
        let rt = st.runtime.read().await;
        let tenant_id = tenant_for_trust_domain(&rt, &req.trust_domain)
            .ok_or_else(|| api_denied(NO_ROOT))?
            .to_owned();
        let roots = rt
            .tenant(&tenant_id)
            .and_then(|tenant| tenant.trusted_hardware_roots.get(vendor.id))
            .filter(|roots| !roots.is_empty())
            .cloned()
            .ok_or_else(|| api_denied(NO_ROOT))?;
        let challenge = open_challenge(
            &*rt.device_hmac_key,
            &req.trust_domain,
            &req.challenge,
            now.as_second(),
        )?;
        (
            tenant_id,
            roots,
            challenge,
            rt.limits.federation.max_attestation_chain,
        )
    };

    let actor = format!("device:{}", audit_text(&req.device_id));
    let verified = vendor.verify(&VerifyInput {
        evidence: &req.attestation_evidence,
        binding: attestation_binding(&challenge.nonce, &req.public_key_b64),
        roots: &roots,
        now_secs: now.as_second(),
        max_chain,
    });
    let verified = match verified {
        Ok(verified) => verified,
        Err(error) => {
            return Err(refuse_join(
                &st,
                &tenant_id,
                AUDIT_REFUSED,
                &actor,
                &req.device_id,
                format!(
                    "Refused hardware enrolment for `{}` ({}): {}",
                    audit_text(&req.device_id),
                    vendor.id,
                    error.reason()
                ),
                attestation_refused(error.reason()),
            )
            .await);
        }
    };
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
            vendor.id,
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
            identity_summary: &summary,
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
