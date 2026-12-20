// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Signed per-agent conformance contracts and assurance gating (`docs/design/07` section 14).
//!
//! Only a [`VerifiedAgentContract`] verified against active Ed25519 trust roots can enter the
//! assurance evaluation. Unsigned, tampered, out-of-range, or un-proven contracts fail closed
//! to `EffectiveFailMode::Open` and `ProtectionClaim::Monitored` (`D-10`, `#239`, `#374`).

use std::collections::BTreeMap;

use grdr_crypto::{SigningKeypair, constant_time_eq, verify_bytes};
use serde::{Deserialize, Serialize};

use crate::canary::{HookHealthState, check_adapter_version_support};

pub const AGENT_CONTRACT_FORMAT: &str = "grdr.agent-contract.v1";
pub const AGENT_CONTRACT_DOMAIN: &str = "grdr.agent-contract.v1";
pub const CODE_CONTRACT_INVALID: &str = "GRDR-AGENTS-0010";
pub const CODE_CONTRACT_UNTRUSTED: &str = "GRDR-AGENTS-0011";
pub const REQUIRED_CONFORMANCE_CHECKS: [&str; 10] =
    ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10"];
const MAX_CONTRACT_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractFailMode {
    Open,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractCheckStatus {
    Passed,
    Failed,
    NotTested,
    RequiresHardware,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentContractPayload {
    pub format: String,
    pub domain: String,
    pub agent_id: String,
    pub os: String,
    pub install_route: String,
    pub min_version: String,
    pub max_version: String,
    pub fail_mode: ContractFailMode,
    pub layout: String,
    pub checks: BTreeMap<String, ContractCheckStatus>,
    pub generated_at: String,
    pub signer_ref: String,
    pub verifier_ed25519_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentContract {
    #[serde(flatten)]
    pub payload: AgentContractPayload,
    pub signature_b64: String,
}

/// A contract whose structure, version bounds, check matrix, trust root, and Ed25519 signature
/// have all been verified. The inner payload cannot be constructed outside verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAgentContract {
    payload: AgentContractPayload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectiveFailMode {
    Open,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProtectionClaim {
    Monitored,
    Enforced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssuranceDecision {
    pub effective_fail_mode: EffectiveFailMode,
    pub protection_claim: ProtectionClaim,
    pub watch_only: bool,
    pub unsupported_version: bool,
    pub reason: &'static str,
}

impl ContractFailMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }
}

impl ContractCheckStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::NotTested => "not-tested",
            Self::RequiresHardware => "requires-hardware",
        }
    }
}

impl VerifiedAgentContract {
    #[must_use]
    pub fn payload(&self) -> &AgentContractPayload {
        &self.payload
    }

    #[must_use]
    pub fn agent_id(&self) -> &str {
        &self.payload.agent_id
    }

    /// True only when the signed contract claims `closed` failure mode and check `C2` passed.
    #[must_use]
    pub fn deny_proven(&self) -> bool {
        self.payload.fail_mode == ContractFailMode::Closed
            && self.payload.checks.get("C2") == Some(&ContractCheckStatus::Passed)
    }

    /// True when `observed_version` falls inside the signed contract's `min_version..=max_version`.
    #[must_use]
    pub fn covers_version(&self, observed_version: Option<&str>) -> bool {
        let (Ok(min_ver), Ok(max_ver)) = (
            parse_major_minor(&self.payload.min_version),
            parse_major_minor(&self.payload.max_version),
        ) else {
            return false;
        };
        check_adapter_version_support(observed_version, min_ver, Some(max_ver))
            == HookHealthState::Configured
    }
}

/// Signs an agent contract payload using domain-separated Ed25519 over canonical JSON bytes.
pub fn sign_agent_contract(
    payload: AgentContractPayload,
    key: &SigningKeypair,
) -> Result<AgentContract, String> {
    if payload.verifier_ed25519_b64 != key.public_key_b64() {
        return Err(format!(
            "{CODE_CONTRACT_UNTRUSTED}: payload verifier key does not match signing key"
        ));
    }
    validate_contract_payload(&payload, None)?;
    let bytes = canonical_payload_bytes(&payload)?;
    let signature_b64 = key.sign_bytes(AGENT_CONTRACT_DOMAIN, &bytes);
    Ok(AgentContract {
        payload,
        signature_b64,
    })
}

/// Verifies a contract JSON document against the active signers parsed from `trust-roots.toml`.
#[cfg(feature = "content-scan")]
pub fn verify_agent_contract_json(
    contract_json: &str,
    trust_roots_toml: &str,
    expected_agent_id: Option<&str>,
) -> Result<VerifiedAgentContract, String> {
    if contract_json.len() > MAX_CONTRACT_BYTES {
        return Err(format!(
            "{CODE_CONTRACT_INVALID}: contract JSON exceeds {MAX_CONTRACT_BYTES} bytes"
        ));
    }
    grdr_core::detect::pack_sig::reject_duplicate_json_keys(contract_json)
        .map_err(|err| format!("{CODE_CONTRACT_INVALID}: {err}"))?;
    let active_signers = grdr_core::detect::pack_sig::parse_trust_roots_toml(trust_roots_toml)
        .map_err(|err| format!("{CODE_CONTRACT_UNTRUSTED}: {err}"))?;
    verify_agent_contract_with_signers(contract_json, &active_signers, expected_agent_id)
}

/// Verifies a contract JSON document against a caller-supplied map of active `signer_ref -> pubkey`.
pub fn verify_agent_contract_with_signers(
    contract_json: &str,
    active_signers: &BTreeMap<String, String>,
    expected_agent_id: Option<&str>,
) -> Result<VerifiedAgentContract, String> {
    if contract_json.len() > MAX_CONTRACT_BYTES {
        return Err(format!(
            "{CODE_CONTRACT_INVALID}: contract JSON exceeds {MAX_CONTRACT_BYTES} bytes"
        ));
    }
    let contract: AgentContract = serde_json::from_str(contract_json)
        .map_err(|err| format!("{CODE_CONTRACT_INVALID}: invalid contract JSON: {err}"))?;
    validate_contract_payload(&contract.payload, expected_agent_id)?;
    let sig = contract.signature_b64.as_str();
    if sig.is_empty() || sig.trim() != sig {
        return Err(format!(
            "{CODE_CONTRACT_UNTRUSTED}: contract signature is missing or malformed"
        ));
    }
    let trusted_pub = active_signers
        .get(&contract.payload.signer_ref)
        .ok_or_else(|| {
            format!(
                "{CODE_CONTRACT_UNTRUSTED}: signer `{}` is not active in trust-roots.toml",
                contract.payload.signer_ref
            )
        })?;
    if !constant_time_eq(
        trusted_pub.as_bytes(),
        contract.payload.verifier_ed25519_b64.as_bytes(),
    ) {
        return Err(format!(
            "{CODE_CONTRACT_UNTRUSTED}: verifier key disagrees with trust-roots.toml"
        ));
    }
    let bytes = canonical_payload_bytes(&contract.payload)?;
    verify_bytes(trusted_pub, AGENT_CONTRACT_DOMAIN, &bytes, sig).map_err(|err| {
        format!("{CODE_CONTRACT_UNTRUSTED}: contract signature verification failed: {err}")
    })?;
    Ok(VerifiedAgentContract {
        payload: contract.payload,
    })
}

/// Derives the runtime fail mode and protection claim from a verified contract and version.
/// Agents without a signed contract, outside the tested version range, or without a proven
/// deny (`C2: passed` with `fail_mode: closed`) stay `open` and `monitored`.
#[must_use]
pub fn evaluate_assurance_contract(
    contract: Option<&VerifiedAgentContract>,
    installed_version: Option<&str>,
) -> AssuranceDecision {
    let Some(contract) = contract else {
        return AssuranceDecision {
            effective_fail_mode: EffectiveFailMode::Open,
            protection_claim: ProtectionClaim::Monitored,
            watch_only: false,
            unsupported_version: false,
            reason: "no-signed-contract",
        };
    };
    if !contract.covers_version(installed_version) {
        return AssuranceDecision {
            effective_fail_mode: EffectiveFailMode::Open,
            protection_claim: ProtectionClaim::Monitored,
            watch_only: true,
            unsupported_version: true,
            reason: "unsupported-version",
        };
    }
    if !contract.deny_proven() {
        return AssuranceDecision {
            effective_fail_mode: EffectiveFailMode::Open,
            protection_claim: ProtectionClaim::Monitored,
            watch_only: false,
            unsupported_version: false,
            reason: "deny-not-proven",
        };
    }
    AssuranceDecision {
        effective_fail_mode: EffectiveFailMode::Closed,
        protection_claim: ProtectionClaim::Enforced,
        watch_only: false,
        unsupported_version: false,
        reason: "contract-verified",
    }
}

/// Generates the public Markdown failure-mode table directly from verified contracts.
#[must_use]
pub fn render_failure_mode_table(contracts: &[VerifiedAgentContract]) -> String {
    let mut out = String::from(
        "| Agent | OS | Route | Tested range | Fail mode | Deny proven | C1-C10 |\n|---|---|---|---|---|---|---|\n",
    );
    for contract in contracts {
        let p = contract.payload();
        let checks = REQUIRED_CONFORMANCE_CHECKS
            .iter()
            .map(|id| {
                let status = p
                    .checks
                    .get(*id)
                    .copied()
                    .map_or("missing", ContractCheckStatus::as_str);
                format!("{id}:{status}")
            })
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "| {} | {} | {} | {} to {} | {} | {} | {} |\n",
            p.agent_id,
            p.os,
            p.install_route,
            p.min_version,
            p.max_version,
            p.fail_mode.as_str(),
            if contract.deny_proven() { "yes" } else { "no" },
            checks,
        ));
    }
    out
}

fn validate_contract_payload(
    payload: &AgentContractPayload,
    expected_agent_id: Option<&str>,
) -> Result<(), String> {
    if payload.format != AGENT_CONTRACT_FORMAT || payload.domain != AGENT_CONTRACT_DOMAIN {
        return Err(format!(
            "{CODE_CONTRACT_INVALID}: unexpected contract format or domain"
        ));
    }
    for (name, val) in [
        ("agent_id", payload.agent_id.as_str()),
        ("os", payload.os.as_str()),
        ("install_route", payload.install_route.as_str()),
        ("layout", payload.layout.as_str()),
        ("generated_at", payload.generated_at.as_str()),
        ("signer_ref", payload.signer_ref.as_str()),
    ] {
        if val.trim().is_empty() {
            return Err(format!("{CODE_CONTRACT_INVALID}: `{name}` cannot be empty"));
        }
    }
    if let Some(expected) = expected_agent_id
        && payload.agent_id != expected
    {
        return Err(format!(
            "{CODE_CONTRACT_INVALID}: contract agent_id `{}` != expected `{expected}`",
            payload.agent_id
        ));
    }
    let min_ver = parse_major_minor(&payload.min_version)?;
    let max_ver = parse_major_minor(&payload.max_version)?;
    if min_ver > max_ver {
        return Err(format!(
            "{CODE_CONTRACT_INVALID}: min_version `{}` exceeds max_version `{}`",
            payload.min_version, payload.max_version
        ));
    }
    if payload.checks.len() != REQUIRED_CONFORMANCE_CHECKS.len() {
        return Err(format!(
            "{CODE_CONTRACT_INVALID}: checks must contain exactly C1 through C10"
        ));
    }
    for check_id in REQUIRED_CONFORMANCE_CHECKS {
        if !payload.checks.contains_key(check_id) {
            return Err(format!(
                "{CODE_CONTRACT_INVALID}: missing conformance check `{check_id}`"
            ));
        }
    }
    Ok(())
}

fn parse_major_minor(raw: &str) -> Result<(u32, u32), String> {
    let mut parts = raw.trim().trim_start_matches('v').split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| format!("{CODE_CONTRACT_INVALID}: invalid version `{raw}`"))?;
    let minor = parts
        .next()
        .and_then(|s| s.split(['-', '+']).next())
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| format!("{CODE_CONTRACT_INVALID}: invalid version `{raw}`"))?;
    Ok((major, minor))
}

fn canonical_payload_bytes(payload: &AgentContractPayload) -> Result<Vec<u8>, String> {
    serde_json::to_vec(payload)
        .map_err(|err| format!("{CODE_CONTRACT_INVALID}: failed serializing payload: {err}"))
}
