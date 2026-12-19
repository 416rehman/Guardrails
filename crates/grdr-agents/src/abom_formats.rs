// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Pass 4 bespoke agent TOML declarations, CycloneDX 1.7 / OCSF 5020 ABOM export, and ABOM diff (`docs/design/05`).

use serde_json::{Value, json};

use grdr_crypto::{domain_hmac_sha256, encode_lower_hex};
use grdr_model::CodedError;

pub use grdr_discover::abom_decl::{
    AbomChangeKind, AbomDiffEntry, AgentDeclarationToml, DeclaredToolSpec, IdentityProofLevel,
    diff_agent_boms, parse_grdr_agent_toml,
};

use crate::abom::{AgentBom, DiffState};

const MIN_EXPORT_SALT_BYTES: usize = 32;

pub fn export_cyclonedx_1_7(abom: &AgentBom, org_salt: &[u8]) -> Result<Value, CodedError> {
    validate_export_salt(org_salt)?;
    let device_pseudonym =
        pseudonymize_abom_token(org_salt, "grdr.abom.device.v1", "dev", &abom.device_id);
    let serial = format!(
        "urn:uuid:00000000-0000-4000-8000-{}",
        abom.bom_digest.get(..12).unwrap_or("000000000000")
    );
    let components: Vec<Value> = abom
        .components
        .iter()
        .map(|c| {
            let safe_program_id = redact_private_program_id(org_salt, &c.program_id);
            json!({
                "type": "application",
                "bom-ref": safe_program_id,
                "name": c.agent_id,
                "properties": [
                    { "name": "grdr:program_id", "value": safe_program_id },
                    { "name": "grdr:diff_state", "value": format!("{:?}", c.diff_state) },
                    { "name": "grdr:artifact_count", "value": c.artifact_digests.len().to_string() }
                ]
            })
        })
        .collect();
    Ok(json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "component": {
                "type": "device",
                "name": device_pseudonym,
                "bom-ref": format!("device:{device_pseudonym}"),
            }
        },
        "components": components,
        "dependencies": []
    }))
}

pub fn export_ocsf_5020(abom: &AgentBom, org_salt: &[u8]) -> Result<Value, CodedError> {
    validate_export_salt(org_salt)?;
    let device_pseudonym =
        pseudonymize_abom_token(org_salt, "grdr.abom.device.v1", "dev", &abom.device_id);
    let resources: Vec<Value> = abom
        .components
        .iter()
        .map(|c| {
            let safe_program_id = redact_private_program_id(org_salt, &c.program_id);
            json!({
                "uid": safe_program_id,
                "name": c.agent_id,
                "type": "Agent",
                "data": {
                    "diff_state": format!("{:?}", c.diff_state),
                    "drift_count": c.drift_kinds.len(),
                    "matched": c.diff_state == DiffState::DeclaredAndRunning
                        || c.diff_state == DiffState::DeclaredAndInstalled,
                }
            })
        })
        .collect();
    Ok(json!({
        "class_uid": 5020,
        "category_uid": 5,
        "activity_id": 2,
        "device": { "uid": device_pseudonym },
        "resources": resources,
        "metadata": {
            "version": "1.3.0",
            "product": { "name": "grdr", "uid": abom.bom_digest }
        }
    }))
}

fn validate_export_salt(org_salt: &[u8]) -> Result<(), CodedError> {
    if org_salt.len() < MIN_EXPORT_SALT_BYTES {
        return Err(abom_err(format!(
            "ABOM export org_salt must be at least {MIN_EXPORT_SALT_BYTES} bytes, got {}",
            org_salt.len()
        )));
    }
    Ok(())
}

fn pseudonymize_abom_token(org_salt: &[u8], domain: &str, prefix: &str, raw: &str) -> String {
    let mac = domain_hmac_sha256(org_salt, domain, raw.as_bytes());
    let hex = encode_lower_hex(&mac);
    format!("{prefix}_{}", hex.get(..16).unwrap_or(hex.as_str()))
}

fn redact_private_program_id(org_salt: &[u8], program_id: &str) -> String {
    if program_id.starts_with("sig:") || program_id.starts_with("pkg:") {
        return program_id.to_owned();
    }
    if program_id.starts_with("src:hmac_") || program_id.starts_with("img:hmac_") {
        return program_id.to_owned();
    }
    pseudonymize_abom_token(org_salt, "grdr.abom.program.v1", "prog", program_id)
}

fn abom_err(msg: impl Into<String>) -> CodedError {
    CodedError::new(
        "GRDR-AGENTS-0005",
        msg.into(),
        "Provide a valid grdr.agent/v1alpha1 TOML declaration.",
    )
}
