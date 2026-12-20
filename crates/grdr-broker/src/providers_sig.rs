// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! DSSE/Ed25519 signature verification for `providers.d/` manifests (`docs/design/07`, `docs/design/26`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{DSSE_SIGNATURE_DOMAIN, SigningKeypair, dsse_pae, verify_bytes};
use grdr_model::{CodedError, KeyPurpose, TrustedKeyInfo};
use serde::{Deserialize, Serialize};

pub const CODE_BRK_SIGNATURE: &str = "GRDR-BRK-0008";
pub const PROVIDER_MANIFEST_PAYLOAD_TYPE: &str = "application/vnd.grdr.provider-manifest+v1alpha1";
pub const MAX_PROVIDER_SIGNATURE_BYTES: u64 = 393_216;
const MAX_PROVIDER_SIGNATURES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderDsseSignature {
    pub keyid: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderDsseEnvelope {
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<ProviderDsseSignature>,
}

fn brk_sig_err(msg: impl Into<String>) -> CodedError {
    CodedError::new(
        CODE_BRK_SIGNATURE,
        msg,
        "Sign each providers.d manifest with a trusted deployment or OEM provider-signing key as a companion .sig DSSE envelope.",
    )
}

/// Sign raw `providers.d/` manifest bytes into a DSSE JSON envelope string.
pub fn sign_provider_manifest_dsse(
    raw_manifest: &[u8],
    signer: &SigningKeypair,
) -> Result<String, CodedError> {
    let pae = dsse_pae(PROVIDER_MANIFEST_PAYLOAD_TYPE, raw_manifest);
    let sig = signer.sign_bytes(DSSE_SIGNATURE_DOMAIN, &pae);
    let envelope = ProviderDsseEnvelope {
        payload_type: PROVIDER_MANIFEST_PAYLOAD_TYPE.to_owned(),
        payload: B64.encode(raw_manifest),
        signatures: vec![ProviderDsseSignature {
            keyid: signer.key_id().to_owned(),
            sig,
        }],
    };
    serde_json::to_string(&envelope).map_err(|err| brk_sig_err(err.to_string()))
}

/// Verify a companion DSSE JSON signature against exact raw manifest bytes and trusted keys
/// carrying `KeyPurpose::ConnectorPlugin`.
pub fn verify_provider_manifest_dsse(
    raw_manifest: &[u8],
    sig_json: &str,
    trusted_keys: &[TrustedKeyInfo],
) -> Result<(), CodedError> {
    if u64::try_from(sig_json.len()).unwrap_or(u64::MAX) > MAX_PROVIDER_SIGNATURE_BYTES {
        return Err(brk_sig_err(
            "provider manifest signature file exceeds size limit",
        ));
    }
    let eligible_keys: Vec<&TrustedKeyInfo> = trusted_keys
        .iter()
        .filter(|key| key.allows(KeyPurpose::ConnectorPlugin))
        .collect();
    if eligible_keys.is_empty() {
        return Err(brk_sig_err(
            "no trusted provider-signing keys pinned for providers.d verification",
        ));
    }
    let envelope: ProviderDsseEnvelope = serde_json::from_str(sig_json)
        .map_err(|_| brk_sig_err("provider manifest DSSE signature envelope is malformed"))?;
    if envelope.payload_type != PROVIDER_MANIFEST_PAYLOAD_TYPE {
        return Err(brk_sig_err(format!(
            "unexpected DSSE payloadType `{}`",
            envelope.payload_type
        )));
    }
    if envelope.signatures.is_empty() || envelope.signatures.len() > MAX_PROVIDER_SIGNATURES {
        return Err(brk_sig_err(
            "provider manifest DSSE signature list is empty or exceeds bound",
        ));
    }
    let decoded = B64
        .decode(envelope.payload.trim())
        .map_err(|_| brk_sig_err("provider manifest DSSE payload is not valid base64"))?;
    if decoded != raw_manifest {
        return Err(brk_sig_err(
            "provider manifest DSSE payload does not match manifest file bytes",
        ));
    }
    let pae = dsse_pae(PROVIDER_MANIFEST_PAYLOAD_TYPE, raw_manifest);
    let verified = envelope.signatures.iter().any(|entry| {
        eligible_keys
            .iter()
            .filter(|key| key.key_id == entry.keyid)
            .any(|key| {
                verify_bytes(&key.public_key_b64, DSSE_SIGNATURE_DOMAIN, &pae, &entry.sig).is_ok()
            })
    });
    if !verified {
        return Err(brk_sig_err(
            "provider manifest signature failed verification against trusted keys",
        ));
    }
    Ok(())
}
