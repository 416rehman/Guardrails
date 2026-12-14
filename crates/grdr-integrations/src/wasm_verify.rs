// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::{SigningKeypair, constant_time_eq, sha256_hex, verify_bytes};
use grdr_egress::is_valid_dns_suffix;
use grdr_model::{KeyPurpose, TrustedKeyInfo};
use serde::{Deserialize, Serialize};

use crate::{IntegrationError, WasmComponentLimits, WasmComponentManifest, WasmGrant};

pub const CONNECTOR_WORLD: &str = "grdr:integration@0.1.0";
const SIGNATURE_DOMAIN: &str = "grdr.connector-component.v1";

/// Detached signature over the declaration and the digest of its exact component binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmComponentSignature {
    pub key_id: String,
    pub signature: String,
}

/// A connector release as received from its publisher.
#[derive(Clone, Copy)]
pub struct WasmComponentArtifact<'a> {
    pub manifest: &'a WasmComponentManifest,
    pub bytes: &'a [u8],
    pub signature: &'a WasmComponentSignature,
}

impl WasmComponentSignature {
    pub fn sign(
        manifest: &WasmComponentManifest,
        signer: &SigningKeypair,
    ) -> Result<Self, IntegrationError> {
        Ok(Self {
            key_id: signer.key_id().to_owned(),
            signature: signer.sign_bytes(SIGNATURE_DOMAIN, &manifest_bytes(manifest)?),
        })
    }
}

impl WasmComponentArtifact<'_> {
    pub(crate) fn verify(
        &self,
        limits: &WasmComponentLimits,
        trusted_keys: &[TrustedKeyInfo],
    ) -> Result<(), IntegrationError> {
        let manifest = self.manifest;
        if manifest.world != CONNECTOR_WORLD
            || self.bytes.len() > limits.max_component_bytes
            || (manifest.grants.contains(&WasmGrant::Egress) && manifest.allowed_hosts.is_empty())
            || manifest
                .allowed_hosts
                .iter()
                .any(|host| !is_valid_dns_suffix(host))
            || manifest.allowed_secret_refs.iter().any(|sref| {
                sref.trim().is_empty()
                    || sref
                        .bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            })
        {
            return Err(IntegrationError::InvalidComponent);
        }

        let mut keys = trusted_keys.iter().filter(|key| {
            key.key_id == self.signature.key_id && key.allows(KeyPurpose::ConnectorPlugin)
        });
        let key = keys.next().ok_or(IntegrationError::UntrustedComponent)?;
        if keys.next().is_some() {
            return Err(IntegrationError::UntrustedComponent);
        }
        verify_bytes(
            &key.public_key_b64,
            SIGNATURE_DOMAIN,
            &manifest_bytes(manifest)?,
            &self.signature.signature,
        )
        .map_err(|_| IntegrationError::UntrustedComponent)?;
        if !constant_time_eq(
            sha256_hex(self.bytes).as_bytes(),
            manifest.wasm_sha256.as_bytes(),
        ) {
            return Err(IntegrationError::UntrustedComponent);
        }
        Ok(())
    }
}

fn manifest_bytes(manifest: &WasmComponentManifest) -> Result<Vec<u8>, IntegrationError> {
    serde_json::to_vec(manifest).map_err(|_| IntegrationError::InvalidComponent)
}
