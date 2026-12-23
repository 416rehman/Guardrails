// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Signed vendor host agent declarations (`#386`) and Ed25519 verification.

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::{SigningKeypair, public_key_id_b64, verify_bytes};
use grdr_discover::abom::AgentDeclaration;
use grdr_discover::abom_decl::AgentDeclarationToml;
use grdr_discover::catalogue_parse::validate_slug_id;
use grdr_model::validate_safe_rel_path;
use grdr_schema::limits::KitLimits;
use serde::{Deserialize, Serialize};

use crate::error::{CODE_DECLARATION_INVALID, CODE_INVALID_ARGUMENT, KitError};

/// Domain separation string used when verifying signed vendor host agent declarations (`#386`).
pub const AGENT_DECLARATION_SIGNING_DOMAIN: &str = "grdr.kit.agent_declaration.v1";

const DECLARATION_SCHEMA_TAG: &str = "grdr.agent/v1alpha1";

/// Ed25519-signed vendor host [`AgentDeclaration`] (`#386`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAgentDeclaration {
    /// Canonical inventory declaration identifying expected program identity, signer, hosts, and artifacts.
    pub declaration: AgentDeclaration,
    /// Optional safe relative paths (`$WORKSPACE/`, `$APPDATA/`, or home-relative) probed read-only on disk.
    #[serde(default)]
    pub probe_paths: Vec<String>,
    /// Base64-encoded 32-byte Ed25519 public verifying key.
    pub public_key_b64: String,
    /// Base64-encoded 64-byte Ed25519 signature over the canonical declaration payload.
    pub signature_b64: String,
}

#[derive(Serialize)]
struct CanonicalDeclarationPayload<'a> {
    schema: &'static str,
    agent_id: &'a str,
    expected_program_id: Option<&'a str>,
    expected_signer: Option<&'a str>,
    allowed_hosts: &'a BTreeSet<String>,
    approved_artifacts: &'a BTreeMap<String, String>,
    probe_paths: &'a [String],
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedDeclaration {
    pub(crate) declaration: AgentDeclaration,
    pub(crate) probe_paths: Vec<String>,
}

impl SignedAgentDeclaration {
    /// Signs a vendor [`AgentDeclaration`] with the provided [`SigningKeypair`].
    pub fn sign(
        declaration: AgentDeclaration,
        probe_paths: Vec<String>,
        keypair: &SigningKeypair,
    ) -> Result<Self, KitError> {
        validate_slug_id(&declaration.agent_id, CODE_INVALID_ARGUMENT).map_err(|err| {
            KitError::InvalidArgument {
                detail: err.message,
            }
        })?;
        for rel in &probe_paths {
            validate_safe_rel_path(rel, true, true, false).map_err(|msg| {
                KitError::InvalidArgument {
                    detail: format!("unsafe declaration probe_path: {msg}"),
                }
            })?;
        }
        let canonical = canonical_declaration_bytes(&declaration, &probe_paths)?;
        let signature_b64 = keypair.sign_bytes(AGENT_DECLARATION_SIGNING_DOMAIN, &canonical);
        Ok(Self {
            declaration,
            probe_paths,
            public_key_b64: keypair.public_key_b64(),
            signature_b64,
        })
    }

    /// Converts and signs a `#386` [`AgentDeclarationToml`] manifest with `keypair`.
    pub fn sign_toml(
        manifest: &AgentDeclarationToml,
        probe_paths: Vec<String>,
        keypair: &SigningKeypair,
    ) -> Result<Self, KitError> {
        Self::sign(manifest.to_agent_declaration(), probe_paths, keypair)
    }

    /// Parses JSON bytes enforcing `max_bytes` before deserialization.
    pub fn from_json_slice(bytes: &[u8], max_bytes: usize) -> Result<Self, KitError> {
        if bytes.len() > max_bytes {
            return Err(KitError::DeclarationInvalid {
                detail: format!(
                    "declaration JSON {} bytes exceeds max_declaration_bytes {max_bytes}",
                    bytes.len()
                ),
            });
        }
        serde_json::from_slice(bytes).map_err(|err| KitError::DeclarationInvalid {
            detail: format!("invalid declaration JSON: {err}"),
        })
    }
}

pub(crate) fn verify_signed_declaration(
    signed: &SignedAgentDeclaration,
    limits: &KitLimits,
    trusted_key_ids: &BTreeSet<String>,
) -> Result<VerifiedDeclaration, KitError> {
    validate_slug_id(&signed.declaration.agent_id, CODE_DECLARATION_INVALID).map_err(|err| {
        KitError::DeclarationInvalid {
            detail: err.message,
        }
    })?;
    for rel in &signed.probe_paths {
        validate_safe_rel_path(rel, true, true, false).map_err(|msg| {
            KitError::DeclarationInvalid {
                detail: format!("unsafe declaration probe_path: {msg}"),
            }
        })?;
    }
    let canonical = canonical_declaration_bytes(&signed.declaration, &signed.probe_paths)?;
    if canonical.len() > limits.max_declaration_bytes {
        return Err(KitError::DeclarationInvalid {
            detail: format!(
                "declaration payload {} bytes exceeds max_declaration_bytes {}",
                canonical.len(),
                limits.max_declaration_bytes
            ),
        });
    }
    if signed.public_key_b64.is_empty() || signed.signature_b64.is_empty() {
        return Err(KitError::DeclarationInvalid {
            detail: "signed vendor agent declaration requires non-empty public key and signature"
                .to_owned(),
        });
    }
    if trusted_key_ids.is_empty() {
        return Err(KitError::DeclarationInvalid {
            detail: "host declarations require a non-empty trusted_declaration_keys".to_owned(),
        });
    }
    let key_id =
        public_key_id_b64(&signed.public_key_b64).map_err(|err| KitError::DeclarationInvalid {
            detail: format!("invalid Ed25519 verifying key: {err}"),
        })?;
    if !trusted_key_ids.contains(&key_id) {
        return Err(KitError::DeclarationInvalid {
            detail: "declaration signing key is not in trusted_declaration_keys".to_owned(),
        });
    }
    verify_bytes(
        &signed.public_key_b64,
        AGENT_DECLARATION_SIGNING_DOMAIN,
        &canonical,
        &signed.signature_b64,
    )
    .map_err(|err| KitError::DeclarationInvalid {
        detail: format!("Ed25519 signature verification failed: {err}"),
    })?;
    Ok(VerifiedDeclaration {
        declaration: signed.declaration.clone(),
        probe_paths: signed.probe_paths.clone(),
    })
}

fn canonical_declaration_bytes(
    decl: &AgentDeclaration,
    probe_paths: &[String],
) -> Result<Vec<u8>, KitError> {
    let payload = CanonicalDeclarationPayload {
        schema: DECLARATION_SCHEMA_TAG,
        agent_id: &decl.agent_id,
        expected_program_id: decl.expected_program_id.as_deref(),
        expected_signer: decl.expected_signer.as_deref(),
        allowed_hosts: &decl.allowed_hosts,
        approved_artifacts: &decl.approved_artifacts,
        probe_paths,
    };
    serde_json::to_vec(&payload).map_err(|err| KitError::DeclarationInvalid {
        detail: format!("failed serializing canonical declaration payload: {err}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_crypto::SigningKeypair;
    use grdr_schema::limits::load_embedded_limits;

    #[test]
    fn rejects_oversized_unknown_fields_and_whitespace_keys() {
        let limits = load_embedded_limits().expect("embedded limits");
        let kp = SigningKeypair::generate().expect("keygen");
        let decl = AgentDeclaration {
            agent_id: "acme-agent".to_owned(),
            expected_program_id: None,
            expected_signer: None,
            allowed_hosts: BTreeSet::new(),
            approved_artifacts: BTreeMap::new(),
        };
        let signed = SignedAgentDeclaration::sign(decl, Vec::new(), &kp).expect("sign");
        let encoded = serde_json::to_vec(&signed).expect("encode");
        assert!(SignedAgentDeclaration::from_json_slice(&encoded, encoded.len()).is_ok());
        assert!(
            SignedAgentDeclaration::from_json_slice(&encoded, encoded.len().saturating_sub(1))
                .is_err()
        );

        let mut val: serde_json::Value = serde_json::from_slice(&encoded).expect("json");
        val.as_object_mut()
            .expect("object")
            .insert("unexpected".to_owned(), serde_json::json!(true));
        let with_unknown = serde_json::to_vec(&val).expect("encode unknown");
        assert!(SignedAgentDeclaration::from_json_slice(&with_unknown, 4096).is_err());

        let mut padded = signed.clone();
        padded.public_key_b64 = format!(" {} ", padded.public_key_b64);
        let trusted = BTreeSet::from([public_key_id_b64(&signed.public_key_b64).expect("key id")]);
        assert!(verify_signed_declaration(&padded, &limits.kit, &trusted).is_err());
    }
}
