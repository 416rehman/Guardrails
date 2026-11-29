// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Root ceremonies run in phases so no machine holds more than its own key: each custodian
//! contributes a public key from its own environment, anyone drafts the root from the
//! contributions, each custodian signs the draft locally, and a combine step verifies the
//! threshold and writes an honest transcript.

use std::collections::BTreeMap;

use grdr_crypto::SigningKeypair;
use grdr_model::TrustedKeyInfo;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::ceremony::{CeremonyParticipant, RootCeremonyBundle, build_transcript};
use crate::tuf_types::{
    RootKeyRole, RootMetadata, SignatureAlgorithm, SignedMetadata, TufRole, TufRootKind,
    TufSignature, canonical_json, canonical_sha256, sign_metadata, verify_role_signatures,
};

pub const ROLE_RELEASE_SIGNER: &str = "release-signer";
pub const ROLE_REBUILDER: &str = "rebuilder";
pub const ROLE_RELEASE_OPS: &str = "release-ops";

const PROJECT_THRESHOLD: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyContribution {
    pub ceremony_id: String,
    pub root_kind: TufRootKind,
    pub role: String,
    pub environment: String,
    pub key_id: String,
    pub public_key_b64: String,
    pub algorithm: SignatureAlgorithm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootDraft {
    pub ceremony_id: String,
    pub root: RootMetadata,
    pub contributions: Vec<CeremonyContribution>,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftSignature {
    pub ceremony_id: String,
    pub root_sha256: String,
    pub signature: TufSignature,
}

impl RootDraft {
    pub fn root_sha256(&self) -> Result<String, UpdateError> {
        Ok(canonical_sha256(&canonical_json(&self.root)?))
    }
}

pub fn contribute(
    ceremony_id: &str,
    root_kind: TufRootKind,
    role: &str,
    environment: &str,
    keypair: &SigningKeypair,
) -> Result<CeremonyContribution, UpdateError> {
    for (label, value) in [
        ("ceremony_id", ceremony_id),
        ("role", role),
        ("environment", environment),
    ] {
        if value.trim().is_empty() {
            return Err(UpdateError::MalformedMetadata(format!(
                "ceremony contribution `{label}` cannot be empty"
            )));
        }
    }
    Ok(CeremonyContribution {
        ceremony_id: ceremony_id.to_owned(),
        root_kind,
        role: role.to_owned(),
        environment: environment.to_owned(),
        key_id: keypair.key_id().to_owned(),
        public_key_b64: keypair.public_key_b64(),
        algorithm: SignatureAlgorithm::Ed25519,
    })
}

pub fn draft_project_root(
    ceremony_id: &str,
    contributions: &[CeremonyContribution],
    expires: Timestamp,
    now: Timestamp,
) -> Result<RootDraft, UpdateError> {
    check_draft_inputs(
        ceremony_id,
        TufRootKind::Project,
        contributions,
        expires,
        now,
    )?;
    let release_signer = single_contribution(contributions, ROLE_RELEASE_SIGNER)?;
    let rebuilder = single_contribution(contributions, ROLE_REBUILDER)?;
    let release_ops = single_contribution(contributions, ROLE_RELEASE_OPS)?;
    if release_signer.environment == rebuilder.environment {
        return Err(UpdateError::UnauthorizedRoot(
            "release-signer and rebuilder must contribute from different environments".into(),
        ));
    }
    let signer_ids = [release_signer, rebuilder].map(|c| c.key_id.clone());
    let ops_ids = [release_ops.key_id.clone()];

    let mut roles = BTreeMap::new();
    for role in [TufRole::Root, TufRole::Binaries, TufRole::Content] {
        roles.insert(
            role,
            RootKeyRole {
                key_ids: signer_ids.to_vec(),
                threshold: PROJECT_THRESHOLD,
            },
        );
    }
    for role in [
        TufRole::Timestamp,
        TufRole::Snapshot,
        TufRole::Targets,
        TufRole::Rollout,
        TufRole::Mirror,
    ] {
        roles.insert(
            role,
            RootKeyRole {
                key_ids: ops_ids.to_vec(),
                threshold: 1,
            },
        );
    }
    finish_draft(
        ceremony_id,
        TufRootKind::Project,
        contributions,
        roles,
        expires,
        now,
    )
}

pub fn draft_deployment_root(
    ceremony_id: &str,
    contributions: &[CeremonyContribution],
    threshold: u32,
    expires: Timestamp,
    now: Timestamp,
) -> Result<RootDraft, UpdateError> {
    check_draft_inputs(
        ceremony_id,
        TufRootKind::Deployment,
        contributions,
        expires,
        now,
    )?;
    let custodians = u32::try_from(contributions.len()).unwrap_or(0);
    if threshold == 0 || threshold > custodians {
        return Err(UpdateError::InvalidSignature(
            "deployment ceremony threshold must satisfy 1 <= threshold <= custodian count".into(),
        ));
    }
    let key_ids: Vec<String> = contributions.iter().map(|c| c.key_id.clone()).collect();
    let mut roles = BTreeMap::new();
    for role in [
        TufRole::Root,
        TufRole::Targets,
        TufRole::Fleet,
        TufRole::Timestamp,
        TufRole::Snapshot,
    ] {
        roles.insert(
            role,
            RootKeyRole {
                key_ids: key_ids.clone(),
                threshold,
            },
        );
    }
    finish_draft(
        ceremony_id,
        TufRootKind::Deployment,
        contributions,
        roles,
        expires,
        now,
    )
}

pub fn sign_draft(
    draft: &RootDraft,
    keypair: &SigningKeypair,
) -> Result<DraftSignature, UpdateError> {
    let listed = draft
        .contributions
        .iter()
        .any(|c| c.key_id == keypair.key_id() && c.public_key_b64 == keypair.public_key_b64());
    if !listed {
        return Err(UpdateError::UnauthorizedRoot(
            "signing key is not a contributor of this draft root".into(),
        ));
    }
    let mut signed = sign_metadata(draft.root.clone(), &[keypair])?;
    let signature = signed
        .signatures
        .pop()
        .ok_or_else(|| UpdateError::InvalidSignature("signing produced no signature".into()))?;
    Ok(DraftSignature {
        ceremony_id: draft.ceremony_id.clone(),
        root_sha256: draft.root_sha256()?,
        signature,
    })
}

pub fn combine_draft(
    draft: &RootDraft,
    signatures: &[DraftSignature],
    now: Timestamp,
) -> Result<RootCeremonyBundle, UpdateError> {
    let root_sha256 = draft.root_sha256()?;
    let mut collected: BTreeMap<String, TufSignature> = BTreeMap::new();
    for entry in signatures {
        if entry.ceremony_id != draft.ceremony_id || entry.root_sha256 != root_sha256 {
            return Err(UpdateError::MixAndMatchDetected(
                "draft signature belongs to a different ceremony or root draft".into(),
            ));
        }
        if !draft
            .contributions
            .iter()
            .any(|c| c.key_id == entry.signature.keyid)
        {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "signature from non-contributor key `{}`",
                entry.signature.keyid
            )));
        }
        collected.insert(entry.signature.keyid.clone(), entry.signature.clone());
    }
    let signed_root = SignedMetadata {
        signed: draft.root.clone(),
        signatures: collected.into_values().collect(),
    };
    verify_role_signatures(&draft.root, TufRole::Root, &signed_root)?;

    let participants = draft
        .contributions
        .iter()
        .map(|c| CeremonyParticipant {
            participant_id: format!("{}@{}", c.role, c.environment),
            role: c.role.clone(),
            environment: c.environment.clone(),
            key_id: c.key_id.clone(),
            public_key_b64: c.public_key_b64.clone(),
            algorithm: c.algorithm,
            signed_root: signed_root.signatures.iter().any(|s| s.keyid == c.key_id),
        })
        .collect();
    let transcript = build_transcript(&draft.ceremony_id, now, participants, &signed_root)?;
    Ok(RootCeremonyBundle {
        signed_root,
        transcript,
    })
}

fn check_draft_inputs(
    ceremony_id: &str,
    root_kind: TufRootKind,
    contributions: &[CeremonyContribution],
    expires: Timestamp,
    now: Timestamp,
) -> Result<(), UpdateError> {
    if ceremony_id.trim().is_empty() {
        return Err(UpdateError::MalformedMetadata(
            "ceremony_id cannot be empty".into(),
        ));
    }
    if expires <= now {
        return Err(UpdateError::MetadataExpired {
            role: "root".into(),
            expired_at: expires.to_string(),
        });
    }
    let mut seen_keys = std::collections::BTreeSet::new();
    for c in contributions {
        if c.ceremony_id != ceremony_id || c.root_kind != root_kind {
            return Err(UpdateError::MixAndMatchDetected(
                "contribution belongs to a different ceremony or root kind".into(),
            ));
        }
        if !seen_keys.insert(c.public_key_b64.as_str()) {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "duplicate ceremony key `{}`",
                c.key_id
            )));
        }
    }
    Ok(())
}

fn single_contribution<'a>(
    contributions: &'a [CeremonyContribution],
    role: &str,
) -> Result<&'a CeremonyContribution, UpdateError> {
    let mut matches = contributions.iter().filter(|c| c.role == role);
    match (matches.next(), matches.next()) {
        (Some(only), None) => Ok(only),
        _ => Err(UpdateError::UnauthorizedRoot(format!(
            "project ceremony needs exactly one `{role}` contribution"
        ))),
    }
}

fn finish_draft(
    ceremony_id: &str,
    root_kind: TufRootKind,
    contributions: &[CeremonyContribution],
    roles: BTreeMap<TufRole, RootKeyRole>,
    expires: Timestamp,
    now: Timestamp,
) -> Result<RootDraft, UpdateError> {
    let keys = contributions
        .iter()
        .map(|c| {
            (
                c.key_id.clone(),
                TrustedKeyInfo {
                    key_id: c.key_id.clone(),
                    public_key_b64: c.public_key_b64.clone(),
                },
            )
        })
        .collect();
    Ok(RootDraft {
        ceremony_id: ceremony_id.to_owned(),
        root: RootMetadata {
            root_kind,
            version: 1,
            expires,
            keys,
            roles,
        },
        contributions: contributions.to_vec(),
        created_at: now,
    })
}
