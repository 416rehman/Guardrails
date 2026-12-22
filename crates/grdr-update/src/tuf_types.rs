// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{SigningKeypair, sha256_hex, verify_bytes};
use grdr_model::TrustedKeyInfo;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::UpdateError;

pub const TUF_SIG_DOMAIN: &str = "tuf.metadata.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TufRootKind {
    Project,
    Deployment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TufRole {
    Root,
    Timestamp,
    Snapshot,
    Targets,
    Binaries,
    Content,
    ContentDetection,
    ContentPolicy,
    ContentAdapters,
    ContentDictionary,
    IntelBase,
    IntelRapid,
    Rollout,
    Fleet,
    PostQuantum,
    Mirror,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerClass {
    ProjectBinaries,
    ProjectContent,
    Deployment,
    Organisation,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackKind {
    Binary,
    SchemaPolicy,
    Detection,
    Intel,
    Integration,
    Rollout,
    ZstdDictionary,
    AgentAdapter,
    Catalogue,
    BuildingBlocks,
    Detector,
    Tripwire,
    L0,
    AnalyserVocab,
    Prompt,
    ReviewSettings,
    Model,
    AttributionHops,
    Tile,
    Report,
    AuthenticatorList,
    LayerDocument,
    AgentConfig,
    OrgCatalogue,
    OrgIntel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateFreshness {
    Current,
    Stale,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureAlgorithm {
    Ed25519,
    EcdsaP256Sha256,
    MlDsa65,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YankReason {
    Superseded,
    Defective,
    Compromised,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YankRecord {
    pub pack_id: String,
    pub version: String,
    pub sha256: String,
    pub reason: YankReason,
    pub issued_at: Timestamp,
    pub replacement_version: Option<String>,
    pub replacement_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootKeyRole {
    pub key_ids: Vec<String>,
    pub threshold: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootMetadata {
    pub root_kind: TufRootKind,
    pub version: u64,
    pub expires: Timestamp,
    pub keys: BTreeMap<String, TrustedKeyInfo>,
    pub roles: BTreeMap<TufRole, RootKeyRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistent_snapshot: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotTargetRef {
    pub version: u64,
    pub sha256: String,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampMetadata {
    pub version: u64,
    pub expires: Timestamp,
    pub snapshot: SnapshotTargetRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    pub version: u64,
    pub expires: Timestamp,
    pub meta: BTreeMap<TufRole, SnapshotTargetRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_unix_s: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetDescriptor {
    pub role: TufRole,
    pub pack_kind: PackKind,
    pub signer_class: SignerClass,
    pub version: String,
    pub generation: u64,
    pub sha256: String,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetsMetadata {
    pub role: TufRole,
    pub version: u64,
    pub expires: Timestamp,
    pub targets: BTreeMap<String, TargetDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessStatement {
    pub deployment_id: String,
    pub project_root_version: u64,
    pub project_snapshot_version: u64,
    pub project_snapshot_sha256: String,
    pub imported_at: Timestamp,
    pub issued_at: Timestamp,
    pub expires: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufSignature {
    pub keyid: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMetadata<T> {
    pub signed: T,
    pub signatures: Vec<TufSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessEvaluation {
    pub freshness: UpdateFreshness,
    pub enforcement_active: bool,
    pub install_permitted: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustVerificationResult {
    pub root_kind: TufRootKind,
    pub freshness: UpdateFreshness,
    pub enforcement_active: bool,
    pub timestamp_version: u64,
    pub snapshot_version: u64,
    pub targets_version: u64,
    pub binaries_version: Option<u64>,
}

#[must_use]
pub fn canonical_sha256(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

pub fn canonical_json<T: Serialize>(value: &T) -> Result<Vec<u8>, UpdateError> {
    serde_json::to_vec(value).map_err(|e| {
        UpdateError::MalformedMetadata(format!("canonical JSON serialization failed: {e}"))
    })
}

pub fn sign_metadata<T: Serialize>(
    payload: T,
    signers: &[&SigningKeypair],
) -> Result<SignedMetadata<T>, UpdateError> {
    let raw = canonical_json(&payload)?;
    let mut signatures = Vec::with_capacity(signers.len());
    for signer in signers {
        signatures.push(TufSignature {
            keyid: signer.key_id().to_owned(),
            sig: signer.sign_bytes(TUF_SIG_DOMAIN, &raw),
        });
    }
    Ok(SignedMetadata {
        signed: payload,
        signatures,
    })
}

pub(crate) fn collect_role_keys(
    root: &RootMetadata,
    role: TufRole,
) -> Result<(Vec<TrustedKeyInfo>, u32), UpdateError> {
    let Some(role_def) = root.roles.get(&role) else {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "role {role:?} is not authorized by {:?} root",
            root.root_kind
        )));
    };
    if role_def.threshold == 0 {
        return Err(UpdateError::InvalidSignature(
            "TUF role threshold must be >= 1".into(),
        ));
    }

    let mut seen_kids = BTreeSet::new();
    let mut seen_pks: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut keys = Vec::with_capacity(role_def.key_ids.len());
    for kid in &role_def.key_ids {
        if !seen_kids.insert(kid.as_str()) {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "role {role:?} lists duplicate keyid `{kid}`"
            )));
        }
        let Some(info) = root.keys.get(kid) else {
            continue;
        };
        if info.key_id != *kid {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "role {role:?} keyid `{kid}` mismatches key entry `{}`",
                info.key_id
            )));
        }
        let pk_bytes = decode_ed25519_pubkey(&info.public_key_b64)?;
        if !seen_pks.insert(pk_bytes) {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "role {role:?} registers duplicate public key under keyid `{kid}`"
            )));
        }
        keys.push(info.clone());
    }
    let count = u32::try_from(keys.len()).unwrap_or(u32::MAX);
    if count < role_def.threshold {
        return Err(UpdateError::InvalidSignature(format!(
            "role {role:?} unique keys {count} < threshold {}",
            role_def.threshold
        )));
    }
    Ok((keys, role_def.threshold))
}

pub fn verify_root_self(
    root: &SignedMetadata<RootMetadata>,
    now: Timestamp,
) -> Result<(), UpdateError> {
    if root.signed.version < 1 {
        return Err(UpdateError::MalformedMetadata(
            "root version must be >= 1".into(),
        ));
    }
    if root.signed.expires <= now {
        return Err(UpdateError::MetadataExpired {
            role: format!("{:?}::root", root.signed.root_kind),
            expired_at: root.signed.expires.to_string(),
        });
    }
    verify_role_signatures(&root.signed, TufRole::Root, root)
}

/// Verifies that `meta` carries `role`'s threshold of valid signatures from the keys `root` names.
pub fn verify_role_signatures<T: Serialize>(
    root: &RootMetadata,
    role: TufRole,
    meta: &SignedMetadata<T>,
) -> Result<(), UpdateError> {
    let (_keys, threshold) = collect_role_keys(root, role)?;
    let role_def = root
        .roles
        .get(&role)
        .ok_or_else(|| UpdateError::UnauthorizedRoot(format!("role {role:?} missing")))?;
    let raw = canonical_json(&meta.signed)?;
    let mut verified_kids = BTreeSet::new();
    let mut verified_pubkeys: BTreeSet<[u8; 32]> = BTreeSet::new();
    for entry in &meta.signatures {
        if verified_kids.contains(&entry.keyid)
            || !role_def.key_ids.iter().any(|k| k == &entry.keyid)
        {
            continue;
        }
        let Some(key_info) = root.keys.get(&entry.keyid) else {
            continue;
        };
        let Ok(pk_bytes) = decode_ed25519_pubkey(&key_info.public_key_b64) else {
            continue;
        };
        if verified_pubkeys.contains(&pk_bytes) {
            continue;
        }
        if verify_bytes(&key_info.public_key_b64, TUF_SIG_DOMAIN, &raw, &entry.sig).is_ok() {
            verified_kids.insert(entry.keyid.clone());
            verified_pubkeys.insert(pk_bytes);
        }
    }
    let count = u32::try_from(verified_pubkeys.len()).unwrap_or(u32::MAX);
    if count < threshold {
        return Err(UpdateError::InvalidSignature(format!(
            "role {role:?} verified {count} signatures, required threshold {threshold}"
        )));
    }
    Ok(())
}

pub fn decode_ed25519_pubkey(public_key_b64: &str) -> Result<[u8; 32], UpdateError> {
    if public_key_b64.len() != 44
        || public_key_b64.bytes().any(|b| b.is_ascii_whitespace())
        || !public_key_b64.ends_with('=')
        || public_key_b64.ends_with("==")
    {
        return Err(UpdateError::InvalidSignature(
            "Ed25519 public_key_b64 must be canonical 44-char single-'=' base64 without whitespace"
                .into(),
        ));
    }
    let raw = B64.decode(public_key_b64).map_err(|e| {
        UpdateError::InvalidSignature(format!("invalid Ed25519 public_key_b64: {e}"))
    })?;
    raw.try_into().map_err(|_| {
        UpdateError::InvalidSignature("TUF root public key must decode to 32 bytes".into())
    })
}

pub fn decode_base64(raw: &str) -> Result<Vec<u8>, UpdateError> {
    B64.decode(raw.trim())
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid base64 payload: {e}")))
}

#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub(crate) fn check_monotonic(role: &str, found: u64, trusted: u64) -> Result<(), UpdateError> {
    if found < trusted {
        return Err(UpdateError::RollbackDetected {
            role: role.to_owned(),
            found,
            trusted,
        });
    }
    Ok(())
}

pub(crate) fn verify_snapshot_link<T: Serialize>(
    snapshot: &SnapshotMetadata,
    role: TufRole,
    role_version: u64,
    role_payload: &T,
) -> Result<(), UpdateError> {
    let Some(expected) = snapshot.meta.get(&role) else {
        return Err(UpdateError::MixAndMatchDetected(format!(
            "snapshot missing reference for role {role:?}"
        )));
    };
    let bytes = canonical_json(role_payload)?;
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let actual_sha = canonical_sha256(&bytes);
    if expected.version != role_version
        || expected.length != actual_len
        || expected.sha256 != actual_sha
    {
        return Err(UpdateError::MixAndMatchDetected(format!(
            "snapshot reference for {role:?} mismatches payload"
        )));
    }
    Ok(())
}

pub fn enforce_root_separation(
    root_kind: TufRootKind,
    targets_role: TufRole,
    descriptor: &TargetDescriptor,
) -> Result<(), UpdateError> {
    if descriptor.pack_kind == PackKind::Binary
        || descriptor.signer_class == SignerClass::ProjectBinaries
        || descriptor.role == TufRole::Binaries
        || targets_role == TufRole::Binaries
    {
        if root_kind != TufRootKind::Project
            || descriptor.pack_kind != PackKind::Binary
            || descriptor.signer_class != SignerClass::ProjectBinaries
            || descriptor.role != TufRole::Binaries
            || targets_role != TufRole::Binaries
        {
            return Err(UpdateError::UnauthorizedRoot(
                "binaries may only be authorized by project root binaries role".into(),
            ));
        }
        return Ok(());
    }

    match root_kind {
        TufRootKind::Project => {
            let is_project_content_kind = matches!(
                descriptor.pack_kind,
                PackKind::SchemaPolicy
                    | PackKind::Detection
                    | PackKind::Intel
                    | PackKind::Integration
                    | PackKind::Rollout
                    | PackKind::ZstdDictionary
                    | PackKind::AgentAdapter
                    | PackKind::Catalogue
                    | PackKind::BuildingBlocks
                    | PackKind::Detector
                    | PackKind::Tripwire
                    | PackKind::L0
                    | PackKind::AnalyserVocab
                    | PackKind::Prompt
                    | PackKind::ReviewSettings
                    | PackKind::Model
                    | PackKind::AttributionHops
                    | PackKind::Tile
                    | PackKind::Report
                    | PackKind::AuthenticatorList
            );
            let is_project_content_role = matches!(
                descriptor.role,
                TufRole::Content
                    | TufRole::ContentDetection
                    | TufRole::ContentPolicy
                    | TufRole::ContentAdapters
                    | TufRole::ContentDictionary
                    | TufRole::IntelBase
                    | TufRole::IntelRapid
                    | TufRole::Rollout
                    | TufRole::Targets
            );
            if descriptor.signer_class != SignerClass::ProjectContent
                || !is_project_content_kind
                || !is_project_content_role
            {
                return Err(UpdateError::UnauthorizedRoot(
                    "project root requires ProjectContent content roles and pack kinds".into(),
                ));
            }
        }
        TufRootKind::Deployment => {
            let is_deployment_role = matches!(descriptor.role, TufRole::Targets | TufRole::Fleet);
            let is_deployment_signer = matches!(
                descriptor.signer_class,
                SignerClass::Deployment | SignerClass::Organisation
            );
            if !is_deployment_signer
                || !is_deployment_role
                || !matches!(
                    descriptor.pack_kind,
                    PackKind::LayerDocument
                        | PackKind::AgentConfig
                        | PackKind::OrgCatalogue
                        | PackKind::OrgIntel
                )
            {
                return Err(UpdateError::UnauthorizedRoot(
                    "deployment root requires Deployment Targets/Fleet role and policy/config packs"
                        .into(),
                ));
            }
        }
    }
    Ok(())
}

/// Validates a `deployment_id` against the shared RFC 9421 token rules and length bound.
pub fn validate_deployment_id(deployment_id: &str) -> Result<(), UpdateError> {
    if !grdr_model::enrolment::is_valid_deployment_id(deployment_id) {
        return Err(UpdateError::MalformedMetadata(
            "deployment_id must be a bounded printable ASCII identifier without spaces, quotes, or backslashes"
                .into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "tuf_types_tests.rs"]
mod tests;
