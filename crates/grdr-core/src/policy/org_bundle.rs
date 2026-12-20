// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! A signed, portable copy of an organisation's policy: the repository layout of design 23
//! section 7 plus a manifest of file hashes and one organisation signature over it (design 12
//! section 10). Export and verification are pure: the caller reads and writes the files.

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::{SigningKeypair, domain_sha256_hex, sha256_hex, verify_bytes};
use grdr_model::{KeyPurpose, PolicyPack, TrustedKeyInfo, pack_revision_digest};
use grdr_schema::limits::{LimitsError, embedded_limits};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::org_bundle_docs::{is_content_path, parse_content, render_content};

pub const REPO_SCHEMA_VERSION: &str = "v1";
pub const PATH_REPO_CONFIG: &str = "grdr.toml";
pub const PATH_LAYER_SETTINGS: &str = "layers/organisation.settings.toml";
pub const PATH_MANIFEST: &str = ".grdr/bundle-manifest.json";
pub const PATH_SIGNATURE: &str = ".grdr/bundle-signature.json";

const MANIFEST_SCHEMA: &str = "grdr.org-policy-bundle.v1";
const SIGNATURE_DOMAIN: &str = "grdr.org-policy-bundle.signature.v1";
const EFFECTIVE_HASH_DOMAIN: &str = "grdr.policy.effective-hash.v1";
const BYTES_PER_MIB: u64 = 1_048_576;

/// A policy repository in memory: repository-relative path to file content.
pub type PolicyTree = BTreeMap<String, Vec<u8>>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OrgBundleError {
    #[error("GRDR-POLBUNDLE-0001: `{path}` is not a valid policy bundle file: {detail}")]
    Malformed { path: String, detail: String },
    #[error("GRDR-POLBUNDLE-0002: `{path}` fails the bundle integrity check: {detail}")]
    Integrity { path: String, detail: String },
    #[error("GRDR-POLBUNDLE-0003: no trusted organisation key verifies this bundle: {detail}")]
    UntrustedSigner { detail: String },
    #[error("GRDR-POLBUNDLE-0004: the bundle exceeds its limit: {detail}")]
    TooLarge { detail: String },
    #[error("GRDR-POLBUNDLE-0005: `{path}` cannot be written to a policy bundle: {detail}")]
    Unrepresentable { path: String, detail: String },
    #[error("GRDR-POLBUNDLE-0006: bundle limits unavailable: {source}")]
    LimitsUnavailable { source: LimitsError },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub schema: String,
    pub organisation_id: String,
    pub revision: u64,
    pub effective_hash: String,
    pub files: Vec<ManifestFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSignature {
    pub key_id: String,
    pub public_key_b64: String,
    pub signature_b64: String,
}

pub struct OrgBundleSource<'a> {
    pub organisation_id: &'a str,
    pub revision: u64,
    pub packs: &'a [PolicyPack],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOrgBundle {
    pub manifest: BundleManifest,
    pub signer_key_id: String,
    pub packs: Vec<PolicyPack>,
}

/// Hash of what a set of packs enforces. It covers each pack's canonical content and nothing a
/// server adds (signatures, hit counters), and it ignores the order of the packs, so two servers
/// holding the same policy report the same hash.
pub fn effective_policy_hash(packs: &[PolicyPack]) -> Result<String, OrgBundleError> {
    let mut digests = BTreeMap::new();
    for pack in packs {
        let digest = pack_revision_digest(pack).map_err(|e| OrgBundleError::Unrepresentable {
            path: pack.id.clone(),
            detail: e.to_string(),
        })?;
        if digests.insert(pack.id.as_str(), digest).is_some() {
            return Err(OrgBundleError::Unrepresentable {
                path: pack.id.clone(),
                detail: "duplicate pack id".into(),
            });
        }
    }
    let encoded = serde_json::to_vec(&digests).map_err(|e| OrgBundleError::Unrepresentable {
        path: "effective hash".into(),
        detail: e.to_string(),
    })?;
    Ok(domain_sha256_hex(EFFECTIVE_HASH_DOMAIN, &encoded))
}

/// Writes the policy repository for `source` with its manifest, signed by `signer`.
pub fn export_org_bundle(
    source: &OrgBundleSource<'_>,
    signer: &SigningKeypair,
) -> Result<PolicyTree, OrgBundleError> {
    let mut files = render_content(source.organisation_id, source.revision, source.packs)?;
    let manifest = BundleManifest {
        schema: MANIFEST_SCHEMA.into(),
        organisation_id: source.organisation_id.to_owned(),
        revision: source.revision,
        effective_hash: effective_policy_hash(source.packs)?,
        files: files
            .iter()
            .map(|(path, bytes)| ManifestFile {
                path: path.clone(),
                sha256: sha256_hex(bytes),
            })
            .collect(),
    };
    let manifest_bytes = to_json(PATH_MANIFEST, &manifest)?;
    let signature = BundleSignature {
        key_id: signer.key_id().to_owned(),
        public_key_b64: signer.public_key_b64(),
        signature_b64: signer.sign_bytes(SIGNATURE_DOMAIN, &manifest_bytes),
    };
    files.insert(PATH_SIGNATURE.into(), to_json(PATH_SIGNATURE, &signature)?);
    files.insert(PATH_MANIFEST.into(), manifest_bytes);
    check_bounds(&files)?;
    Ok(files)
}

/// Checks a policy repository against the organisation keys the caller trusts and returns the
/// packs it carries. Nothing in the files themselves is trusted until the signature verifies.
pub fn verify_org_bundle(
    files: &PolicyTree,
    trusted: &[TrustedKeyInfo],
) -> Result<VerifiedOrgBundle, OrgBundleError> {
    check_bounds(files)?;
    let signature: BundleSignature = from_json(PATH_SIGNATURE, files)?;
    let manifest_bytes = files
        .get(PATH_MANIFEST)
        .ok_or_else(|| OrgBundleError::Malformed {
            path: PATH_MANIFEST.into(),
            detail: "is missing".into(),
        })?;
    verify_signature(&signature, manifest_bytes, trusted)?;
    let manifest: BundleManifest = from_json(PATH_MANIFEST, files)?;
    if manifest.schema != MANIFEST_SCHEMA {
        return Err(OrgBundleError::Malformed {
            path: PATH_MANIFEST.into(),
            detail: format!("unsupported schema `{}`", manifest.schema),
        });
    }
    check_files_match_manifest(files, &manifest)?;
    let (config, packs) = parse_content(files)?;
    if config.organisation_id != manifest.organisation_id || config.revision != manifest.revision {
        return Err(OrgBundleError::Integrity {
            path: PATH_REPO_CONFIG.into(),
            detail: "names a different organisation or revision than the manifest".into(),
        });
    }
    if effective_policy_hash(&packs)? != manifest.effective_hash {
        return Err(OrgBundleError::Integrity {
            path: PATH_MANIFEST.into(),
            detail: "the packs do not produce the effective hash the manifest names".into(),
        });
    }
    Ok(VerifiedOrgBundle {
        manifest,
        signer_key_id: signature.key_id,
        packs,
    })
}

/// The key a bundle names as its signer, for an administrator to pin after checking it out of band.
pub fn bundle_signer(files: &PolicyTree) -> Result<TrustedKeyInfo, OrgBundleError> {
    let signature: BundleSignature = from_json(PATH_SIGNATURE, files)?;
    Ok(TrustedKeyInfo::new(
        signature.key_id,
        signature.public_key_b64,
        &[KeyPurpose::PolicyBundle],
    ))
}

fn verify_signature(
    signature: &BundleSignature,
    manifest_bytes: &[u8],
    trusted: &[TrustedKeyInfo],
) -> Result<(), OrgBundleError> {
    let key = trusted
        .iter()
        .find(|k| k.key_id == signature.key_id && k.allows(KeyPurpose::PolicyBundle))
        .ok_or_else(|| OrgBundleError::UntrustedSigner {
            detail: format!(
                "key `{}` is not a trusted policy-bundle key",
                signature.key_id
            ),
        })?;
    if signature.public_key_b64 != key.public_key_b64 {
        return Err(OrgBundleError::UntrustedSigner {
            detail: format!(
                "signature metadata public key does not match pinned key `{}`",
                key.key_id
            ),
        });
    }
    verify_bytes(
        &key.public_key_b64,
        SIGNATURE_DOMAIN,
        manifest_bytes,
        &signature.signature_b64,
    )
    .map_err(|_| OrgBundleError::UntrustedSigner {
        detail: format!("the signature of key `{}` does not verify", key.key_id),
    })
}

fn check_files_match_manifest(
    files: &PolicyTree,
    manifest: &BundleManifest,
) -> Result<(), OrgBundleError> {
    let mut listed = BTreeSet::new();
    for entry in &manifest.files {
        if !is_content_path(&entry.path) || !listed.insert(entry.path.as_str()) {
            return Err(OrgBundleError::Malformed {
                path: PATH_MANIFEST.into(),
                detail: format!("`{}` is not a unique policy file", entry.path),
            });
        }
        let bytes = files
            .get(&entry.path)
            .ok_or_else(|| OrgBundleError::Integrity {
                path: entry.path.clone(),
                detail: "is listed in the manifest but missing".into(),
            })?;
        if sha256_hex(bytes) != entry.sha256 {
            return Err(OrgBundleError::Integrity {
                path: entry.path.clone(),
                detail: "does not match the hash in the manifest".into(),
            });
        }
    }
    let extra = files.keys().find(|path| {
        *path != PATH_MANIFEST && *path != PATH_SIGNATURE && !listed.contains(path.as_str())
    });
    match extra {
        Some(path) => Err(OrgBundleError::Integrity {
            path: path.clone(),
            detail: "is not listed in the manifest".into(),
        }),
        None => Ok(()),
    }
}

fn check_bounds(files: &PolicyTree) -> Result<(), OrgBundleError> {
    let limits =
        embedded_limits().map_err(|source| OrgBundleError::LimitsUnavailable { source })?;
    if files.len() > limits.airgap.max_pack_files {
        return Err(OrgBundleError::TooLarge {
            detail: format!(
                "{} files, at most {} are allowed",
                files.len(),
                limits.airgap.max_pack_files
            ),
        });
    }
    let total: u64 = files
        .values()
        .map(|bytes| u64::try_from(bytes.len()).unwrap_or(u64::MAX))
        .fold(0, u64::saturating_add);
    let max_bytes = u64::from(limits.packs.max_pack_bundle_mb).saturating_mul(BYTES_PER_MIB);
    if total > max_bytes {
        return Err(OrgBundleError::TooLarge {
            detail: format!("{total} bytes, at most {max_bytes} are allowed"),
        });
    }
    Ok(())
}

fn to_json<T: Serialize>(path: &str, value: &T) -> Result<Vec<u8>, OrgBundleError> {
    serde_json::to_vec_pretty(value).map_err(|e| OrgBundleError::Unrepresentable {
        path: path.to_owned(),
        detail: e.to_string(),
    })
}

fn from_json<T: DeserializeOwned>(path: &str, files: &PolicyTree) -> Result<T, OrgBundleError> {
    let bytes = files.get(path).ok_or_else(|| OrgBundleError::Malformed {
        path: path.to_owned(),
        detail: "is missing".into(),
    })?;
    serde_json::from_slice(bytes).map_err(|e| OrgBundleError::Malformed {
        path: path.to_owned(),
        detail: e.to_string(),
    })
}
