// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap tar verification, OCI index validation, delta/split validation, and atomic extraction.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use grdr_update::{
    AirgapArtifact, AirgapArtifactDigest, AirgapBundleEntry, AirgapBundleManifest, AirgapTufChain,
    AirgapVerificationOutcome, DsseEnvelope, RolloutHaltEntry, RootMetadata, SignedMetadata,
    SnapshotMetadata, TargetsMetadata, TimestampMetadata, UpdateError, YankRecord,
    airgap_manifest_payload_type, canonical_sha256,
};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_policy::{
    BundleTransferKind, ExtendedBundleDescriptor, PATH_BUNDLE_EXTENDED,
};
use crate::airgap::airgap_state::parse_bundle_semver;
use crate::airgap_bundle::{
    OCI_LAYOUT_BYTES, PATH_INDEX_JSON, PATH_MANIFEST_DSSE, PATH_MANIFEST_JSON, PATH_NOTICES,
    PATH_OCI_LAYOUT, PATH_PROJECT_ROOT, PATH_TERMS, PATH_TUF_SNAPSHOT, PATH_TUF_TARGETS,
    PATH_TUF_TIMESTAMP,
};
use crate::airgap_limits::airgap_limits;
use crate::airgap_oci::{blob_path, verify_blob_content_addresses, verify_index_descriptors};
use crate::airgap_stream::{
    BundleSource, ExtractSink, digest_payload, for_each_member, read_small_member, replay_members,
};
use crate::fs_safe::{path_exists_nofollow, read_bounded_regular};

const STATE_YANKS_FILE: &str = "yanks.json";
/// Members the verifier reads back as bytes; every other member is only hashed.
const RETAINED_PATHS: [&str; 2] = [PATH_OCI_LAYOUT, PATH_BUNDLE_EXTENDED];

pub struct ParsedTarBundle {
    pub source: BundleSource,
    pub embedded_root: Option<SignedMetadata<RootMetadata>>,
    pub tuf_timestamp: Option<SignedMetadata<TimestampMetadata>>,
    pub tuf_snapshot: Option<SignedMetadata<SnapshotMetadata>>,
    pub tuf_targets: Option<SignedMetadata<TargetsMetadata>>,
    pub envelope: DsseEnvelope,
    pub manifest: AirgapBundleManifest,
    pub manifest_bytes: Vec<u8>,
    pub manifest_sha256: String,
    pub index_bytes: Vec<u8>,
    /// Digest of every member the signed manifest must cover, OCI blobs included.
    pub artifacts: Vec<AirgapArtifactDigest>,
    /// Bytes of the members named in `RETAINED_PATHS`.
    pub retained: BTreeMap<String, Vec<u8>>,
}

#[derive(Default)]
struct MetaMembers {
    root: Option<Vec<u8>>,
    timestamp: Option<Vec<u8>>,
    snapshot: Option<Vec<u8>>,
    targets: Option<Vec<u8>>,
    dsse: Option<Vec<u8>>,
    manifest: Option<Vec<u8>>,
    index: Option<Vec<u8>>,
}

impl MetaMembers {
    fn slot(&mut self, path: &str) -> Option<&mut Option<Vec<u8>>> {
        match path {
            PATH_PROJECT_ROOT => Some(&mut self.root),
            PATH_TUF_TIMESTAMP => Some(&mut self.timestamp),
            PATH_TUF_SNAPSHOT => Some(&mut self.snapshot),
            PATH_TUF_TARGETS => Some(&mut self.targets),
            PATH_MANIFEST_DSSE => Some(&mut self.dsse),
            PATH_MANIFEST_JSON => Some(&mut self.manifest),
            PATH_INDEX_JSON => Some(&mut self.index),
            _ => None,
        }
    }
}

/// One streaming pass over the bundle: signed metadata is kept, every other member is hashed and
/// forgotten, so memory does not grow with the bundle.
pub fn load_parsed_tar_bundle(bundle_path: &Path) -> Result<ParsedTarBundle, AirgapCliError> {
    let source = BundleSource::resolve(bundle_path)?;
    let meta_cap = airgap_limits()?.max_meta_json_bytes;
    let mut meta = MetaMembers::default();
    let mut retained = BTreeMap::new();
    let mut artifacts = Vec::new();
    for_each_member(&source, |header, payload| {
        if let Some(slot) = meta.slot(&header.path) {
            *slot = Some(read_small_member(&source, &header.path, payload, meta_cap)?);
        } else if RETAINED_PATHS.contains(&header.path.as_str()) {
            let bytes = read_small_member(&source, &header.path, payload, meta_cap)?;
            artifacts.push(AirgapArtifactDigest {
                path: header.path.clone(),
                sha256: canonical_sha256(&bytes),
                length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            });
            retained.insert(header.path.clone(), bytes);
        } else {
            artifacts.push(digest_payload(&source, &header.path, payload)?);
        }
        Ok(())
    })?;

    let raw_dsse = meta.dsse.ok_or_else(|| {
        UpdateError::MalformedMetadata("missing meta/airgap-manifest.dsse.json".into())
    })?;
    let envelope: DsseEnvelope = serde_json::from_slice(&raw_dsse)
        .map_err(|e| UpdateError::MalformedMetadata(e.to_string()))?;
    let raw_manifest = meta.manifest.ok_or_else(|| {
        UpdateError::MalformedMetadata("missing meta/airgap-manifest.json".into())
    })?;
    let manifest: AirgapBundleManifest = serde_json::from_slice(&raw_manifest)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid manifest JSON: {e}")))?;
    let manifest_sha256 = canonical_sha256(&raw_manifest);
    take_manifest_blob(&mut artifacts, &manifest_sha256, &raw_manifest)?;
    verify_blob_content_addresses(&artifacts)?;
    let idx_raw = meta
        .index
        .ok_or_else(|| UpdateError::MalformedMetadata("missing index.json".into()))?;

    Ok(ParsedTarBundle {
        source,
        embedded_root: parse_opt_json(meta.root, "project-root.json")?,
        tuf_timestamp: parse_opt_json(meta.timestamp, "timestamp.json")?,
        tuf_snapshot: parse_opt_json(meta.snapshot, "snapshot.json")?,
        tuf_targets: parse_opt_json(meta.targets, "targets.json")?,
        envelope,
        manifest,
        manifest_bytes: raw_manifest,
        manifest_sha256,
        index_bytes: idx_raw,
        artifacts,
        retained,
    })
}

/// The OCI blob holding the signed manifest itself cannot be one of the manifest's own entries,
/// so it leaves the artifact list once its digest matches.
fn take_manifest_blob(
    artifacts: &mut Vec<AirgapArtifactDigest>,
    manifest_sha256: &str,
    manifest_bytes: &[u8],
) -> Result<(), AirgapCliError> {
    let path = blob_path(manifest_sha256);
    let Some(pos) = artifacts.iter().position(|a| a.path == path) else {
        return Err(UpdateError::ArtifactIntegrity {
            target: path,
            detail: "bundle has no OCI blob for the signed manifest".into(),
        }
        .into());
    };
    let blob = artifacts.remove(pos);
    if blob.sha256 != manifest_sha256
        || blob.length != u64::try_from(manifest_bytes.len()).unwrap_or(u64::MAX)
    {
        return Err(UpdateError::ArtifactIntegrity {
            target: path,
            detail: "OCI blob digest or bytes diverge from manifest".into(),
        }
        .into());
    }
    Ok(())
}

fn parse_opt_json<T: serde::de::DeserializeOwned>(
    raw: Option<Vec<u8>>,
    label: &str,
) -> Result<Option<T>, AirgapCliError> {
    match raw {
        Some(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| UpdateError::MalformedMetadata(format!("invalid {label}: {e}")).into()),
        None => Ok(None),
    }
}

pub fn read_root_metadata_file(
    path: &Path,
) -> Result<SignedMetadata<RootMetadata>, AirgapCliError> {
    let raw = read_bounded_regular(path, airgap_limits()?.max_root_metadata_bytes)
        .map_err(|e| io_err(path, &e.to_string()))?;
    serde_json::from_slice(&raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid root metadata: {e}")).into())
}

pub fn verify_required_bundle_envelope(
    parsed: &ParsedTarBundle,
    outcome: &AirgapVerificationOutcome,
    actual_root_fp: &str,
) -> Result<(), AirgapCliError> {
    let oci_layout_digest = AirgapArtifact {
        path: PATH_OCI_LAYOUT.into(),
        bytes: OCI_LAYOUT_BYTES.to_vec(),
    }
    .digest();
    let mut has_oci = false;
    let mut has_notices = false;
    let mut has_terms = false;
    for item in &parsed.artifacts {
        match item.path.as_str() {
            PATH_OCI_LAYOUT => {
                if item.sha256 != oci_layout_digest.sha256
                    || item.length != oci_layout_digest.length
                {
                    return Err(UpdateError::ArtifactIntegrity {
                        target: PATH_OCI_LAYOUT.into(),
                        detail: "unexpected oci-layout descriptor".into(),
                    }
                    .into());
                }
                has_oci = true;
            }
            PATH_NOTICES => has_notices = true,
            PATH_TERMS => has_terms = true,
            _ => {}
        }
    }
    if !has_oci || !has_notices || !has_terms {
        return Err(UpdateError::MalformedMetadata(
            "bundle missing signed oci-layout, THIRD-PARTY-NOTICES, or terms.txt entry".into(),
        )
        .into());
    }

    let index: serde_json::Value = serde_json::from_slice(&parsed.index_bytes)
        .map_err(|e| UpdateError::MalformedMetadata(format!("malformed index.json: {e}")))?;
    let manifests = index
        .get("manifests")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            UpdateError::MalformedMetadata("index.json missing manifests array".into())
        })?;
    if index.get("schemaVersion").and_then(|v| v.as_u64()) != Some(2) {
        return Err(
            UpdateError::MalformedMetadata("index.json must be schemaVersion 2".into()).into(),
        );
    }
    let expected_media_type = airgap_manifest_payload_type()?;
    let (signed, images): (Vec<_>, Vec<_>) = manifests.iter().partition(|d| {
        d.get("mediaType").and_then(|v| v.as_str()) == Some(expected_media_type.as_str())
    });
    let [desc] = signed.as_slice() else {
        return Err(UpdateError::MalformedMetadata(
            "index.json must carry exactly one signed airgap manifest descriptor".into(),
        )
        .into());
    };
    verify_index_descriptors(&images, &parsed.artifacts)?;
    let expected_digest = format!("sha256:{}", parsed.manifest_sha256);
    if desc.get("digest").and_then(|v| v.as_str()) != Some(expected_digest.as_str())
        || desc.get("size").and_then(|v| v.as_u64())
            != u64::try_from(parsed.manifest_bytes.len()).ok()
    {
        return Err(UpdateError::ArtifactIntegrity {
            target: PATH_INDEX_JSON.into(),
            detail: "index.json manifest descriptor does not match signed manifest".into(),
        }
        .into());
    }
    let annotations = desc
        .get("annotations")
        .and_then(|v| v.as_object())
        .ok_or_else(|| UpdateError::MalformedMetadata("index.json missing annotations".into()))?;
    if annotations
        .get("org.guardrails.airgap.bundle_id")
        .and_then(|v| v.as_str())
        != Some(outcome.bundle_id.as_str())
        || annotations
            .get("org.guardrails.airgap.bundle_version")
            .and_then(|v| v.as_str())
            != Some(outcome.bundle_version.as_str())
        || annotations
            .get("org.guardrails.airgap.root_fingerprint")
            .and_then(|v| v.as_str())
            != Some(actual_root_fp)
    {
        return Err(UpdateError::ArtifactIntegrity {
            target: PATH_INDEX_JSON.into(),
            detail: "index.json annotations diverge from verified manifest or root".into(),
        }
        .into());
    }
    Ok(())
}

/// Borrows the required embedded TUF timestamp, snapshot, and targets chain from `parsed`.
pub fn embedded_tuf_chain(parsed: &ParsedTarBundle) -> Result<AirgapTufChain<'_>, AirgapCliError> {
    let (Some(ts), Some(snap), Some(targets)) = (
        parsed.tuf_timestamp.as_ref(),
        parsed.tuf_snapshot.as_ref(),
        parsed.tuf_targets.as_ref(),
    ) else {
        return Err(UpdateError::MalformedMetadata(
            "bundle missing required embedded TUF timestamp, snapshot, or targets metadata".into(),
        )
        .into());
    };
    Ok(AirgapTufChain {
        timestamp: ts,
        snapshot: snap,
        targets,
        binaries: None,
        freshness: None,
    })
}

pub fn verify_extended_bundle_rules(
    parsed: &ParsedTarBundle,
    outcome: &AirgapVerificationOutcome,
    installed_base_sha256: Option<&str>,
    installed_channel_version: Option<&str>,
    external_yanks: &[YankRecord],
) -> Result<Option<ExtendedBundleDescriptor>, AirgapCliError> {
    check_yank_slice(
        external_yanks,
        outcome,
        &parsed.manifest_sha256,
        &parsed.manifest.entries,
    )?;

    let Some(ext_bytes) = parsed.retained.get(PATH_BUNDLE_EXTENDED) else {
        return Ok(None);
    };

    let ext: ExtendedBundleDescriptor = serde_json::from_slice(ext_bytes).map_err(|e| {
        UpdateError::MalformedMetadata(format!("invalid bundle-extended JSON: {e}"))
    })?;

    if let Some(min_base) = ext.upgrade_path.minimum_base_version.as_deref() {
        let required = parse_bundle_semver(min_base)?;
        if let Some(installed) = installed_channel_version {
            let current = parse_bundle_semver(installed)?;
            if current < required {
                return Err(UpdateError::ArtifactIntegrity {
                    target: format!("minimum-base@{min_base}"),
                    detail: format!(
                        "installed version `{installed}` is below required minimum base `{min_base}`"
                    ),
                }
                .into());
            }
        }
    }

    if let BundleTransferKind::Delta {
        base_version,
        base_manifest_sha256,
    } = &ext.bundle_kind
    {
        match installed_base_sha256 {
            Some(installed) if installed == base_manifest_sha256 => {}
            other => {
                return Err(UpdateError::ArtifactIntegrity {
                    target: format!("delta-base@{base_version}"),
                    detail: format!(
                        "missing required delta base `{base_version}` (expected sha256:{base_manifest_sha256}, installed:{other:?})"
                    ),
                }
                .into());
            }
        }
    }

    check_yank_slice(
        &ext.yanked_releases,
        outcome,
        &parsed.manifest_sha256,
        &parsed.manifest.entries,
    )?;

    Ok(Some(ext))
}

const META_PATHS: [&str; 7] = [
    PATH_PROJECT_ROOT,
    PATH_TUF_TIMESTAMP,
    PATH_TUF_SNAPSHOT,
    PATH_TUF_TARGETS,
    PATH_MANIFEST_DSSE,
    PATH_MANIFEST_JSON,
    PATH_INDEX_JSON,
];

/// Non-artifact members expected in a verified archive during replay (meta files and the manifest
/// blob removed from `artifacts` by `take_manifest_blob`).
pub fn allowed_non_artifact_paths(manifest_sha256: &str) -> BTreeSet<String> {
    let mut allowed: BTreeSet<String> = META_PATHS.iter().map(|path| (*path).to_owned()).collect();
    allowed.insert(blob_path(manifest_sha256));
    allowed
}

/// Streams the members `wants` selects under `dest`, committing them only after the whole replay
/// passes verification.
pub fn extract_verified_members(
    dest: &Path,
    parsed: &ParsedTarBundle,
    wants: fn(&str) -> bool,
) -> Result<(), AirgapCliError> {
    let sink = stage_verified_members(dest, parsed, wants)?;
    sink.commit_all()
}

pub fn stage_verified_members<'a>(
    dest: &'a Path,
    parsed: &ParsedTarBundle,
    wants: fn(&str) -> bool,
) -> Result<ExtractSink<'a>, AirgapCliError> {
    let mut sink = ExtractSink::new(dest, wants)?;
    let allowed_extra = allowed_non_artifact_paths(&parsed.manifest_sha256);
    replay_members(&parsed.source, &parsed.artifacts, &allowed_extra, &mut sink)?;
    Ok(sink)
}

pub fn load_yanks_for_verify(
    state_dir: Option<&Path>,
    yanks_file: Option<&Path>,
) -> Result<Vec<YankRecord>, AirgapCliError> {
    let mut yanks = Vec::new();
    if let Some(dir) = state_dir {
        let state_yanks = dir.join(STATE_YANKS_FILE);
        if path_exists_nofollow(&state_yanks).map_err(|e| io_err(&state_yanks, &e.to_string()))? {
            yanks.extend(read_yanks_file(&state_yanks)?);
        }
    }
    if let Some(path) = yanks_file {
        yanks.extend(read_yanks_file(path)?);
    }
    Ok(yanks)
}

fn read_yanks_file(path: &Path) -> Result<Vec<YankRecord>, AirgapCliError> {
    let raw = read_bounded_regular(path, airgap_limits()?.max_state_json_bytes)
        .map_err(|e| io_err(path, &e.to_string()))?;
    serde_json::from_slice(&raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid yanks JSON: {e}")).into())
}

pub fn yanks_to_halts(yanks: &[YankRecord]) -> Vec<RolloutHaltEntry> {
    yanks
        .iter()
        .map(|yk| RolloutHaltEntry {
            pack_id: yk.pack_id.clone(),
            version: yk.version.clone(),
            reason: format!("yanked ({:?})", yk.reason),
        })
        .collect()
}

pub fn check_yank_slice(
    yanks: &[YankRecord],
    outcome: &AirgapVerificationOutcome,
    manifest_sha256: &str,
    entries: &[AirgapBundleEntry],
) -> Result<(), AirgapCliError> {
    for yk in yanks {
        let digest_hit = !yk.sha256.is_empty()
            && (yk.sha256 == manifest_sha256 || entries.iter().any(|e| e.sha256 == yk.sha256));
        let bundle_ver_hit = (yk.pack_id == outcome.bundle_id || yk.pack_id == "*")
            && yk.version == outcome.bundle_version
            && (yk.sha256.is_empty() || yk.sha256 == "*" || yk.sha256 == manifest_sha256);
        let entry_hit = entries
            .iter()
            .any(|e| e.pack_id == yk.pack_id && e.version == yk.version);
        if digest_hit || bundle_ver_hit || entry_hit {
            return Err(UpdateError::HaltedRelease(format!(
                "yanked release {}@{} ({:?})",
                yk.pack_id, yk.version, yk.reason
            ))
            .into());
        }
    }
    Ok(())
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
