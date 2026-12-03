// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap OCI-layout / POSIX tar bundle construction helpers.

use std::collections::BTreeMap;
use std::path::Path;

use grdr_crypto::SigningKeypair;
use grdr_model::SigningKeypairExt as _;
use grdr_update::{
    AirgapBundleEntry, AirgapBundleManifest, RolloutHaltEntry, RootKeyRole, RootMetadata,
    SignedMetadata, TufRole, TufRootKind, canonical_sha256, sign_dsse_envelope, sign_metadata,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::airgap::AirgapCliError;
use crate::airgap_pack::read_verified_pack_files;
use crate::fs_safe::load_or_create_private_keypair;
use crate::tar_archive::{TarEntry, write_tar_file};

pub const PATH_OCI_LAYOUT: &str = "oci-layout";
pub const PATH_INDEX_JSON: &str = "index.json";
pub const PATH_MANIFEST_JSON: &str = "meta/airgap-manifest.json";
pub const PATH_MANIFEST_DSSE: &str = "meta/airgap-manifest.dsse.json";
pub const PATH_PROJECT_ROOT: &str = "meta/project-root.json";
pub const PATH_NOTICES: &str = "THIRD-PARTY-NOTICES";
pub const PATH_TERMS: &str = "terms.txt";
pub const AIRGAP_PAYLOAD_TYPE: &str = "application/vnd.grdr.airgap-manifest+json";
pub const OCI_LAYOUT_BYTES: &[u8] = br#"{"imageLayoutVersion":"1.0.0"}"#;
const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Debug, Clone)]
pub struct AirgapBuildRequest<'a> {
    pub packs_dir: &'a Path,
    pub out: &'a Path,
    pub bundle_id: &'a str,
    pub version: &'a str,
    pub expires_days: i64,
    pub halted_releases: &'a [RolloutHaltEntry],
    pub key_dir: Option<&'a Path>,
    pub allow_ephemeral_dev_keys: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapBuildSummary {
    pub bundle_id: String,
    pub bundle_version: String,
    pub root_fingerprint: String,
    pub manifest_sha256: String,
    pub entries_count: usize,
    pub out: String,
}

pub fn build_airgap_tar(
    req: &AirgapBuildRequest<'_>,
) -> Result<AirgapBuildSummary, AirgapCliError> {
    let packs_dir = req.packs_dir;
    let out = req.out;
    let bundle_id = req.bundle_id;
    let version = req.version;
    let expires_days = req.expires_days;
    let halted_releases = req.halted_releases;
    let key_dir = req.key_dir;
    let allow_ephemeral_dev_keys = req.allow_ephemeral_dev_keys;
    let pack_files = read_verified_pack_files(packs_dir)?;
    let mut manifest_entries = Vec::new();
    let mut tar_entries = Vec::new();
    for file in pack_files {
        tar_entries.push(TarEntry {
            path: file.entry.path.clone(),
            bytes: file.bytes,
        });
        manifest_entries.push(file.entry);
    }
    let terms = format!(
        "bundle_id={bundle_id}\nversion={version}\nlicense=Apache-2.0\nnotices={PATH_NOTICES}\n"
    );
    for (path, bytes) in [
        (PATH_OCI_LAYOUT, OCI_LAYOUT_BYTES),
        (PATH_NOTICES, b"Guardrails ADR (Apache-2.0).\n".as_slice()),
        (PATH_TERMS, terms.as_bytes()),
    ] {
        manifest_entries.push(bundle_metadata_entry(path, version, bytes));
        tar_entries.push(TarEntry {
            path: path.into(),
            bytes: bytes.to_vec(),
        });
    }
    manifest_entries.sort_by(|a, b| a.path.cmp(&b.path));
    tar_entries.sort_by(|a, b| a.path.cmp(&b.path));

    let (signer_a, signer_b) = resolve_signing_pair(key_dir, allow_ephemeral_dev_keys)?;
    let now = Timestamp::now();
    let expires = Timestamp::from_second(
        now.as_second()
            .saturating_add(expires_days.max(1).saturating_mul(SECONDS_PER_DAY)),
    )
    .unwrap_or(now);

    let root_meta = build_project_root_metadata(&signer_a, &signer_b, expires)?;
    let root_fp = root_fingerprint(&root_meta.signed)?;
    let root_json = serde_json::to_vec_pretty(&root_meta).map_err(bad_input)?;

    let manifest = AirgapBundleManifest {
        bundle_id: bundle_id.to_owned(),
        bundle_version: version.to_owned(),
        created_at: now,
        entries: manifest_entries,
        halted_releases: halted_releases.to_vec(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(bad_input)?;
    let manifest_sha = canonical_sha256(&manifest_bytes);
    let dsse = sign_dsse_envelope(
        AIRGAP_PAYLOAD_TYPE,
        &manifest_bytes,
        &[&signer_a, &signer_b],
    )?;
    let dsse_bytes = serde_json::to_vec_pretty(&dsse).map_err(bad_input)?;
    let index_json = serde_json::to_vec_pretty(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": AIRGAP_PAYLOAD_TYPE,
            "digest": format!("sha256:{manifest_sha}"),
            "size": manifest_bytes.len(),
            "annotations": {
                "org.guardrails.airgap.bundle_id": bundle_id,
                "org.guardrails.airgap.bundle_version": version,
                "org.guardrails.airgap.root_fingerprint": root_fp,
            }
        }]
    }))
    .map_err(bad_input)?;

    tar_entries.extend([
        TarEntry {
            path: PATH_INDEX_JSON.into(),
            bytes: index_json,
        },
        TarEntry {
            path: format!("blobs/sha256/{manifest_sha}"),
            bytes: manifest_bytes.clone(),
        },
        TarEntry {
            path: PATH_MANIFEST_JSON.into(),
            bytes: manifest_bytes,
        },
        TarEntry {
            path: PATH_MANIFEST_DSSE.into(),
            bytes: dsse_bytes,
        },
        TarEntry {
            path: PATH_PROJECT_ROOT.into(),
            bytes: root_json,
        },
    ]);
    tar_entries.sort_by(|a, b| a.path.cmp(&b.path));
    write_tar_file(out, &tar_entries).map_err(bad_input)?;

    Ok(AirgapBuildSummary {
        bundle_id: bundle_id.to_owned(),
        bundle_version: version.to_owned(),
        root_fingerprint: root_fp,
        manifest_sha256: manifest_sha,
        entries_count: manifest.entries.len(),
        out: out.display().to_string(),
    })
}

pub fn root_fingerprint(root: &RootMetadata) -> Result<String, AirgapCliError> {
    Ok(format!(
        "fp_{}",
        canonical_sha256(&serde_json::to_vec(root).map_err(bad_input)?)
    ))
}

fn bundle_metadata_entry(path: &str, version: &str, bytes: &[u8]) -> AirgapBundleEntry {
    AirgapBundleEntry {
        path: path.into(),
        pack_id: "grdr.bundle".into(),
        version: version.into(),
        sha256: canonical_sha256(bytes),
        length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
    }
}

fn resolve_signing_pair(
    key_dir: Option<&Path>,
    allow_ephemeral_dev_keys: bool,
) -> Result<(SigningKeypair, SigningKeypair), AirgapCliError> {
    if let Some(dir) = key_dir {
        let s1 =
            load_or_create_private_keypair(&dir.join("release-signer.key")).map_err(bad_input)?;
        let s2 = load_or_create_private_keypair(&dir.join("rebuilder.key")).map_err(bad_input)?;
        if s1.key_id() == s2.key_id() {
            return Err(AirgapCliError::InvalidInput(
                "GRDR-AIRGAP-0004: release-signer and rebuilder keys must be distinct".into(),
            ));
        }
        return Ok((s1, s2));
    }
    if !allow_ephemeral_dev_keys {
        return Err(AirgapCliError::InvalidInput(
            "GRDR-AIRGAP-0003: --key-dir is required unless --ephemeral-dev-keys is explicitly enabled".into(),
        ));
    }
    Ok((
        SigningKeypair::generate().map_err(bad_input)?,
        SigningKeypair::generate().map_err(bad_input)?,
    ))
}

fn build_project_root_metadata(
    signer_a: &SigningKeypair,
    signer_b: &SigningKeypair,
    expires: Timestamp,
) -> Result<SignedMetadata<RootMetadata>, AirgapCliError> {
    let mut keys = BTreeMap::new();
    keys.insert(signer_a.key_id().to_owned(), signer_a.public_info_for(&[]));
    keys.insert(signer_b.key_id().to_owned(), signer_b.public_info_for(&[]));
    let mut roles = BTreeMap::new();
    for role in [TufRole::Root, TufRole::Binaries, TufRole::Content] {
        roles.insert(
            role,
            RootKeyRole {
                key_ids: vec![signer_a.key_id().to_owned(), signer_b.key_id().to_owned()],
                threshold: 2,
            },
        );
    }
    for role in [TufRole::Timestamp, TufRole::Snapshot, TufRole::Targets] {
        roles.insert(
            role,
            RootKeyRole {
                key_ids: vec![signer_a.key_id().to_owned()],
                threshold: 1,
            },
        );
    }
    Ok(sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires,
            keys,
            roles,
        },
        &[signer_a, signer_b],
    )?)
}

fn bad_input(err: impl ToString) -> AirgapCliError {
    AirgapCliError::InvalidInput(err.to_string())
}
