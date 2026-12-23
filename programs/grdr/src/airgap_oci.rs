// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! OCI Image Layout 1.1 content in an air-gap bundle: content-addressed blobs and the image
//! descriptors that point at them.

use std::path::Path;

use grdr_update::{AirgapArtifact, AirgapArtifactDigest, UpdateError};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_policy::{collect_scoped_files, validate_real_dir};
use crate::airgap_bundle::PATH_INDEX_JSON;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::read_bounded_regular;

pub const PATH_OCI_BLOBS: &str = "blobs/sha256";
const SHA256_PREFIX: &str = "sha256:";
const SHA256_HEX_LEN: usize = 64;

/// The blobs and image descriptors of an OCI Image Layout directory.
pub struct OciLayoutContent {
    pub blobs: Vec<AirgapArtifact>,
    pub descriptors: Vec<serde_json::Value>,
}

/// Bundle path of the blob with this hex digest.
pub fn blob_path(hex: &str) -> String {
    format!("{PATH_OCI_BLOBS}/{hex}")
}

/// An OCI blob is named by its own SHA-256, so a blob whose content hashes elsewhere is refused
/// even when the signed manifest lists the path.
pub fn verify_blob_content_addresses(
    artifacts: &[AirgapArtifactDigest],
) -> Result<(), AirgapCliError> {
    for blob in artifacts {
        let Some(name) = blob
            .path
            .strip_prefix(PATH_OCI_BLOBS)
            .and_then(|rest| rest.strip_prefix('/'))
        else {
            continue;
        };
        let addressed = name.len() == SHA256_HEX_LEN
            && name
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !addressed || name != blob.sha256 {
            return Err(UpdateError::ArtifactIntegrity {
                target: blob.path.clone(),
                detail: "OCI blob content does not match its sha256 name".into(),
            }
            .into());
        }
    }
    Ok(())
}

/// Every descriptor other than the signed airgap manifest must point at a blob the bundle
/// carries, with the size the descriptor states.
pub fn verify_index_descriptors(
    descriptors: &[&serde_json::Value],
    artifacts: &[AirgapArtifactDigest],
) -> Result<(), AirgapCliError> {
    for desc in descriptors {
        let digest = desc
            .get("digest")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let blob = digest
            .strip_prefix(SHA256_PREFIX)
            .map(blob_path)
            .and_then(|path| artifacts.iter().find(|a| a.path == path));
        let size_matches =
            blob.is_some_and(|b| desc.get("size").and_then(|v| v.as_u64()) == Some(b.length));
        if !size_matches {
            return Err(UpdateError::ArtifactIntegrity {
                target: PATH_INDEX_JSON.into(),
                detail: format!("index.json descriptor `{digest}` has no matching OCI blob"),
            }
            .into());
        }
    }
    Ok(())
}

/// Reads an OCI Image Layout directory (`index.json` and `blobs/sha256/*`) for bundling.
pub fn read_oci_layout(dir: &Path) -> Result<OciLayoutContent, AirgapCliError> {
    validate_real_dir(dir, "oci layout")?;
    let index_path = dir.join(PATH_INDEX_JSON);
    let raw =
        read_bounded_regular(&index_path, airgap_limits()?.max_meta_json_bytes).map_err(|e| {
            AirgapCliError::Io {
                path: index_path.display().to_string(),
                detail: e.to_string(),
            }
        })?;
    let index: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| {
        AirgapCliError::InvalidInput(format!("{}: malformed index.json: {e}", dir.display()))
    })?;
    let descriptors = index
        .get("manifests")
        .and_then(|v| v.as_array())
        .cloned()
        .filter(|_| index.get("schemaVersion").and_then(|v| v.as_u64()) == Some(2))
        .ok_or_else(|| {
            AirgapCliError::InvalidInput(format!(
                "{}: index.json must be schemaVersion 2 with a manifests array",
                dir.display()
            ))
        })?;
    let manifest_media_type = grdr_update::airgap_manifest_payload_type()?;
    if descriptors.iter().any(|desc| {
        desc.get("mediaType").and_then(|v| v.as_str()) == Some(manifest_media_type.as_str())
    }) {
        return Err(AirgapCliError::InvalidInput(format!(
            "{}: OCI layout index.json cannot carry mediaType `{manifest_media_type}`",
            dir.display()
        )));
    }
    let mut blobs = Vec::new();
    let blob_dir = dir.join("blobs").join("sha256");
    validate_real_dir(&blob_dir, "oci layout blobs")?;
    collect_scoped_files(&blob_dir, &blob_dir, PATH_OCI_BLOBS, &[], &mut blobs, 0)?;
    let digests: Vec<AirgapArtifactDigest> = blobs.iter().map(AirgapArtifact::digest).collect();
    verify_blob_content_addresses(&digests)?;
    let refs: Vec<&serde_json::Value> = descriptors.iter().collect();
    verify_index_descriptors(&refs, &digests)?;
    Ok(OciLayoutContent { blobs, descriptors })
}
