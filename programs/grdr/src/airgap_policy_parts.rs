// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Split bundle parts for removable media: writing, verification and reassembly.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitPartRecord {
    pub index: usize,
    pub filename: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartsSplitManifest {
    pub bundle_id: String,
    pub bundle_version: String,
    pub whole_sha256: String,
    pub whole_bytes: u64,
    pub part_size_bytes: u64,
    pub parts: Vec<SplitPartRecord>,
}

pub fn split_archive_to_parts(
    archive_bytes: &[u8],
    base_out_path: &Path,
    part_size_bytes: u64,
    bundle_id: &str,
    version: &str,
) -> Result<(PartsSplitManifest, PathBuf), AirgapCliError> {
    let limits = AirgapArchiveLimits::from_limits()?;
    if part_size_bytes == 0 || part_size_bytes > limits.max_part_bytes {
        return Err(AirgapCliError::InvalidInput(format!(
            "split part size {part_size_bytes} must be between 1 and {}",
            limits.max_part_bytes
        )));
    }
    let chunk_usize = usize::try_from(part_size_bytes)
        .map_err(|_| AirgapCliError::InvalidInput("split part size exceeds usize".into()))?;
    let whole_sha256 = canonical_sha256(archive_bytes);
    let whole_bytes = u64::try_from(archive_bytes.len()).unwrap_or(u64::MAX);
    let parent_dir = base_out_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = base_out_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("airgap-bundle.tar");

    reject_symlinks_on_existing_prefixes(base_out_path).map_err(|e| AirgapCliError::Io {
        path: base_out_path.display().to_string(),
        detail: e.to_string(),
        denied: crate::fs_safe::IoCause::is_permission_denied(&e),
    })?;

    let mut parts = Vec::new();
    for (idx, chunk) in archive_bytes.chunks(chunk_usize).enumerate() {
        if idx >= limits.max_parts_count {
            return Err(AirgapCliError::InvalidInput(
                "split part count exceeds airgap.max_parts_count".into(),
            ));
        }
        let filename = format!("{stem}.part-{:04}", idx.saturating_add(1));
        let part_path = parent_dir.join(&filename);
        atomic_write_bytes(&part_path, chunk, false).map_err(|e| AirgapCliError::Io {
            path: part_path.display().to_string(),
            detail: e.to_string(),
            denied: crate::fs_safe::IoCause::is_permission_denied(&e),
        })?;
        parts.push(SplitPartRecord {
            index: idx.saturating_add(1),
            filename,
            bytes: u64::try_from(chunk.len()).unwrap_or(u64::MAX),
            sha256: canonical_sha256(chunk),
        });
    }

    let manifest = PartsSplitManifest {
        bundle_id: bundle_id.to_owned(),
        bundle_version: version.to_owned(),
        whole_sha256,
        whole_bytes,
        part_size_bytes,
        parts,
    };
    let parts_manifest_path = parent_dir.join(format!("{stem}.parts.json"));
    let json = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    atomic_write_bytes(&parts_manifest_path, &json, false).map_err(|e| AirgapCliError::Io {
        path: parts_manifest_path.display().to_string(),
        detail: e.to_string(),
        denied: crate::fs_safe::IoCause::is_permission_denied(&e),
    })?;
    Ok((manifest, parts_manifest_path))
}

pub fn reassemble_verified_parts(parts_manifest_path: &Path) -> Result<Vec<u8>, AirgapCliError> {
    let limits = AirgapArchiveLimits::from_limits()?;
    let raw_manifest = read_bounded_regular(
        parts_manifest_path,
        airgap_limits()?.max_parts_manifest_bytes,
    )
    .map_err(|e| AirgapCliError::Io {
        path: parts_manifest_path.display().to_string(),
        detail: e.to_string(),
        denied: crate::fs_safe::IoCause::is_permission_denied(&e),
    })?;
    let manifest: PartsSplitManifest = serde_json::from_slice(&raw_manifest)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid parts manifest JSON: {e}")))?;
    if manifest.parts.is_empty() || manifest.parts.len() > limits.max_parts_count {
        return Err(UpdateError::MalformedMetadata(
            "split parts manifest has empty or excessive parts list".into(),
        )
        .into());
    }
    if manifest.whole_bytes == 0 || manifest.whole_bytes > limits.max_archive_bytes {
        return Err(UpdateError::MalformedMetadata(format!(
            "split parts whole_bytes {} exceeds safe archive bound {}",
            manifest.whole_bytes, limits.max_archive_bytes
        ))
        .into());
    }

    let mut ordered = manifest.parts.clone();
    ordered.sort_by_key(|p| p.index);
    let mut cumulative_bytes: u64 = 0;
    for (pos, part) in ordered.iter().enumerate() {
        let expected_idx = pos.saturating_add(1);
        if part.index != expected_idx {
            return Err(UpdateError::ArtifactIntegrity {
                target: part.filename.clone(),
                detail: format!(
                    "part sequence gap: expected {expected_idx}, got {}",
                    part.index
                ),
            }
            .into());
        }
        validate_part_filename(&part.filename)?;
        if part.bytes == 0 || part.bytes > limits.max_part_bytes {
            return Err(UpdateError::MalformedMetadata(format!(
                "split part `{}` size {} out of bounds",
                part.filename, part.bytes
            ))
            .into());
        }
        cumulative_bytes = cumulative_bytes.checked_add(part.bytes).ok_or_else(|| {
            UpdateError::MalformedMetadata("split part cumulative size overflow".into())
        })?;
        if cumulative_bytes > limits.max_archive_bytes || cumulative_bytes > manifest.whole_bytes {
            return Err(UpdateError::MalformedMetadata(
                "split part cumulative size exceeds declared or maximum archive cap".into(),
            )
            .into());
        }
    }
    if cumulative_bytes != manifest.whole_bytes {
        return Err(UpdateError::ArtifactIntegrity {
            target: manifest.bundle_id,
            detail: "split part sizes do not sum to manifest whole_bytes".into(),
        }
        .into());
    }

    let base_dir = parts_manifest_path
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let _ = usize::try_from(manifest.whole_bytes)
        .map_err(|_| UpdateError::MalformedMetadata("whole_bytes exceeds usize".into()))?;
    let mut reassembled = Vec::new();
    for part in &ordered {
        let part_path = base_dir.join(&part.filename);
        let chunk =
            read_bounded_regular(&part_path, part.bytes).map_err(|e| AirgapCliError::Io {
                path: part_path.display().to_string(),
                detail: e.to_string(),
                denied: crate::fs_safe::IoCause::is_permission_denied(&e),
            })?;
        let actual_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        if actual_len != part.bytes || canonical_sha256(&chunk) != part.sha256 {
            return Err(UpdateError::ArtifactIntegrity {
                target: part.filename.clone(),
                detail: "split part size or digest mismatch".into(),
            }
            .into());
        }
        reassembled.extend_from_slice(&chunk);
    }

    let actual_total = u64::try_from(reassembled.len()).unwrap_or(u64::MAX);
    if actual_total != manifest.whole_bytes
        || canonical_sha256(&reassembled) != manifest.whole_sha256
    {
        return Err(UpdateError::ArtifactIntegrity {
            target: manifest.bundle_id,
            detail: "reassembled archive digest mismatch".into(),
        }
        .into());
    }
    Ok(reassembled)
}

fn validate_part_filename(name: &str) -> Result<(), AirgapCliError> {
    if name.contains('/') {
        return Err(UpdateError::MalformedMetadata(format!(
            "split part filename `{name}` cannot include path separators"
        ))
        .into());
    }
    validate_archive_rel_path(name).map_err(|_| {
        UpdateError::MalformedMetadata(format!("unsafe split part filename `{name}`")).into()
    })
}
