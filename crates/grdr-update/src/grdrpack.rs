// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Multi-binary `.grdrpack` archive format (`tar + zstd`) and `zstd --patch-from` delta reconstruction.
//!
//! Each `.grdrpack` is a Zstd-compressed POSIX `ustar` archive carrying `manifest.json` alongside the
//! slot payload files and Unix executable modes (`0o755` for binaries).

use std::collections::{BTreeMap, BTreeSet};

use grdr_wire::tar_archive::{
    TarEntry, decode_tar, encode_tar, is_safe_archive_rel_path, tar_limits,
};
use grdr_wire::zstd_codec::{
    decode_zstd_frame, decode_zstd_frame_with_prefix, encode_zstd_frame, encode_zstd_patch_from,
};
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::mirror::is_safe_relative_path;
use crate::tuf_types::{PackKind, canonical_sha256};

pub const GRDRPACK_MANIFEST_FILE: &str = "manifest.json";
pub const GRDRPACK_FORMAT_VERSION: u32 = 1;
const MANIFEST_JSON_MODE: u32 = 0o644;

/// Single file entry recorded inside a `.grdrpack` `manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrdrPackFileEntry {
    pub path: String,
    pub mode: u32,
    pub sha256: String,
    pub size: u64,
}

/// Self-describing manifest embedded at the root of every `.grdrpack` archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrdrPackManifest {
    pub format_version: u32,
    pub pack_id: String,
    pub kind: PackKind,
    pub version: String,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_signature_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_base_sha256: Option<String>,
    pub files: Vec<GrdrPackFileEntry>,
}

/// Verified file extracted from a `.grdrpack` archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedPackFile {
    pub mode: u32,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

/// Fully validated `.grdrpack` manifest and extracted member files ready to write into a slot dir.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedGrdrPack {
    pub manifest: GrdrPackManifest,
    pub files: BTreeMap<String, ExtractedPackFile>,
}

/// Metadata descriptor used when constructing a `.grdrpack` via [`build_grdrpack`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrdrPackBuildSpec {
    pub pack_id: String,
    pub kind: PackKind,
    pub version: String,
    pub generation: u64,
    pub target_platform: Option<String>,
    pub entry_binary: Option<String>,
    pub binary_signature_path: Option<String>,
    pub delta_base_sha256: Option<String>,
}

/// Build a canonical Zstd-compressed POSIX ustar `.grdrpack` from `(rel_path, unix_mode, bytes)`.
pub fn build_grdrpack(
    spec: &GrdrPackBuildSpec,
    payload_files: &[(String, u32, Vec<u8>)],
) -> Result<Vec<u8>, UpdateError> {
    if payload_files.is_empty() {
        return Err(UpdateError::MalformedMetadata(
            "grdrpack cannot be built with zero payload files".into(),
        ));
    }
    let mut file_entries = Vec::with_capacity(payload_files.len());
    let mut tar_entries = Vec::with_capacity(payload_files.len().saturating_add(1));
    let mut seen = BTreeSet::new();

    for (raw_path, mode, bytes) in payload_files {
        let rel_path = normalize_pack_path(raw_path)?;
        if rel_path == GRDRPACK_MANIFEST_FILE {
            return Err(UpdateError::MalformedMetadata(format!(
                "grdrpack member cannot overwrite `{GRDRPACK_MANIFEST_FILE}`"
            )));
        }
        if !seen.insert(rel_path.clone()) {
            return Err(UpdateError::MalformedMetadata(format!(
                "duplicate grdrpack member `{rel_path}`"
            )));
        }
        let clean_mode = *mode & 0o777;
        let sha256 = canonical_sha256(bytes);
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        file_entries.push(GrdrPackFileEntry {
            path: rel_path.clone(),
            mode: if clean_mode == 0 { 0o644 } else { clean_mode },
            sha256,
            size,
        });
        tar_entries.push(TarEntry {
            path: rel_path,
            mode: clean_mode,
            bytes: bytes.clone(),
        });
    }
    file_entries.sort_by(|a, b| a.path.cmp(&b.path));

    let manifest = GrdrPackManifest {
        format_version: GRDRPACK_FORMAT_VERSION,
        pack_id: spec.pack_id.clone(),
        kind: spec.kind,
        version: spec.version.clone(),
        generation: spec.generation,
        target_platform: spec.target_platform.clone(),
        entry_binary: spec.entry_binary.clone(),
        binary_signature_path: spec.binary_signature_path.clone(),
        delta_base_sha256: spec.delta_base_sha256.clone(),
        files: file_entries,
    };
    validate_manifest_links(&manifest, &seen)?;

    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|e| UpdateError::MalformedMetadata(format!("serialize grdrpack manifest: {e}")))?;
    tar_entries.insert(
        0,
        TarEntry {
            path: GRDRPACK_MANIFEST_FILE.into(),
            mode: MANIFEST_JSON_MODE,
            bytes: manifest_bytes,
        },
    );

    let tar_bytes = encode_tar(&tar_entries)
        .map_err(|e| UpdateError::MalformedMetadata(format!("encode grdrpack tar: {e}")))?;
    let max_bytes = max_pack_bytes()?;
    encode_zstd_frame(&tar_bytes, max_bytes)
        .map_err(|e| UpdateError::MalformedMetadata(format!("compress grdrpack zstd: {e}")))
}

/// Encode a Zstd patch-from delta transforming `base_pack` into `target_pack`.
pub fn encode_grdrpack_delta(base_pack: &[u8], target_pack: &[u8]) -> Result<Vec<u8>, UpdateError> {
    let max_bytes = max_pack_bytes()?;
    encode_zstd_patch_from(base_pack, target_pack, max_bytes)
        .map_err(|e| UpdateError::MalformedMetadata(format!("encode grdrpack zstd delta: {e}")))
}

/// Apply a `zstd --patch-from` delta onto `base_pack`, then extract and verify the `.grdrpack`.
pub fn reconstruct_delta_and_extract_grdrpack(
    delta_bytes: &[u8],
    base_pack: &[u8],
) -> Result<ExtractedGrdrPack, UpdateError> {
    let base_sha = canonical_sha256(base_pack);
    let max_bytes = max_pack_bytes()?;
    let reconstructed =
        decode_zstd_frame_with_prefix(delta_bytes, base_pack, max_bytes).map_err(|e| {
            UpdateError::ArtifactIntegrity {
                target: "delta.grdrpack.patch".into(),
                detail: format!("zstd patch-from reconstruction failed: {e}"),
            }
        })?;
    let extracted = extract_and_verify_grdrpack(&reconstructed)?;
    if let Some(expected_base) = &extracted.manifest.delta_base_sha256
        && expected_base != &base_sha
    {
        return Err(UpdateError::ArtifactIntegrity {
            target: extracted.manifest.pack_id,
            detail: format!(
                "delta base sha256 {base_sha} does not match manifest base {expected_base}"
            ),
        });
    }
    Ok(extracted)
}

/// Decompress, unpack, and verify every member digest, mode, and path inside a `.grdrpack`.
pub fn extract_and_verify_grdrpack(pack_bytes: &[u8]) -> Result<ExtractedGrdrPack, UpdateError> {
    let max_bytes = max_pack_bytes()?;
    let tar_bytes =
        decode_zstd_frame(pack_bytes, max_bytes).map_err(|e| UpdateError::ArtifactIntegrity {
            target: "pack.grdrpack".into(),
            detail: format!("zstd decode failed: {e}"),
        })?;
    let tar_entries = decode_tar(&tar_bytes).map_err(|e| UpdateError::ArtifactIntegrity {
        target: "pack.grdrpack".into(),
        detail: format!("tar decode failed: {e}"),
    })?;

    let mut manifest_opt: Option<GrdrPackManifest> = None;
    let mut raw_map: BTreeMap<String, TarEntry> = BTreeMap::new();
    for entry in tar_entries {
        if entry.path == GRDRPACK_MANIFEST_FILE {
            if manifest_opt.is_some() {
                return Err(UpdateError::MalformedMetadata(
                    "duplicate manifest.json inside grdrpack".into(),
                ));
            }
            let parsed: GrdrPackManifest = serde_json::from_slice(&entry.bytes).map_err(|e| {
                UpdateError::MalformedMetadata(format!("invalid grdrpack manifest JSON: {e}"))
            })?;
            manifest_opt = Some(parsed);
            continue;
        }
        let clean = normalize_pack_path(&entry.path)?;
        raw_map.insert(clean, entry);
    }

    let manifest = manifest_opt.ok_or_else(|| {
        UpdateError::MalformedMetadata("grdrpack missing root manifest.json".into())
    })?;
    if manifest.format_version != GRDRPACK_FORMAT_VERSION {
        return Err(UpdateError::MalformedMetadata(format!(
            "unsupported grdrpack format_version {}",
            manifest.format_version
        )));
    }
    if manifest.files.is_empty() {
        return Err(UpdateError::MalformedMetadata(
            "grdrpack manifest lists zero files".into(),
        ));
    }

    let mut verified_files = BTreeMap::new();
    let mut manifested_paths = BTreeSet::new();
    for decl in &manifest.files {
        let clean = normalize_pack_path(&decl.path)?;
        if !manifested_paths.insert(clean.clone()) {
            return Err(UpdateError::MalformedMetadata(format!(
                "duplicate file `{clean}` in grdrpack manifest"
            )));
        }
        let Some(tar_entry) = raw_map.remove(&clean) else {
            return Err(UpdateError::ArtifactIntegrity {
                target: clean,
                detail: "manifested file missing from grdrpack archive".into(),
            });
        };
        let actual_size = u64::try_from(tar_entry.bytes.len()).unwrap_or(u64::MAX);
        if actual_size != decl.size {
            return Err(UpdateError::ArtifactIntegrity {
                target: clean,
                detail: format!("size {actual_size} != manifest {}", decl.size),
            });
        }
        let actual_sha = canonical_sha256(&tar_entry.bytes);
        if actual_sha != decl.sha256 {
            return Err(UpdateError::ArtifactIntegrity {
                target: clean,
                detail: format!("sha256 {actual_sha} != manifest {}", decl.sha256),
            });
        }
        let mode = decl.mode & 0o777;
        verified_files.insert(
            clean,
            ExtractedPackFile {
                mode: if mode == 0 { 0o644 } else { mode },
                bytes: tar_entry.bytes,
                sha256: actual_sha,
            },
        );
    }

    if let Some((extra_path, _)) = raw_map.into_iter().next() {
        return Err(UpdateError::ArtifactIntegrity {
            target: extra_path,
            detail: "unmanifested file present inside grdrpack archive".into(),
        });
    }
    validate_manifest_links(&manifest, &manifested_paths)?;

    Ok(ExtractedGrdrPack {
        manifest,
        files: verified_files,
    })
}

fn max_pack_bytes() -> Result<usize, UpdateError> {
    let limits = tar_limits()
        .map_err(|e| UpdateError::MalformedMetadata(format!("load tar limits: {e}")))?;
    Ok(usize::try_from(limits.max_reassembled_archive_bytes).unwrap_or(64 * 1024 * 1024))
}

fn normalize_pack_path(raw: &str) -> Result<String, UpdateError> {
    if !is_safe_relative_path(raw) || !is_safe_archive_rel_path(raw) {
        return Err(UpdateError::MalformedMetadata(format!(
            "unsafe grdrpack member path `{raw}`"
        )));
    }
    Ok(raw.to_owned())
}

fn validate_manifest_links(
    manifest: &GrdrPackManifest,
    paths: &BTreeSet<String>,
) -> Result<(), UpdateError> {
    if manifest.kind == PackKind::Binary && manifest.entry_binary.is_none() {
        return Err(UpdateError::MalformedMetadata(
            "binary grdrpack must declare entry_binary".into(),
        ));
    }
    if let Some(entry) = &manifest.entry_binary
        && !paths.contains(entry)
    {
        return Err(UpdateError::MalformedMetadata(format!(
            "grdrpack entry_binary `{entry}` absent from files"
        )));
    }
    if let Some(sig) = &manifest.binary_signature_path
        && !paths.contains(sig)
    {
        return Err(UpdateError::MalformedMetadata(format!(
            "grdrpack binary_signature_path `{sig}` absent from files"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> GrdrPackBuildSpec {
        GrdrPackBuildSpec {
            pack_id: "guardrails-endpoint".into(),
            kind: PackKind::Binary,
            version: "1.2.3".into(),
            generation: 4,
            target_platform: Some("linux-x86_64".into()),
            entry_binary: Some("bin/grdr-daemon".into()),
            binary_signature_path: Some("bin/grdr-daemon.sig".into()),
            delta_base_sha256: None,
        }
    }

    #[test]
    fn pack_build_extract_preserves_modes_and_rejects_unmanifested_or_tamper() {
        let pack = build_grdrpack(
            &sample_spec(),
            &[
                ("bin/grdr-daemon".into(), 0o755, b"daemon-elf-v1".to_vec()),
                ("bin/grdr-daemon.sig".into(), 0o644, b"pgp-sig".to_vec()),
                ("bin/grdr-hook".into(), 0o755, b"hook-elf-v1".to_vec()),
            ],
        )
        .unwrap();

        let extracted = extract_and_verify_grdrpack(&pack).unwrap();
        assert_eq!(extracted.manifest.version, "1.2.3");
        assert_eq!(
            extracted.files.get("bin/grdr-daemon").map(|f| f.mode),
            Some(0o755)
        );
        assert_eq!(
            extracted
                .files
                .get("bin/grdr-hook")
                .map(|f| f.bytes.as_slice()),
            Some(b"hook-elf-v1".as_slice())
        );

        let mut tar =
            decode_tar(&decode_zstd_frame(&pack, max_pack_bytes().unwrap()).unwrap()).unwrap();
        tar.push(TarEntry {
            path: "bin/sneaky".into(),
            mode: 0o755,
            bytes: b"extra".to_vec(),
        });
        let tampered_pack =
            encode_zstd_frame(&encode_tar(&tar).unwrap(), max_pack_bytes().unwrap()).unwrap();
        assert!(extract_and_verify_grdrpack(&tampered_pack).is_err());
    }

    #[test]
    fn patch_from_delta_reconstructs_next_grdrpack() {
        let base_pack = build_grdrpack(
            &sample_spec(),
            &[
                (
                    "bin/grdr-daemon".into(),
                    0o755,
                    b"shared-segment-AAAA-BBBB-CCCC-0001".to_vec(),
                ),
                ("bin/grdr-daemon.sig".into(), 0o644, b"sig-v1".to_vec()),
            ],
        )
        .unwrap();

        let mut v2_spec = sample_spec();
        v2_spec.version = "1.2.4".into();
        v2_spec.generation = 5;
        v2_spec.delta_base_sha256 = Some(canonical_sha256(&base_pack));
        let target_pack = build_grdrpack(
            &v2_spec,
            &[
                (
                    "bin/grdr-daemon".into(),
                    0o755,
                    b"shared-segment-AAAA-BBBB-CCCC-0002".to_vec(),
                ),
                ("bin/grdr-daemon.sig".into(), 0o644, b"sig-v2".to_vec()),
            ],
        )
        .unwrap();

        let delta = encode_grdrpack_delta(&base_pack, &target_pack).unwrap();
        let extracted = reconstruct_delta_and_extract_grdrpack(&delta, &base_pack).unwrap();
        assert_eq!(extracted.manifest.version, "1.2.4");
        assert_eq!(extracted.manifest.generation, 5);
        assert!(reconstruct_delta_and_extract_grdrpack(&delta, b"wrong-base").is_err());
    }
}
