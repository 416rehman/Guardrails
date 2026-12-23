// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::tuf_types::{SnapshotMetadata, TargetsMetadata, canonical_json, canonical_sha256};

pub const DEFAULT_PLATFORM_MARKERS: &[&str] = &[
    "linux-amd64",
    "linux-arm64",
    "linux-x86_64",
    "linux-aarch64",
    "windows-amd64",
    "windows-arm64",
    "darwin-amd64",
    "darwin-arm64",
    "macos-universal",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MirrorExportKind {
    Delta,
    Content,
    Metadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorExportPlan {
    pub kind: MirrorExportKind,
    pub base_snapshot_sha256: Option<String>,
    pub target_snapshot_sha256: String,
    pub included_metadata_paths: Vec<String>,
    pub included_paths: Vec<String>,
    pub skipped_unchanged_count: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorConvergenceReport {
    pub expected_count: usize,
    pub converged_count: usize,
    pub missing_paths: Vec<String>,
    pub mismatched_paths: Vec<String>,
    pub fully_converged: bool,
}

pub fn plan_mirror_export(
    kind: MirrorExportKind,
    base_snapshot_sha256: Option<&str>,
    available_base_snapshots: &BTreeSet<String>,
    base_target_digests: Option<&BTreeMap<String, String>>,
    snapshot: &SnapshotMetadata,
    targets: &TargetsMetadata,
    metadata_paths: &[(&str, u64)],
) -> Result<MirrorExportPlan, UpdateError> {
    let snap_bytes = canonical_json(snapshot)?;
    let target_snapshot_sha256 = canonical_sha256(&snap_bytes);
    let mut included_metadata_paths = Vec::new();
    let mut included_paths = Vec::new();
    let mut skipped_unchanged_count = 0usize;
    let mut total_bytes: u64 = 0;

    for (path, len) in metadata_paths {
        included_metadata_paths.push((*path).to_owned());
        total_bytes = total_bytes.saturating_add(*len);
    }

    match kind {
        MirrorExportKind::Delta => {
            let Some(base) = base_snapshot_sha256 else {
                return Err(UpdateError::ArtifactIntegrity {
                    target: "mirror-export::delta".into(),
                    detail: "delta export requires --base snapshot digest".into(),
                });
            };
            if !available_base_snapshots.contains(base) {
                return Err(UpdateError::ArtifactIntegrity {
                    target: base.to_owned(),
                    detail: format!("missing base snapshot digest `{base}` for delta export"),
                });
            }
            let Some(base_map) = base_target_digests else {
                return Err(UpdateError::ArtifactIntegrity {
                    target: base.to_owned(),
                    detail: format!(
                        "missing base snapshot target digest map for `{base}` delta diff"
                    ),
                });
            };
            for (path, desc) in &targets.targets {
                if base_map.get(path) == Some(&desc.sha256) {
                    skipped_unchanged_count = skipped_unchanged_count.saturating_add(1);
                    continue;
                }
                included_paths.push(path.clone());
                total_bytes = total_bytes.saturating_add(desc.length);
            }
        }
        MirrorExportKind::Content => {
            for (path, desc) in &targets.targets {
                included_paths.push(path.clone());
                total_bytes = total_bytes.saturating_add(desc.length);
            }
        }
        MirrorExportKind::Metadata => {}
    }

    Ok(MirrorExportPlan {
        kind,
        base_snapshot_sha256: base_snapshot_sha256.map(ToOwned::to_owned),
        target_snapshot_sha256,
        included_metadata_paths,
        included_paths,
        skipped_unchanged_count,
        total_bytes,
    })
}

#[must_use]
pub fn evaluate_mirror_convergence(
    targets: &TargetsMetadata,
    synced_digests: &BTreeMap<String, String>,
) -> MirrorConvergenceReport {
    evaluate_mirror_convergence_scoped(targets, synced_digests, &[])
}

#[must_use]
pub fn evaluate_mirror_convergence_scoped(
    targets: &TargetsMetadata,
    synced_digests: &BTreeMap<String, String>,
    platforms: &[String],
) -> MirrorConvergenceReport {
    let mut missing_paths = Vec::new();
    let mut mismatched_paths = Vec::new();
    let mut converged_count: usize = 0;
    let mut expected_count: usize = 0;

    for (path, desc) in &targets.targets {
        if !target_matches_platforms(path, platforms) {
            continue;
        }
        expected_count = expected_count.saturating_add(1);
        match synced_digests.get(path) {
            None => missing_paths.push(path.clone()),
            Some(sha) if sha != &desc.sha256 => mismatched_paths.push(path.clone()),
            Some(_) => converged_count = converged_count.saturating_add(1),
        }
    }

    let fully_converged = missing_paths.is_empty() && mismatched_paths.is_empty();
    MirrorConvergenceReport {
        expected_count,
        converged_count,
        missing_paths,
        mismatched_paths,
        fully_converged,
    }
}

/// TUF consistent-snapshot file name: the target's SHA-256 is prefixed to its file name, so one
/// path can hold several versions side by side and a partial sync never replaces served bytes.
pub fn consistent_target_path(rel_path: &str, sha256: &str) -> Result<String, UpdateError> {
    let digest_ok = sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit());
    if !digest_ok || !is_safe_relative_path(rel_path) {
        return Err(UpdateError::MalformedMetadata(format!(
            "target `{rel_path}` has an unsafe path or a malformed sha256"
        )));
    }
    Ok(match rel_path.rsplit_once('/') {
        Some((dir, file)) => format!("{dir}/{sha256}.{file}"),
        None => format!("{sha256}.{rel_path}"),
    })
}

/// Validate a relative path read from signed metadata, a delta, or IPC staging before
/// joining it under a staging or cache directory.
pub fn validate_staged_rel_path(path: &str) -> Result<(), UpdateError> {
    if path.is_empty()
        || path.len() > 250
        || path.starts_with('/')
        || path.contains(['\\', ':'])
        || path.chars().any(char::is_control)
        || !path.split('/').all(is_safe_path_segment)
    {
        return Err(UpdateError::MalformedMetadata(format!(
            "unsafe staged relative path `{path}`"
        )));
    }
    Ok(())
}

fn is_symlink_or_reparse_meta(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn check_non_symlink_dir(
    path: &std::path::Path,
    meta: &std::fs::Metadata,
) -> Result<(), UpdateError> {
    if is_symlink_or_reparse_meta(meta) || !meta.is_dir() {
        return Err(UpdateError::MalformedMetadata(format!(
            "refusing symlink or non-directory staging component `{}`",
            path.display()
        )));
    }
    Ok(())
}

fn verify_non_symlink_dir(path: &std::path::Path) -> Result<(), UpdateError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        UpdateError::MalformedMetadata(format!("stat staging dir `{}`: {e}", path.display()))
    })?;
    check_non_symlink_dir(path, &meta)
}

/// Validates `rel` and creates parent directories under `root` component-by-component,
/// checking `symlink_metadata` on `root` and every segment before creating or descending.
pub fn ensure_staged_rel_parent_dir(root: &std::path::Path, rel: &str) -> Result<(), UpdateError> {
    validate_staged_rel_path(rel)?;
    verify_non_symlink_dir(root)?;
    let mut segments: Vec<&str> = rel.split('/').collect();
    segments.pop();
    let mut cur = root.to_path_buf();
    for seg in segments {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => check_non_symlink_dir(&cur, &meta)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::fs::create_dir(&cur) {
                Ok(()) => {
                    verify_non_symlink_dir(&cur)?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt as _;
                        std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o700))
                            .map_err(|pe| {
                                UpdateError::MalformedMetadata(format!(
                                    "chmod staging dir `{}`: {pe}",
                                    cur.display()
                                ))
                            })?;
                    }
                }
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                    verify_non_symlink_dir(&cur)?;
                }
                Err(ce) => {
                    return Err(UpdateError::MalformedMetadata(format!(
                        "create staging dir `{}`: {ce}",
                        cur.display()
                    )));
                }
            },
            Err(e) => {
                return Err(UpdateError::MalformedMetadata(format!(
                    "stat staging dir `{}`: {e}",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

/// The one rule for a path that is read from signed metadata or an archive and joined under a
/// directory: relative, forward slashes, no empty, `.` or `..` segment, no drive, no control byte,
/// no trailing dot/space, and no Windows reserved device name.
#[must_use]
pub fn is_safe_relative_path(path: &str) -> bool {
    validate_staged_rel_path(path).is_ok()
}

fn is_safe_path_segment(segment: &str) -> bool {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.ends_with('.')
        || segment.ends_with(' ')
    {
        return false;
    }
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

#[must_use]
pub fn target_matches_platforms(rel_path: &str, platforms: &[String]) -> bool {
    if platforms.is_empty() {
        return true;
    }
    let mentions_platform = DEFAULT_PLATFORM_MARKERS
        .iter()
        .any(|marker| rel_path.contains(marker));
    if !mentions_platform {
        return true;
    }
    platforms.iter().any(|p| rel_path.contains(p.as_str()))
}

#[cfg(test)]
mod consistent_path_tests {
    use super::consistent_target_path;

    #[test]
    fn names_are_prefixed_and_unsafe_input_is_refused() {
        let sha = "ab".repeat(32);
        assert_eq!(
            consistent_target_path("p/f.json", &sha).unwrap(),
            format!("p/{sha}.f.json")
        );
        for bad in ["", "/abs", "p/../x", "p//x", "p\\x", "c:/x", "./x"] {
            assert!(consistent_target_path(bad, &sha).is_err(), "{bad}");
        }
        assert!(consistent_target_path("p/f.json", "not-hex").is_err());
    }
}
