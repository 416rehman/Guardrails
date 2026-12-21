// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded streaming SHA-256 Merkle hashing, inspection-pack evaluation, and `ArtifactEntry`
//! assembly using shared `grdr-ports` helpers.

use std::path::Path;

use grdr_crypto::{Sha256Hasher, encode_lower_hex};
use grdr_model::{ArtifactEntry, scrub_artifact_path, slugify_id};
pub(crate) use grdr_ports::artifact_scan::{CollectedFiles, collect_files_bounded};
use grdr_ports::{LocalFsPort, MAX_ARTIFACT_WALK_DEPTH, StreamReadOutcome};

use crate::artifact_identity::artifact_id;
use crate::artifacts_scan::{
    ArtifactRouteSpec, ArtifactScanLimits, EntryMetadata, ScanContext, scrubbed_warning_path,
};
use crate::catalogue::ArtifactRouteMode;
use crate::inspection_engine::Inspection;
use crate::resolved_set::AgentSourced;

pub(crate) fn collect_skill_files(
    root: &Path,
    manifest: &Path,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
) -> CollectedFiles {
    grdr_ports::artifact_scan::collect_skill_files(
        root,
        manifest,
        limits.manifest_max_bytes,
        limits.max_referenced_files,
        limits.max_files,
        limits.max_dir_entries,
        fs,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_artifact_entry(
    ctx: &ScanContext<'_>,
    spec: &ArtifactRouteSpec,
    name: &str,
    display_root: &Path,
    scan_root: &Path,
    collected: &CollectedFiles,
    meta: EntryMetadata,
    warnings: &mut Vec<String>,
) -> Option<ArtifactEntry> {
    let limits = ctx.limits;
    let max_bytes = limits
        .max_bytes
        .min(ctx.inspection.bounds.max_artifact_bytes);
    let max_files = limits
        .max_files
        .min(ctx.inspection.bounds.max_artifact_files);
    let fs = ctx.fs;
    let mut tree_hasher = Sha256Hasher::new();
    let mut total_bytes: u64 = 0;
    let mut mandatory_bytes: u64 = 0;
    let mandatory_budget = limits.manifest_max_bytes.saturating_add(max_bytes);
    let mut file_count: usize = 0;
    let mut inspection = Inspection::default();
    let mut incomplete = collected.truncated;

    for file in &collected.files {
        let is_mandatory = collected.mandatory.contains(file);
        if !is_mandatory && file_count >= max_files {
            incomplete = true;
            continue;
        }
        if !fs.is_regular_file_nofollow(file) {
            incomplete = true;
            continue;
        }
        let max_for_file = if is_mandatory {
            if mandatory_bytes >= mandatory_budget {
                incomplete = true;
                continue;
            }
            if total_bytes >= max_bytes {
                incomplete = true;
            }
            limits
                .manifest_max_bytes
                .min(mandatory_budget.saturating_sub(mandatory_bytes))
        } else {
            if total_bytes >= max_bytes {
                incomplete = true;
                continue;
            }
            max_bytes.saturating_sub(total_bytes)
        };
        let rel = relative_file_label(file, scan_root, name);
        let mut leaf_hasher = Sha256Hasher::new();
        leaf_hasher.update(rel.as_bytes());
        leaf_hasher.update(b"\0");
        let inspect_cap = usize::try_from(max_for_file).unwrap_or(usize::MAX);
        let mut inspect_bytes = Vec::new();
        let outcome = fs.stream_regular_file_chunks(
            file,
            max_for_file,
            limits.read_chunk_bytes,
            &mut |chunk| {
                leaf_hasher.update(chunk);
                let room = inspect_cap.saturating_sub(inspect_bytes.len());
                if room > 0 {
                    let take = chunk.len().min(room);
                    if let Some(slice) = chunk.get(..take) {
                        inspect_bytes.extend_from_slice(slice);
                    }
                }
                Ok(())
            },
        );
        let bytes_read = match outcome {
            Ok(StreamReadOutcome::Complete(n)) => n,
            Ok(StreamReadOutcome::Truncated(_)) | Err(_) => {
                incomplete = true;
                warnings.push(format!(
                    "Artifact {name} skipped oversized or unsafe file `{}`; digest partial.",
                    scrubbed_warning_path(file)
                ));
                continue;
            }
        };
        total_bytes = total_bytes.saturating_add(bytes_read);
        if is_mandatory {
            mandatory_bytes = mandatory_bytes.saturating_add(bytes_read);
        }
        if total_bytes > max_bytes {
            incomplete = true;
        }
        file_count = file_count.saturating_add(1);
        tree_hasher.update(rel.as_bytes());
        tree_hasher.update(&leaf_hasher.finalize_digest());
        ctx.inspection
            .inspect_file(file, &inspect_bytes, &mut inspection);
    }

    if file_count == 0 && !meta.emit_incomplete_on_empty {
        return None;
    }
    if file_count == 0 {
        incomplete = true;
    }
    if collected.depth_exceeded {
        warnings.push(format!(
            "Artifact directory `{}` exceeded max walk depth ({MAX_ARTIFACT_WALK_DEPTH}); digest partial.",
            scrubbed_warning_path(scan_root)
        ));
    }
    if incomplete {
        warnings.push(format!(
            "Artifact {name} scan incomplete; reached discovery bound."
        ));
    }
    if inspection.unreadable_front_matter() {
        warnings.push(format!(
            "Artifact {name} has front matter that is not valid YAML; fell back to raw line inspection."
        ));
    }

    let item = meta.item_key.unwrap_or_else(|| match spec.mode {
        ArtifactRouteMode::File => String::new(),
        _ => display_root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
    });
    let id = artifact_id(spec.kind, spec.scope, &spec.relative_path, &item);

    let mut entry = ArtifactEntry {
        id,
        name: name.to_string(),
        kind: spec.kind,
        kind_other: meta.kind_other,
        scope: spec.scope,
        source_agent: String::new(),
        source_agents: Vec::new(),
        path: scrub_artifact_path(&display_root.to_string_lossy()),
        content_digest: encode_lower_hex(&tree_hasher.finalize_digest()),
        file_count,
        total_bytes,
        usage_count: 0,
        pinned: false,
        risk_signals: ctx.inspection.signals(&inspection),
        device_id: slugify_id(ctx.device_name, 32, "local-device"),
        device_name: ctx.device_name.to_string(),
        user_id: None,
        parent_id: meta.parent_id,
        version: meta.version,
        source_marketplace: meta.source_marketplace,
        enabled: meta.enabled,
        link_target: meta.link_target.map(|p| scrub_artifact_path(&p)),
        scan_incomplete: incomplete,
        detected_at: ctx.now,
    };
    entry.set_source_agents(spec.source_agents.iter().cloned().collect());
    Some(entry)
}

fn relative_file_label(file: &Path, scan_root: &Path, fallback: &str) -> String {
    file.strip_prefix(scan_root)
        .ok()
        .and_then(|p| p.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .replace('\\', "/")
}
