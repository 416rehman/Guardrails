// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded streaming SHA-256 Merkle hashing and `ArtifactEntry` assembly using shared
//! `grdr-ports` helpers.

use std::path::Path;

use grdr_crypto::{Sha256Hasher, encode_lower_hex};
use jiff::Timestamp;

use grdr_model::{ArtifactEntry, ArtifactRiskFlag, scrub_artifact_path, slugify_id};
pub(crate) use grdr_ports::artifact_scan::{CollectedFiles, collect_files_bounded};
use grdr_ports::artifact_scan::{TextRiskState, is_script_path};
use grdr_ports::{LocalFsPort, StreamReadOutcome};

use crate::artifact_identity::artifact_id;
use crate::artifacts_scan::{ArtifactRouteSpec, ArtifactScanLimits, EntryMetadata, RouteScanMode};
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
    spec: &ArtifactRouteSpec,
    name: &str,
    display_root: &Path,
    scan_root: &Path,
    collected: &CollectedFiles,
    meta: EntryMetadata,
    device_name: &str,
    now: Timestamp,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
    warnings: &mut Vec<String>,
) -> Option<ArtifactEntry> {
    let mut tree_hasher = Sha256Hasher::new();
    let mut total_bytes: u64 = 0;
    let mut mandatory_bytes: u64 = 0;
    let mandatory_budget = limits.manifest_max_bytes.saturating_add(limits.max_bytes);
    let mut file_count: usize = 0;
    let mut has_scripts = false;
    let mut broad_tools = false;
    let mut bidi = false;
    let mut incomplete = collected.truncated;

    for file in &collected.files {
        let is_mandatory = collected.mandatory.contains(file);
        if !is_mandatory && file_count >= limits.max_files {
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
            if total_bytes >= limits.max_bytes {
                incomplete = true;
            }
            limits
                .manifest_max_bytes
                .min(mandatory_budget.saturating_sub(mandatory_bytes))
        } else {
            if total_bytes >= limits.max_bytes {
                incomplete = true;
                continue;
            }
            limits.max_bytes.saturating_sub(total_bytes)
        };
        let rel = relative_file_label(file, scan_root, name);
        let mut leaf_hasher = Sha256Hasher::new();
        leaf_hasher.update(rel.as_bytes());
        leaf_hasher.update(b"\0");
        let mut risk_state = TextRiskState::default();
        let outcome = fs.stream_regular_file_chunks(
            file,
            max_for_file,
            limits.read_chunk_bytes,
            &mut |chunk| {
                leaf_hasher.update(chunk);
                risk_state.feed(chunk);
                Ok(())
            },
        );
        let bytes_read = match outcome {
            Ok(StreamReadOutcome::Complete(n)) => n,
            Ok(StreamReadOutcome::Truncated(n)) => {
                incomplete = true;
                n
            }
            Err(_) => {
                incomplete = true;
                continue;
            }
        };
        total_bytes = total_bytes.saturating_add(bytes_read);
        if is_mandatory {
            mandatory_bytes = mandatory_bytes.saturating_add(bytes_read);
        }
        if total_bytes > limits.max_bytes {
            incomplete = true;
        }
        file_count = file_count.saturating_add(1);
        tree_hasher.update(rel.as_bytes());
        tree_hasher.update(&leaf_hasher.finalize_digest());
        if is_script_path(file) || risk_state.has_scripts {
            has_scripts = true;
        }
        broad_tools |= risk_state.broad_tools;
        bidi |= risk_state.bidi;
    }

    if file_count == 0 && !meta.emit_incomplete_on_empty {
        return None;
    }
    if file_count == 0 {
        incomplete = true;
    }
    if incomplete {
        warnings.push(format!(
            "Artifact {name} scan incomplete; reached discovery bound."
        ));
    }

    let mut risk_flags = Vec::new();
    if has_scripts {
        risk_flags.push(ArtifactRiskFlag::HasScripts);
    }
    if broad_tools {
        risk_flags.push(ArtifactRiskFlag::RequestsBroadTools);
    }
    if bidi {
        risk_flags.push(ArtifactRiskFlag::BidiObfuscation);
    }
    if incomplete {
        risk_flags.push(ArtifactRiskFlag::ScanIncomplete);
    }

    let item = meta.item_key.unwrap_or_else(|| match spec.mode {
        RouteScanMode::SingleFile => String::new(),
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
        risk_flags,
        device_id: slugify_id(device_name, 32, "local-device"),
        device_name: device_name.to_string(),
        user_id: None,
        parent_id: meta.parent_id,
        version: meta.version,
        source_marketplace: meta.source_marketplace,
        enabled: meta.enabled,
        link_target: meta.link_target.map(|p| scrub_artifact_path(&p)),
        detected_at: now,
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
