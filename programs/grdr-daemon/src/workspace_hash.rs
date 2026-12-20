// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Bounded streaming SHA-256 hashing and `ArtifactEntry` assembly for daemon workspace scans,
//! reusing shared helpers from `grdr-model` and `grdr-ports`.

use std::path::Path;

use grdr_crypto::{Sha256Hasher, encode_lower_hex};
use grdr_model::{
    ArtifactEntry, ArtifactRiskFlag, ArtifactScope, artifact_id, scrub_artifact_path, slugify_id,
};
use grdr_ports::artifact_scan::{CollectedFiles, TextRiskState, is_script_path};
use grdr_ports::{LocalFsPort, StreamReadOutcome};
use jiff::Timestamp;

use crate::workspace_artifacts::WsScanLimits;
use crate::workspace_routes::{WsRoute, WsScanMode};

pub(crate) fn collect_ws_skill_files(
    root: &Path,
    manifest: &Path,
    limits: WsScanLimits,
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
pub(crate) fn build_entry(
    route: &WsRoute,
    name: &str,
    disp_root: &Path,
    scan_root: &Path,
    collected: &CollectedFiles,
    item_key: Option<String>,
    link_target: Option<String>,
    emit_incomplete_on_empty: bool,
    device_name: &str,
    now: Timestamp,
    limits: WsScanLimits,
    fs: &dyn LocalFsPort,
) -> Option<ArtifactEntry> {
    let mut tree = Sha256Hasher::new();
    let mut total_bytes = 0u64;
    let mut mandatory_bytes = 0u64;
    let mandatory_budget = limits.manifest_max_bytes.saturating_add(limits.max_bytes);
    let mut file_count = 0usize;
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
        let rel = file
            .strip_prefix(scan_root)
            .ok()
            .and_then(|p| p.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(name)
            .replace('\\', "/");
        let mut leaf = Sha256Hasher::new();
        leaf.update(rel.as_bytes());
        leaf.update(b"\0");
        let mut risk = TextRiskState::default();
        let outcome =
            fs.stream_regular_file_chunks(file, max_for_file, limits.read_chunk_bytes, &mut |c| {
                leaf.update(c);
                risk.feed(c);
                Ok(())
            });
        let read = match outcome {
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
        total_bytes = total_bytes.saturating_add(read);
        if is_mandatory {
            mandatory_bytes = mandatory_bytes.saturating_add(read);
        }
        if total_bytes > limits.max_bytes {
            incomplete = true;
        }
        file_count = file_count.saturating_add(1);
        tree.update(rel.as_bytes());
        tree.update(&leaf.finalize_digest());
        if is_script_path(file) || risk.has_scripts {
            has_scripts = true;
        }
        broad_tools |= risk.broad_tools;
        bidi |= risk.bidi;
    }
    if file_count == 0 && !emit_incomplete_on_empty {
        return None;
    }
    if file_count == 0 {
        incomplete = true;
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
    let item = item_key.unwrap_or_else(|| match route.mode {
        WsScanMode::SingleFile => String::new(),
        _ => disp_root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
    });
    let agents: Vec<String> = route.source_agents.iter().cloned().collect();
    let source_agent = agents.first().cloned().unwrap_or_default();
    Some(ArtifactEntry {
        id: artifact_id(route.kind, ArtifactScope::Workspace, &route.rel_path, &item),
        name: name.to_owned(),
        kind: route.kind,
        kind_other: None,
        scope: ArtifactScope::Workspace,
        source_agent,
        source_agents: agents,
        path: scrub_artifact_path(&disp_root.to_string_lossy()),
        content_digest: encode_lower_hex(&tree.finalize_digest()),
        file_count,
        total_bytes,
        usage_count: 0,
        pinned: false,
        risk_flags,
        device_id: slugify_id(device_name, 32, "local-device"),
        device_name: device_name.to_owned(),
        user_id: None,
        parent_id: None,
        version: None,
        source_marketplace: None,
        enabled: None,
        link_target: link_target.map(|p| scrub_artifact_path(&p)),
        detected_at: now,
    })
}
