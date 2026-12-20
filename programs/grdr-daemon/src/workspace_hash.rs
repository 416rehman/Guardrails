// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Bounded file collection, streaming SHA-256 hashing, and `ArtifactEntry` assembly for
//! daemon workspace artifact scans.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use grdr_crypto::{Sha256Hasher, encode_lower_hex};
use grdr_model::{ArtifactEntry, ArtifactRiskFlag, ArtifactScope, slugify_id};
use grdr_ports::{LocalFsPort, RegularEntryKind, StreamReadOutcome};
use jiff::Timestamp;

use crate::p8_scrub::scrub_p8_text;
use crate::workspace_artifacts::WsScanLimits;
use crate::workspace_routes::{
    TextRiskState, WsRoute, WsScanMode, artifact_id, clean_path, extract_skill_references,
};

const SCRIPT_EXTENSIONS: &[&str] = &["sh", "ps1", "py", "js", "mjs", "bat", "cmd"];

pub(crate) struct CollectedWsFiles {
    pub(crate) files: Vec<PathBuf>,
    pub(crate) mandatory: BTreeSet<PathBuf>,
    pub(crate) truncated: bool,
}

pub(crate) fn collect_skill_files(
    root: &Path,
    manifest: &Path,
    limits: WsScanLimits,
    fs: &dyn LocalFsPort,
) -> CollectedWsFiles {
    let (refs, refs_truncated) = extract_skill_references(
        root,
        manifest,
        limits.manifest_max_bytes,
        limits.max_referenced_files,
        fs,
    );
    let mut mandatory = BTreeSet::new();
    mandatory.insert(manifest.to_path_buf());
    for file in refs {
        mandatory.insert(file);
    }
    let mut files = Vec::new();
    let mut truncated = refs_truncated;
    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs.read_dir_entries(&dir) else {
            continue;
        };
        for path in entries {
            if seen >= limits.max_dir_entries {
                truncated = true;
                stack.clear();
                break;
            }
            seen = seen.saturating_add(1);
            match fs.inspect_nofollow(&path) {
                Ok(RegularEntryKind::Dir) => stack.push(path),
                Ok(RegularEntryKind::File) => files.push(path),
                _ => {}
            }
        }
    }
    files.sort();
    if files.len() > limits.max_files {
        truncated = true;
        files.truncate(limits.max_files);
    }
    for req in &mandatory {
        if !files.contains(req) {
            files.push(req.clone());
        }
    }
    files.sort();
    files.dedup();
    CollectedWsFiles {
        files,
        mandatory,
        truncated,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_entry(
    route: &WsRoute,
    name: &str,
    disp_root: &Path,
    scan_root: &Path,
    collected: &CollectedWsFiles,
    item_key: Option<String>,
    link_target: Option<String>,
    device_name: &str,
    now: Timestamp,
    limits: WsScanLimits,
    fs: &dyn LocalFsPort,
) -> Option<ArtifactEntry> {
    let mut tree = Sha256Hasher::new();
    let mut total_bytes = 0u64;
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
            continue;
        }
        if !is_mandatory && total_bytes >= limits.max_bytes {
            incomplete = true;
            continue;
        }
        let remaining = limits.max_bytes.saturating_sub(total_bytes);
        let max_for_file = if is_mandatory {
            if total_bytes >= limits.max_bytes {
                incomplete = true;
            }
            limits.manifest_max_bytes.max(remaining)
        } else {
            remaining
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
        if total_bytes > limits.max_bytes {
            incomplete = true;
        }
        file_count = file_count.saturating_add(1);
        tree.update(rel.as_bytes());
        tree.update(&leaf.finalize_digest());
        if file
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| SCRIPT_EXTENSIONS.iter().any(|c| e.eq_ignore_ascii_case(c)))
            || risk.has_scripts
        {
            has_scripts = true;
        }
        broad_tools |= risk.broad_tools;
        bidi |= risk.bidi;
    }
    if file_count == 0 {
        return None;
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
        path: scrub_p8_text(&clean_path(disp_root)),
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
        link_target: link_target.map(|p| scrub_p8_text(&p)),
        detected_at: now,
    })
}
