// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded file collection, streaming SHA-256 Merkle hashing, and text risk inspection.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use grdr_crypto::{Sha256Hasher, encode_lower_hex};
use jiff::Timestamp;

use grdr_model::{ArtifactEntry, ArtifactRiskFlag, slugify_id};
use grdr_ports::{LocalFsPort, RegularEntryKind, StreamReadOutcome};

use crate::artifact_identity::artifact_id;
use crate::artifacts_refs::extract_skill_references;
use crate::artifacts_scan::{
    ArtifactRouteSpec, ArtifactScanLimits, EntryMetadata, RouteScanMode, clean_display_path,
};
use crate::resolved_set::AgentSourced;

const SCRIPT_EXTENSIONS: &[&str] = &["sh", "ps1", "py", "js", "mjs", "bat", "cmd"];
const BROAD_TOOL_PATTERNS: &[&str] = &[
    "bash(*)",
    "allowed-tools: *",
    "allowed_tools: *",
    "dangerously-skip-permissions",
    "bypasspermissions",
    "tools: *",
];
const TEXT_OVERLAP_BYTES: usize = 128;

pub(crate) struct CollectedFiles {
    pub(crate) files: Vec<PathBuf>,
    pub(crate) mandatory: BTreeSet<PathBuf>,
    pub(crate) truncated: bool,
}

#[derive(Default)]
struct TextRiskState {
    has_scripts: bool,
    broad_tools: bool,
    bidi: bool,
    tail: Vec<u8>,
}

impl TextRiskState {
    fn feed(&mut self, chunk: &[u8]) {
        let mut window = Vec::with_capacity(self.tail.len().saturating_add(chunk.len()));
        window.extend_from_slice(&self.tail);
        window.extend_from_slice(chunk);
        scan_valid_utf8_spans(
            &window,
            &mut self.has_scripts,
            &mut self.broad_tools,
            &mut self.bidi,
        );
        let keep = window.len().min(TEXT_OVERLAP_BYTES);
        self.tail.clear();
        if let Some(suffix) = window.get(window.len().saturating_sub(keep)..) {
            self.tail.extend_from_slice(suffix);
        }
    }
}

pub(crate) fn collect_skill_files(
    root: &Path,
    manifest: &Path,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
) -> CollectedFiles {
    let refs = extract_skill_references(
        root,
        manifest,
        limits.manifest_max_bytes,
        limits.max_referenced_files,
        fs,
    );
    let mut mandatory = BTreeSet::new();
    mandatory.insert(manifest.to_path_buf());
    for file in refs.files {
        mandatory.insert(file);
    }
    let mut collected = collect_files_bounded(root, limits, fs);
    collected.truncated |= refs.truncated;
    for req in &mandatory {
        if !collected.files.contains(req) {
            collected.files.push(req.clone());
        }
    }
    collected.files.sort();
    collected.files.dedup();
    collected.mandatory = mandatory;
    collected
}

pub(crate) fn collect_files_bounded(
    root: &Path,
    limits: ArtifactScanLimits,
    fs: &dyn LocalFsPort,
) -> CollectedFiles {
    let mut all_files = Vec::new();
    let mut truncated = false;
    if !fs.is_regular_dir_nofollow(root) {
        return CollectedFiles {
            files: all_files,
            mandatory: BTreeSet::new(),
            truncated,
        };
    }
    let mut stack = vec![root.to_path_buf()];
    let mut seen_entries = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs.read_dir_entries(&dir) else {
            continue;
        };
        for path in entries {
            if seen_entries >= limits.max_dir_entries {
                truncated = true;
                stack.clear();
                break;
            }
            seen_entries = seen_entries.saturating_add(1);
            match fs.inspect_nofollow(&path) {
                Ok(RegularEntryKind::Dir) => stack.push(path),
                Ok(RegularEntryKind::File) => all_files.push(path),
                _ => {}
            }
        }
    }
    all_files.sort();
    if all_files.len() > limits.max_files {
        truncated = true;
        all_files.truncate(limits.max_files);
    }
    CollectedFiles {
        files: all_files,
        mandatory: BTreeSet::new(),
        truncated,
    }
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
            continue;
        }
        if !is_mandatory && total_bytes >= limits.max_bytes {
            incomplete = true;
            continue;
        }
        let remaining_bytes = limits.max_bytes.saturating_sub(total_bytes);
        let max_for_file = if is_mandatory {
            if total_bytes >= limits.max_bytes {
                incomplete = true;
            }
            limits.manifest_max_bytes.max(remaining_bytes)
        } else {
            remaining_bytes
        };
        let rel = file
            .strip_prefix(scan_root)
            .ok()
            .and_then(|p| p.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(name)
            .replace('\\', "/");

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
        if total_bytes > limits.max_bytes {
            incomplete = true;
        }
        file_count = file_count.saturating_add(1);
        tree_hasher.update(rel.as_bytes());
        tree_hasher.update(&leaf_hasher.finalize_digest());

        if is_script_path(file) || risk_state.has_scripts {
            has_scripts = true;
        }
        if risk_state.broad_tools {
            broad_tools = true;
        }
        if risk_state.bidi {
            bidi = true;
        }
    }

    if file_count == 0 {
        return None;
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
        path: clean_display_path(display_root),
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
        link_target: meta.link_target,
        detected_at: now,
    };
    entry.set_source_agents(spec.source_agents.iter().cloned().collect());
    Some(entry)
}

fn is_script_path(file: &Path) -> bool {
    file.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| {
            SCRIPT_EXTENSIONS
                .iter()
                .any(|candidate| ext.eq_ignore_ascii_case(candidate))
        })
}

fn scan_valid_utf8_spans(
    bytes: &[u8],
    has_scripts: &mut bool,
    broad_tools: &mut bool,
    bidi: &mut bool,
) {
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                inspect_text_risks(valid, has_scripts, broad_tools, bidi);
                break;
            }
            Err(err) => {
                let good = err.valid_up_to();
                if let Some(prefix) = rest.get(..good).and_then(|s| std::str::from_utf8(s).ok()) {
                    inspect_text_risks(prefix, has_scripts, broad_tools, bidi);
                }
                let skip =
                    good.saturating_add(err.error_len().unwrap_or(rest.len().saturating_sub(good)));
                rest = rest.get(skip..).unwrap_or(&[]);
            }
        }
    }
}

fn inspect_text_risks(text: &str, has_scripts: &mut bool, broad_tools: &mut bool, bidi: &mut bool) {
    if !*bidi && contains_bidi_control(text) {
        *bidi = true;
    }
    let lower = text.to_ascii_lowercase();
    if !*broad_tools && BROAD_TOOL_PATTERNS.iter().any(|pat| lower.contains(pat)) {
        *broad_tools = true;
    }
    if !*has_scripts
        && (lower.contains("```bash") || lower.contains("```sh") || lower.contains("```powershell"))
    {
        *has_scripts = true;
    }
}

fn contains_bidi_control(text: &str) -> bool {
    text.chars().any(|ch| {
        matches!(
            ch,
            '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
    })
}
