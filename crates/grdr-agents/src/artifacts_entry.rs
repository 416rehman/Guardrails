// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Builds one inventory entry: the Merkle digest of an artifact's files and the signals the
//! inspection pack raises on them.

use std::path::{Path, PathBuf};

use grdr_crypto::{Sha256Hasher, encode_lower_hex};
use grdr_model::{ArtifactEntry, slugify_id};

use crate::artifact_identity::artifact_id;
use crate::artifacts_scan::{ArtifactRouteSpec, ScanContext};
use crate::catalogue::ArtifactRouteMode;
use crate::inspection_engine::Inspection;
use crate::parse::display_path;
use crate::resolved_set::AgentSourced;

pub(crate) fn build_artifact_entry(
    ctx: &ScanContext<'_>,
    spec: &ArtifactRouteSpec,
    name: &str,
    root_path: &Path,
    files: &[PathBuf],
    warnings: &mut Vec<String>,
) -> Option<ArtifactEntry> {
    let bounds = ctx.inspection.bounds;
    let mut tree_hasher = Sha256Hasher::new();
    let mut total_bytes: u64 = 0;
    let mut file_count: usize = 0;
    let mut inspection = Inspection::default();

    for file in files {
        if file_count >= bounds.max_artifact_files {
            warnings.push(format!(
                "Artifact {name} exceeded file limit ({}); digest partial.",
                bounds.max_artifact_files
            ));
            break;
        }
        if !ctx.fs.is_regular_file_nofollow(file) {
            continue;
        }
        let remaining = bounds.max_artifact_bytes.saturating_sub(total_bytes);
        if remaining == 0 {
            warnings.push(format!(
                "Artifact {name} exceeded size limit ({}); digest partial.",
                bounds.max_artifact_bytes
            ));
            break;
        }
        let Ok(bytes) = ctx.fs.read_bounded_regular_bytes(file, remaining) else {
            warnings.push(format!(
                "Artifact {name} skipped oversized or unsafe file `{}`; digest partial.",
                display_path(file)
            ));
            continue;
        };
        total_bytes = total_bytes.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        file_count = file_count.saturating_add(1);

        let rel = file
            .strip_prefix(root_path)
            .ok()
            .and_then(|p| p.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(name)
            .replace('\\', "/");

        let rel_bytes = rel.as_bytes();
        let rel_len = u64::try_from(rel_bytes.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes();
        let content_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes();
        let mut leaf_hasher = Sha256Hasher::new();
        leaf_hasher.update(&rel_len);
        leaf_hasher.update(rel_bytes);
        leaf_hasher.update(&content_len);
        leaf_hasher.update(&bytes);
        let leaf_digest = leaf_hasher.finalize_digest();

        tree_hasher.update(&rel_len);
        tree_hasher.update(rel_bytes);
        tree_hasher.update(b"\0");
        tree_hasher.update(&leaf_digest);

        ctx.inspection.inspect_file(file, &bytes, &mut inspection);
    }

    if file_count == 0 {
        return None;
    }
    if inspection.unreadable_front_matter() {
        warnings.push(format!(
            "Artifact {name} has front matter that is not valid YAML; fell back to raw line inspection."
        ));
    }

    let item = match spec.mode {
        ArtifactRouteMode::File => String::new(),
        _ => root_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
    };
    let mut entry = ArtifactEntry {
        id: artifact_id(spec.kind, spec.scope, &spec.relative_path, &item),
        name: name.to_string(),
        kind: spec.kind,
        kind_other: None,
        scope: spec.scope,
        source_agent: String::new(),
        source_agents: Vec::new(),
        path: ctx.roots.wire(root_path),
        content_digest: encode_lower_hex(&tree_hasher.finalize_digest()),
        file_count,
        total_bytes,
        usage_count: 0,
        pinned: false,
        risk_signals: ctx.inspection.signals(&inspection),
        device_id: slugify_id(ctx.device_name, 32, "local-device"),
        device_name: ctx.device_name.to_string(),
        user_id: None,
        detected_at: ctx.now,
    };
    entry.set_source_agents(spec.source_agents.iter().cloned().collect());
    Some(entry)
}
