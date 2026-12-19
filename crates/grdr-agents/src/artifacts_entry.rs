// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Builds one inventory entry: the Merkle digest of an artifact's files and the signals the
//! inspection pack raises on them.

use std::path::{Path, PathBuf};

use grdr_crypto::{Sha256Hasher, encode_lower_hex};
use grdr_model::{ArtifactEntry, slugify_id};

use crate::artifact_tables::{kind_row, scope_row};
use crate::artifacts_scan::{ArtifactRouteSpec, ScanContext};
use crate::inspection_engine::Inspection;
use crate::parse::display_path;

pub(crate) fn build_artifact_entry(
    ctx: &ScanContext<'_>,
    spec: &ArtifactRouteSpec,
    name: &str,
    root_path: &Path,
    files: &[PathBuf],
    warnings: &mut Vec<String>,
) -> Option<ArtifactEntry> {
    let (_, kind_tag) = kind_row(spec.kind)?;
    let (_, scope_tag) = scope_row(spec.scope)?;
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
        let Ok(bytes) = ctx.fs.read_bounded_regular_bytes(file, remaining) else {
            warnings.push(format!(
                "Artifact {name} exceeded size limit or unsafe file skipped."
            ));
            break;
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

        let mut leaf_hasher = Sha256Hasher::new();
        leaf_hasher.update(rel.as_bytes());
        leaf_hasher.update(b"\0");
        leaf_hasher.update(&bytes);
        let leaf_digest = leaf_hasher.finalize_digest();

        tree_hasher.update(rel.as_bytes());
        tree_hasher.update(&leaf_digest);

        ctx.inspection.inspect_file(file, &bytes, &mut inspection);
    }

    if file_count == 0 {
        return None;
    }
    if inspection.unreadable_front_matter() {
        warnings.push(format!(
            "Artifact {name} has front matter that is not valid YAML; only its text was inspected."
        ));
    }

    Some(ArtifactEntry {
        id: format!(
            "art_{kind_tag}_{scope_tag}_{}",
            slugify_id(name, 36, "artifact")
        ),
        name: name.to_string(),
        kind: spec.kind,
        kind_other: None,
        scope: spec.scope,
        source_agent: spec.source_agent.to_string(),
        path: display_path(root_path),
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
    })
}
