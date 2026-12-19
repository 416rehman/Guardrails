// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Two-phase resumable blob staging/promotion and `O_NOFOLLOW`-safe audit logging for `grdr server airgap import`.

use std::collections::BTreeSet;
use std::path::Path;

use grdr_blob::FilesystemBlobStore;
use grdr_ports::{BlobPort as _, SingleCtx, TenantCtx, TenantPath};
use grdr_update::{AirgapArtifact, UpdateError, canonical_sha256};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::airgap::AirgapCliError;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{
    append_regular_nofollow, atomic_write_bytes, ensure_safe_dir_all, path_exists_nofollow,
    read_bounded_regular,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadSessionStatus {
    InProgress,
    Completed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumableUploadState {
    pub session_id: String,
    pub bundle_sha256: String,
    pub status: UploadSessionStatus,
    pub uploaded_paths: BTreeSet<String>,
    pub total_entries: usize,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerImportAuditEntry {
    pub operator_id: String,
    pub org_id: String,
    pub bundle_id: String,
    pub bundle_version: String,
    pub manifest_sha256: String,
    pub root_fingerprint: String,
    pub terms_accepted_digest: String,
    pub imported_blobs: usize,
    pub resumed_skipped_blobs: usize,
    pub registry_images_staged: usize,
    pub freshness_vouch_issued: bool,
    pub outbound_requests: u64,
    pub imported_at: Timestamp,
}

pub struct BlobStagingPlan<'a> {
    pub blob_store_dir: &'a Path,
    pub state_dir: &'a Path,
    pub ctx: &'a SingleCtx,
    pub session_id: &'a str,
    pub bundle_version: &'a str,
    pub manifest_sha256: &'a str,
    pub artifacts: &'a [AirgapArtifact],
    pub pause_after_blobs: Option<usize>,
}

pub struct StagedUploadSession {
    pub imported_blobs: usize,
    pub resumed_skipped_blobs: usize,
    state: ResumableUploadState,
}

pub fn stage_bundle_blobs(
    plan: &BlobStagingPlan<'_>,
    now: Timestamp,
) -> Result<StagedUploadSession, AirgapCliError> {
    let BlobStagingPlan {
        blob_store_dir,
        state_dir,
        ctx,
        session_id,
        bundle_version,
        manifest_sha256,
        artifacts,
        pause_after_blobs,
    } = *plan;
    let blob_store = FilesystemBlobStore::open(blob_store_dir)
        .map_err(|e| io_err(blob_store_dir, &e.to_string()))?;
    let session_path = state_dir.join(format!("upload-{session_id}.json"));
    let mut upload_state = load_or_init_upload_state(
        &session_path,
        session_id,
        manifest_sha256,
        artifacts.len(),
        now,
    )?;

    let read_ctx = TenantCtx::Single(ctx.clone());
    let mut imported_blobs = 0usize;
    let mut resumed_skipped_blobs = 0usize;

    for item in artifacts {
        let staging_rel = format!("staging/{session_id}/{bundle_version}/{}", item.path);
        let staging_tp = TenantPath::parse(ctx, &staging_rel).map_err(|e| {
            AirgapCliError::InvalidInput(format!("staging tenant path `{staging_rel}`: {e}"))
        })?;
        let expected_sha = canonical_sha256(&item.bytes);

        if upload_state.uploaded_paths.contains(&item.path) {
            let existing_blob = blob_store
                .get(&read_ctx, &staging_tp)
                .map_err(|e| io_err(blob_store_dir, &e.to_string()))?;
            let Some(blob) = existing_blob else {
                return Err(UpdateError::ArtifactIntegrity {
                    target: staging_rel,
                    detail: "resumed staging blob missing from blob store".into(),
                }
                .into());
            };
            if canonical_sha256(&blob.bytes) != expected_sha {
                return Err(UpdateError::ArtifactIntegrity {
                    target: staging_rel,
                    detail: "resumed staging blob digest mismatch".into(),
                }
                .into());
            }
            resumed_skipped_blobs = resumed_skipped_blobs.saturating_add(1);
            continue;
        }

        blob_store
            .put(ctx, &staging_tp, &item.bytes)
            .map_err(|e| io_err(blob_store_dir, &e.to_string()))?;
        upload_state.uploaded_paths.insert(item.path.clone());
        upload_state.updated_at = Timestamp::now();
        imported_blobs = imported_blobs.saturating_add(1);
        persist_upload_state(&session_path, &upload_state)?;

        if let Some(limit) = pause_after_blobs
            && imported_blobs >= limit
        {
            return Err(AirgapCliError::InvalidInput(format!(
                "resumable upload paused at blob {imported_blobs} (staging only); resume with --resume-session {session_id}"
            )));
        }
    }

    Ok(StagedUploadSession {
        imported_blobs,
        resumed_skipped_blobs,
        state: upload_state,
    })
}

pub fn promote_staged_bundle_blobs(
    plan: &BlobStagingPlan<'_>,
    mut staged: StagedUploadSession,
) -> Result<(usize, usize), AirgapCliError> {
    let BlobStagingPlan {
        blob_store_dir,
        state_dir,
        ctx,
        session_id,
        bundle_version,
        artifacts,
        ..
    } = *plan;
    let blob_store = FilesystemBlobStore::open(blob_store_dir)
        .map_err(|e| io_err(blob_store_dir, &e.to_string()))?;
    let read_ctx = TenantCtx::Single(ctx.clone());
    let session_path = state_dir.join(format!("upload-{session_id}.json"));

    for item in artifacts {
        let staging_rel = format!("staging/{session_id}/{bundle_version}/{}", item.path);
        let final_rel = format!("bundles/{bundle_version}/{}", item.path);
        let staging_tp = TenantPath::parse(ctx, &staging_rel).map_err(|e| {
            AirgapCliError::InvalidInput(format!("staging tenant path `{staging_rel}`: {e}"))
        })?;
        let final_tp = TenantPath::parse(ctx, &final_rel).map_err(|e| {
            AirgapCliError::InvalidInput(format!("bundle tenant path `{final_rel}`: {e}"))
        })?;
        let expected_sha = canonical_sha256(&item.bytes);
        let staged_obj = blob_store
            .get(&read_ctx, &staging_tp)
            .map_err(|e| io_err(blob_store_dir, &e.to_string()))?
            .ok_or_else(|| UpdateError::ArtifactIntegrity {
                target: staging_rel.clone(),
                detail: "staged blob disappeared before promotion".into(),
            })?;
        if canonical_sha256(&staged_obj.bytes) != expected_sha {
            return Err(UpdateError::ArtifactIntegrity {
                target: staging_rel,
                detail: "staged blob digest changed before promotion".into(),
            }
            .into());
        }
        blob_store
            .put(ctx, &final_tp, &staged_obj.bytes)
            .map_err(|e| io_err(blob_store_dir, &e.to_string()))?;
    }

    staged.state.status = UploadSessionStatus::Completed;
    staged.state.updated_at = Timestamp::now();
    persist_upload_state(&session_path, &staged.state)?;

    Ok((staged.imported_blobs, staged.resumed_skipped_blobs))
}

fn load_or_init_upload_state(
    path: &Path,
    session_id: &str,
    bundle_sha256: &str,
    total_entries: usize,
    now: Timestamp,
) -> Result<ResumableUploadState, AirgapCliError> {
    if path_exists_nofollow(path).map_err(|e| io_err(path, &e.to_string()))? {
        let raw = read_bounded_regular(path, airgap_limits()?.max_resume_json_bytes)
            .map_err(|e| io_err(path, &e.to_string()))?;
        let state: ResumableUploadState = serde_json::from_slice(&raw)
            .map_err(|e| AirgapCliError::InvalidInput(format!("corrupt upload session: {e}")))?;
        if state.session_id != session_id
            || state.bundle_sha256 != bundle_sha256
            || state.total_entries != total_entries
        {
            return Err(UpdateError::MixAndMatchDetected(
                "resumable upload session identity, digest, or entry count mismatch".into(),
            )
            .into());
        }
        return Ok(state);
    }
    Ok(ResumableUploadState {
        session_id: session_id.to_owned(),
        bundle_sha256: bundle_sha256.to_owned(),
        status: UploadSessionStatus::InProgress,
        uploaded_paths: BTreeSet::new(),
        total_entries,
        updated_at: now,
    })
}

fn persist_upload_state(path: &Path, state: &ResumableUploadState) -> Result<(), AirgapCliError> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    atomic_write_bytes(path, &bytes, true).map_err(|e| io_err(path, &e.to_string()))
}

pub fn append_audit_entry(
    path: &Path,
    entry: &ServerImportAuditEntry,
) -> Result<(), AirgapCliError> {
    if let Some(parent) = path.parent() {
        ensure_safe_dir_all(parent, true).map_err(|e| io_err(parent, &e.to_string()))?;
    }
    let mut line =
        serde_json::to_string(entry).map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    line.push('\n');
    append_regular_nofollow(path, line.as_bytes()).map_err(|e| io_err(path, &e.to_string()))
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
        denied: false,
    }
}
