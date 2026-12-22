// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Two-phase resumable blob staging/promotion and `O_NOFOLLOW`-safe audit logging for `grdr server airgap import`.

use std::collections::BTreeSet;
use std::path::Path;

use grdr_blob::FilesystemBlobStore;
use grdr_ports::{SingleCtx, TenantCtx, TenantPath};
use grdr_update::{AirgapArtifactDigest, UpdateError};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::airgap::AirgapCliError;
use crate::airgap_limits::airgap_limits;
use crate::airgap_stream::{BundleSource, MemberReader, MemberSink, replay_members};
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
    pub source: &'a BundleSource,
    pub artifacts: &'a [AirgapArtifactDigest],
    pub manifest_sha256: &'a str,
    pub pause_after_blobs: Option<usize>,
}

pub struct StagedUploadSession {
    pub imported_blobs: usize,
    pub resumed_skipped_blobs: usize,
    state: ResumableUploadState,
}

pub struct PromotedUploadSession {
    pub imported_blobs: usize,
    pub resumed_skipped_blobs: usize,
    session_path: std::path::PathBuf,
    state: ResumableUploadState,
}

impl PromotedUploadSession {
    pub fn mark_completed(mut self) -> Result<(), AirgapCliError> {
        self.state.status = UploadSessionStatus::Completed;
        self.state.updated_at = Timestamp::now();
        persist_upload_state(&self.session_path, &self.state)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredObject {
    Missing,
    Matches,
    Differs,
}

struct BlobStageSink<'a> {
    store: FilesystemBlobStore,
    store_dir: &'a Path,
    ctx: &'a SingleCtx,
    read_ctx: TenantCtx,
    session_id: &'a str,
    bundle_version: &'a str,
    session_path: std::path::PathBuf,
    state: ResumableUploadState,
    chunk_bytes: usize,
    pause_after_blobs: Option<usize>,
    imported_blobs: usize,
    resumed_skipped_blobs: usize,
}

impl BlobStageSink<'_> {
    fn staging_path(&self, member: &str) -> Result<(String, TenantPath), AirgapCliError> {
        tenant_path(
            self.ctx,
            &format!(
                "staging/{}/{}/{member}",
                self.session_id, self.bundle_version
            ),
        )
    }

    fn final_state(
        &self,
        member: &str,
        expected: &AirgapArtifactDigest,
    ) -> Result<StoredObject, AirgapCliError> {
        let (_, final_tp) = tenant_path(
            self.ctx,
            &format!("bundles/{}/{member}", self.bundle_version),
        )?;
        stored_state(
            &self.store,
            &self.read_ctx,
            &final_tp,
            expected,
            self.chunk_bytes,
        )
    }

    fn io(&self, detail: &impl ToString) -> AirgapCliError {
        io_err(self.store_dir, &detail.to_string())
    }
}

impl MemberSink for BlobStageSink<'_> {
    fn wants(&self, _path: &str) -> bool {
        true
    }

    fn accept(&mut self, member: &mut MemberReader<'_>) -> Result<(), AirgapCliError> {
        let path = member.path().to_owned();
        let (staging_rel, staging_tp) = self.staging_path(&path)?;
        if self.state.uploaded_paths.contains(&path) {
            let staged = stored_state(
                &self.store,
                &self.read_ctx,
                &staging_tp,
                member.expected(),
                self.chunk_bytes,
            )?;
            let promoted_already = staged == StoredObject::Missing
                && self.final_state(&path, member.expected())? == StoredObject::Matches;
            if staged != StoredObject::Matches && !promoted_already {
                let detail = match staged {
                    StoredObject::Missing => "resumed staging blob missing from blob store",
                    _ => "resumed staging blob digest mismatch",
                };
                return Err(UpdateError::ArtifactIntegrity {
                    target: staging_rel,
                    detail: detail.into(),
                }
                .into());
            }
            self.resumed_skipped_blobs = self.resumed_skipped_blobs.saturating_add(1);
            return Ok(());
        }

        let staged = self
            .store
            .stage_stream(self.ctx, &staging_tp, member, self.chunk_bytes)
            .map_err(|e| self.io(&e))?;
        if let Err(mismatch) = member.verify_complete() {
            return Err(match staged.discard() {
                Ok(()) => mismatch,
                Err(rm_err) => match mismatch {
                    AirgapCliError::Update(UpdateError::ArtifactIntegrity { target, detail }) => {
                        UpdateError::ArtifactIntegrity {
                            target,
                            detail: format!("{detail}; staging cleanup failed: {rm_err}"),
                        }
                        .into()
                    }
                    AirgapCliError::Io { path, detail } => AirgapCliError::Io {
                        path,
                        detail: format!("{detail}; staging cleanup failed: {rm_err}"),
                    },
                    AirgapCliError::InvalidInput(detail) => AirgapCliError::InvalidInput(format!(
                        "{detail}; staging cleanup failed: {rm_err}"
                    )),
                    other => AirgapCliError::InvalidInput(format!(
                        "{other}; staging cleanup failed: {rm_err}"
                    )),
                },
            });
        }
        staged
            .commit(&self.store, self.ctx)
            .map_err(|e| self.io(&e))?;
        self.state.uploaded_paths.insert(path);
        self.state.updated_at = Timestamp::now();
        self.imported_blobs = self.imported_blobs.saturating_add(1);
        persist_upload_state(&self.session_path, &self.state)?;

        match self.pause_after_blobs {
            Some(limit) if self.imported_blobs >= limit => {
                Err(AirgapCliError::InvalidInput(format!(
                    "resumable upload paused at blob {} (staging only); resume with --resume-session {}",
                    self.imported_blobs, self.session_id
                )))
            }
            _ => Ok(()),
        }
    }
}

fn tenant_path(ctx: &SingleCtx, rel: &str) -> Result<(String, TenantPath), AirgapCliError> {
    TenantPath::parse(ctx, rel)
        .map(|tp| (rel.to_owned(), tp))
        .map_err(|e| AirgapCliError::InvalidInput(format!("tenant path `{rel}`: {e}")))
}

fn stored_state(
    store: &FilesystemBlobStore,
    read_ctx: &TenantCtx,
    path: &TenantPath,
    expected: &AirgapArtifactDigest,
    chunk_bytes: usize,
) -> Result<StoredObject, AirgapCliError> {
    let found = store
        .digest(read_ctx, path, chunk_bytes)
        .map_err(|e| io_err(store.root_dir(), &e.to_string()))?;
    Ok(match found {
        None => StoredObject::Missing,
        Some((sha256, length)) if sha256 == expected.sha256 && length == expected.length => {
            StoredObject::Matches
        }
        Some(_) => StoredObject::Differs,
    })
}

/// Streams the verified bundle into the blob store's staging area, one member at a time, and
/// records progress so a paused import resumes where it stopped.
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
        source,
        artifacts,
        manifest_sha256,
        pause_after_blobs,
    } = *plan;
    let store = FilesystemBlobStore::open(blob_store_dir)
        .map_err(|e| io_err(blob_store_dir, &e.to_string()))?;
    let session_path = state_dir.join(format!("upload-{session_id}.json"));
    let state = load_or_init_upload_state(
        &session_path,
        session_id,
        manifest_sha256,
        artifacts.len(),
        now,
    )?;
    let mut sink = BlobStageSink {
        store,
        store_dir: blob_store_dir,
        ctx,
        read_ctx: TenantCtx::Single(ctx.clone()),
        session_id,
        bundle_version,
        session_path,
        state,
        chunk_bytes: airgap_limits()?.stream_chunk_bytes,
        pause_after_blobs,
        imported_blobs: 0,
        resumed_skipped_blobs: 0,
    };
    let allowed_extra = crate::airgap_verify::allowed_non_artifact_paths(manifest_sha256);
    replay_members(source, artifacts, &allowed_extra, &mut sink)?;
    Ok(StagedUploadSession {
        imported_blobs: sink.imported_blobs,
        resumed_skipped_blobs: sink.resumed_skipped_blobs,
        state: sink.state,
    })
}

/// Moves each staged member to its final path after verifying every staged artifact first;
/// nothing is moved into `bundles/` if any artifact fails its digest check.
#[cfg(test)]
pub fn promote_staged_bundle_blobs(
    plan: &BlobStagingPlan<'_>,
    staged: StagedUploadSession,
) -> Result<(usize, usize), AirgapCliError> {
    let promoted = promote_staged_bundle_blobs_pending_commit(plan, staged)?;
    let counts = (promoted.imported_blobs, promoted.resumed_skipped_blobs);
    promoted.mark_completed()?;
    Ok(counts)
}

/// Verifies all staged artifacts and moves them into `bundles/`, leaving the upload session
/// `InProgress` until the caller commits registry extraction, freshness vouch, and state.
pub fn promote_staged_bundle_blobs_pending_commit(
    plan: &BlobStagingPlan<'_>,
    staged: StagedUploadSession,
) -> Result<PromotedUploadSession, AirgapCliError> {
    let BlobStagingPlan {
        blob_store_dir,
        state_dir,
        ctx,
        session_id,
        bundle_version,
        artifacts,
        ..
    } = *plan;
    let store = FilesystemBlobStore::open(blob_store_dir)
        .map_err(|e| io_err(blob_store_dir, &e.to_string()))?;
    let read_ctx = TenantCtx::Single(ctx.clone());
    let session_path = state_dir.join(format!("upload-{session_id}.json"));
    let chunk_bytes = airgap_limits()?.stream_chunk_bytes;

    let mut to_promote = Vec::with_capacity(artifacts.len());
    for item in artifacts {
        let (staging_rel, staging_tp) = tenant_path(
            ctx,
            &format!("staging/{session_id}/{bundle_version}/{}", item.path),
        )?;
        let (_, final_tp) = tenant_path(ctx, &format!("bundles/{bundle_version}/{}", item.path))?;
        match stored_state(&store, &read_ctx, &staging_tp, item, chunk_bytes)? {
            StoredObject::Matches => to_promote.push((staging_tp, final_tp)),
            StoredObject::Differs => {
                return Err(UpdateError::ArtifactIntegrity {
                    target: staging_rel,
                    detail: "staged blob digest changed before promotion".into(),
                }
                .into());
            }
            StoredObject::Missing => {
                if stored_state(&store, &read_ctx, &final_tp, item, chunk_bytes)?
                    != StoredObject::Matches
                {
                    return Err(UpdateError::ArtifactIntegrity {
                        target: staging_rel,
                        detail: "staged blob disappeared before promotion".into(),
                    }
                    .into());
                }
            }
        }
    }

    for (staging_tp, final_tp) in to_promote {
        store
            .rename_object(ctx, &staging_tp, &final_tp)
            .map_err(|e| io_err(blob_store_dir, &e.to_string()))?;
    }

    Ok(PromotedUploadSession {
        imported_blobs: staged.imported_blobs,
        resumed_skipped_blobs: staged.resumed_skipped_blobs,
        session_path,
        state: staged.state,
    })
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
    }
}
