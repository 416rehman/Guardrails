// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap site TUF mirror delta, content, and metadata tar bundle export helpers.

use std::path::PathBuf;

use clap::{Args, ValueEnum};
use grdr_crypto::constant_time_eq;
use grdr_update::mirror::plan_mirror_export;
use grdr_update::{
    MirrorExportKind, RootMetadata, SignedMetadata, SignedRolloutPlan, SnapshotMetadata,
    TargetsMetadata, TufRole, UpdateError, UpdateTrust, canonical_sha256,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_mirror::{io_err, load_sync_state, parse_json_signed};
use crate::airgap::airgap_mirror_sync::{consistent_file_name, merged_targets};
use crate::airgap::airgap_policy::split_archive_to_parts;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{atomic_write_bytes, path_exists_nofollow, read_bounded_regular};
use crate::tar_archive::{TarEntry, encode_tar, validate_archive_rel_path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MirrorKindCli {
    Delta,
    Content,
    Metadata,
}

#[derive(Debug, Clone, Args)]
pub struct MirrorExportArgs {
    #[arg(long)]
    pub mirror_dir: PathBuf,
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long, value_enum)]
    pub kind: MirrorKindCli,
    #[arg(long)]
    pub base: Option<String>,
    #[arg(long)]
    pub split_bytes: Option<u64>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorExportSummary {
    pub kind: MirrorExportKind,
    pub out: String,
    pub target_snapshot_sha256: String,
    pub files_exported: usize,
    pub metadata_files_exported: usize,
    pub parts_count: usize,
}

pub fn run_mirror_export(args: &MirrorExportArgs) -> Result<MirrorExportSummary, AirgapCliError> {
    let state_path = args.mirror_dir.join("mirror-sync-state.json");
    let state = load_sync_state(&state_path)?;
    let mut meta_files: Vec<(&str, Vec<u8>)> = Vec::new();
    for (rel, required) in [
        ("tuf/root.json", true),
        ("tuf/timestamp.json", true),
        ("tuf/snapshot.json", true),
        ("tuf/targets.json", true),
        ("tuf/binaries.json", false),
        ("tuf/rollout.json", false),
    ] {
        let p = args.mirror_dir.join(rel);
        if !path_exists_nofollow(&p).map_err(|e| io_err(&p, &e.to_string()))? {
            if required {
                return Err(io_err(&p, "missing committed TUF mirror metadata"));
            }
            continue;
        }
        let bytes = read_bounded_regular(&p, airgap_limits()?.max_mirror_json_bytes)
            .map_err(|e| io_err(&p, &e.to_string()))?;
        meta_files.push((rel, bytes));
    }

    let snap_bytes = meta_files
        .iter()
        .find(|(rel, _)| *rel == "tuf/snapshot.json")
        .map(|(_, b)| b.as_slice())
        .ok_or_else(|| {
            io_err(
                &args.mirror_dir.join("tuf/snapshot.json"),
                "missing mirror snapshot",
            )
        })?;
    let targets_bytes = meta_files
        .iter()
        .find(|(rel, _)| *rel == "tuf/targets.json")
        .map(|(_, b)| b.as_slice())
        .ok_or_else(|| {
            io_err(
                &args.mirror_dir.join("tuf/targets.json"),
                "missing mirror targets",
            )
        })?;
    let snap: SignedMetadata<SnapshotMetadata> = parse_json_signed(snap_bytes, "mirror snapshot")?;
    let targets: SignedMetadata<TargetsMetadata> =
        parse_json_signed(targets_bytes, "mirror targets")?;
    let binaries: Option<SignedMetadata<TargetsMetadata>> = meta_files
        .iter()
        .find(|(rel, _)| *rel == "tuf/binaries.json")
        .map(|(_, bytes)| parse_json_signed(bytes, "mirror binaries"))
        .transpose()?;
    let merged = merged_targets(&targets.signed, binaries.as_ref().map(|b| &b.signed))?;
    verify_exported_rollout(&meta_files, &snap)?;

    let meta_pairs: Vec<(&str, u64)> = meta_files
        .iter()
        .map(|(rel, b)| (*rel, u64::try_from(b.len()).unwrap_or(0)))
        .collect();
    let kind = match args.kind {
        MirrorKindCli::Delta => MirrorExportKind::Delta,
        MirrorKindCli::Content => MirrorExportKind::Content,
        MirrorKindCli::Metadata => MirrorExportKind::Metadata,
    };
    let base_digests = args
        .base
        .as_deref()
        .and_then(|b| state.snapshot_targets.get(b));
    let plan = plan_mirror_export(
        kind,
        args.base.as_deref(),
        &state.known_snapshot_digests,
        base_digests,
        &snap.signed,
        &merged,
        &meta_pairs,
    )?;

    let mut tar_entries = Vec::new();
    for (rel, bytes) in meta_files {
        tar_entries.push(TarEntry {
            path: rel.to_owned(),
            bytes,
        });
    }
    for rel in &plan.included_paths {
        validate_archive_rel_path(rel).map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
        let descriptor = merged.targets.get(rel).ok_or_else(|| {
            AirgapCliError::InvalidInput(format!("export plan names unknown target `{rel}`"))
        })?;
        let file_name = consistent_file_name(rel, descriptor)?;
        let src = file_name
            .split('/')
            .fold(args.mirror_dir.join("targets"), |a, s| a.join(s));
        let bytes = read_bounded_regular(&src, airgap_limits()?.max_mirror_target_bytes)
            .map_err(|e| io_err(&src, &e.to_string()))?;
        let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let actual_sha = canonical_sha256(&bytes);
        if actual_len != descriptor.length
            || !constant_time_eq(actual_sha.as_bytes(), descriptor.sha256.as_bytes())
        {
            return Err(UpdateError::ArtifactIntegrity {
                target: rel.clone(),
                detail: format!(
                    "mirror export target digest/size mismatch (sha={actual_sha} len={actual_len}, expected sha={} len={})",
                    descriptor.sha256, descriptor.length
                ),
            }
            .into());
        }
        tar_entries.push(TarEntry {
            path: format!("targets/{file_name}"),
            bytes,
        });
    }
    let tar_bytes =
        encode_tar(&tar_entries).map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    atomic_write_bytes(&args.out, &tar_bytes, false)
        .map_err(|e| io_err(&args.out, &e.to_string()))?;

    let parts_count = match args.split_bytes {
        Some(chunk_bytes) => {
            let (pm, _) = split_archive_to_parts(
                &tar_bytes,
                &args.out,
                chunk_bytes,
                "mirror-export",
                "1.0.0",
            )?;
            pm.parts.len()
        }
        None => 0,
    };

    Ok(MirrorExportSummary {
        kind,
        out: args.out.display().to_string(),
        target_snapshot_sha256: plan.target_snapshot_sha256,
        files_exported: plan.included_paths.len(),
        metadata_files_exported: plan.included_metadata_paths.len(),
        parts_count,
    })
}

fn verify_exported_rollout(
    meta_files: &[(&str, Vec<u8>)],
    snapshot: &SignedMetadata<SnapshotMetadata>,
) -> Result<(), AirgapCliError> {
    let find = |name: &str| {
        meta_files
            .iter()
            .find(|(rel, _)| *rel == name)
            .map(|(_, bytes)| bytes)
    };
    let root_bytes = find("tuf/root.json")
        .ok_or_else(|| AirgapCliError::InvalidInput("mirror has no committed root".into()))?;
    let root: SignedMetadata<RootMetadata> = parse_json_signed(root_bytes, "mirror root")?;
    let now = Timestamp::now();
    let trust = UpdateTrust::new(root, now)?;
    trust.verify_snapshot_signed(snapshot, now)?;
    match find("tuf/rollout.json") {
        Some(rollout_bytes) => {
            let plan: SignedMetadata<SignedRolloutPlan> =
                parse_json_signed(rollout_bytes, "mirror rollout")?;
            trust.verify_rollout_plan(&plan, snapshot, now)?;
        }
        None if snapshot.signed.meta.contains_key(&TufRole::Rollout) => {
            return Err(UpdateError::MixAndMatchDetected(
                "mirror snapshot lists rollout.json but tuf/rollout.json is missing".into(),
            )
            .into());
        }
        None => {}
    }
    Ok(())
}
