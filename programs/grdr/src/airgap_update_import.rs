// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr update import <source>`: one verified path for a bundle, a mirror export archive or a
//! directory, and the refusal of a release that an imported signed `rollout.json` halts.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use grdr_update::{
    ReleasePublishStatus, RootMetadata, SignedMetadata, SignedRolloutPlan, SnapshotMetadata,
    TufRole, UpdateError, UpdateTrust,
};
use jiff::Timestamp;

use crate::airgap::airgap_cli_args::print_json_pretty;
use crate::airgap::airgap_import::{
    CommonImportOptions, ImportOptions, ServerAirgapImportArgs, handle_server_airgap_import,
};
use crate::airgap::airgap_mirror::{MirrorSyncArgs, parse_json_signed, run_mirror_sync};
use crate::airgap::airgap_state::resolve_expected_root_fingerprint;
use crate::airgap::{AirgapCliError, exit_code_of};
use crate::airgap_limits::airgap_limits;
use crate::egress::NetworkMode;
use crate::fs_safe::{is_regular_file_nofollow, path_exists_nofollow, read_bounded_regular};
use crate::tar_archive::list_archive_members;

#[derive(Debug, Clone, Args)]
pub struct UpdateImportArgs {
    /// A bundle (`.tar` or `.parts.json`), a mirror export archive, or a directory holding either.
    pub source: PathBuf,
    #[command(flatten)]
    pub options: CommonImportOptions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportSource {
    Bundle(PathBuf),
    Mirror(PathBuf),
}

pub fn classify_source(source: &Path) -> Result<ImportSource, AirgapCliError> {
    let meta = std::fs::symlink_metadata(source).map_err(|e| io_err(source, &e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(io_err(source, "symlinks are refused as import sources"));
    }
    if meta.is_dir() {
        return classify_directory(source);
    }
    let is_parts_manifest = source
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".parts.json"));
    if is_parts_manifest {
        return Ok(ImportSource::Bundle(source.to_path_buf()));
    }
    let members =
        list_archive_members(source).map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    let has = |name: &str| members.iter().any(|member| member.path == name);
    if has("meta/airgap-manifest.json") {
        Ok(ImportSource::Bundle(source.to_path_buf()))
    } else if has("tuf/timestamp.json") {
        Ok(ImportSource::Mirror(source.to_path_buf()))
    } else {
        Err(AirgapCliError::InvalidInput(format!(
            "`{}` is neither an air-gap bundle nor a mirror export",
            source.display()
        )))
    }
}

fn classify_directory(dir: &Path) -> Result<ImportSource, AirgapCliError> {
    let ts_path = dir.join("tuf/timestamp.json");
    if is_regular_file_nofollow(&ts_path).map_err(|e| io_err(&ts_path, &e.to_string()))? {
        return Ok(ImportSource::Mirror(dir.to_path_buf()));
    }
    let mut candidates = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| io_err(dir, &e.to_string()))? {
        let path = entry.map_err(|e| io_err(dir, &e.to_string()))?.path();
        let name = path.to_string_lossy();
        if (name.ends_with(".parts.json") || name.ends_with(".tar"))
            && is_regular_file_nofollow(&path).map_err(|e| io_err(&path, &e.to_string()))?
        {
            candidates.push(path);
        }
    }
    match candidates.as_slice() {
        [only] => Ok(ImportSource::Bundle(only.clone())),
        [] => Err(AirgapCliError::InvalidInput(format!(
            "`{}` holds no bundle and no mirror tree (tuf/timestamp.json)",
            dir.display()
        ))),
        _ => Err(AirgapCliError::InvalidInput(format!(
            "`{}` holds several bundles; name one",
            dir.display()
        ))),
    }
}

pub fn handle_update_import(args: UpdateImportArgs) -> ExitCode {
    exit_code_of(run_update_import(args))
}

fn run_update_import(args: UpdateImportArgs) -> Result<ExitCode, AirgapCliError> {
    match classify_source(&args.source)? {
        ImportSource::Bundle(bundle) => Ok(handle_server_airgap_import(ServerAirgapImportArgs {
            bundle,
            options: ImportOptions::from_common(args.options),
        })),
        ImportSource::Mirror(from) => {
            let options = args.options;
            // An enrolled site bootstraps its mirror from the root its enrolment pins, never from
            // a different fingerprint passed on the command line.
            let expected_root_fingerprint = resolve_expected_root_fingerprint(
                Some(&options.state_dir),
                options.expected_fingerprint.as_deref(),
            )?;
            let mirror_dir = options.mirror_dir.ok_or_else(|| {
                AirgapCliError::InvalidInput("importing a mirror export needs --mirror-dir".into())
            })?;
            let summary = run_mirror_sync(&MirrorSyncArgs {
                from: from.display().to_string(),
                http_timeout_secs: None,
                mirror_dir,
                root: options.root,
                expected_root_fingerprint,
                deployment_root: options.deployment_root,
                freshness: None,
                platforms: Vec::new(),
                all: true,
                network_mode: NetworkMode::Standard,
                allow: Vec::new(),
                json: options.json,
            })?;
            if options.json {
                print_json_pretty(&summary)?;
            } else {
                println!(
                    "Mirror import: synced={} cache_hits={} converged={}",
                    summary.synced_files,
                    summary.cache_hits_immutable,
                    summary.active_snapshot_committed
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// A bundle's release id in a signed `rollout.json` is `<bundle_id>@<bundle_version>`.
/// Refuses a bundle whose release the mirror's `rollout.json` has halted or withdrawn. The plan is
/// verified with the import's resolved trust root and the mirror's signed snapshot, never with a
/// root the mirror supplies; a missing `rollout.json` is accepted only when the verified snapshot
/// does not commit to `TufRole::Rollout`.
pub fn refuse_halted_release(
    mirror_dir: &Path,
    bundle_id: &str,
    bundle_version: &str,
    trusted_root: &SignedMetadata<RootMetadata>,
    now: Timestamp,
) -> Result<(), AirgapCliError> {
    let committed_root = mirror_dir.join("tuf/root.json");
    if !is_regular_file_nofollow(&committed_root)
        .map_err(|e| io_err(&committed_root, &e.to_string()))?
    {
        return Err(io_err(
            &committed_root,
            "the mirror has no committed tuf/root.json; run `grdr server mirror sync` first",
        ));
    }
    let max = airgap_limits()?.max_mirror_json_bytes;
    let read =
        |path: &Path| read_bounded_regular(path, max).map_err(|e| io_err(path, &e.to_string()));
    let snapshot: SignedMetadata<SnapshotMetadata> = parse_json_signed(
        &read(&mirror_dir.join("tuf/snapshot.json"))?,
        "mirror snapshot",
    )?;
    let trust = UpdateTrust::new(trusted_root.clone(), now)?;
    trust.verify_snapshot_signed(&snapshot, now)?;
    let rollout_path = mirror_dir.join("tuf/rollout.json");
    if !path_exists_nofollow(&rollout_path).map_err(|e| io_err(&rollout_path, &e.to_string()))? {
        if snapshot.signed.meta.contains_key(&TufRole::Rollout) {
            return Err(UpdateError::MixAndMatchDetected(
                "mirror snapshot lists rollout.json but tuf/rollout.json is missing".into(),
            )
            .into());
        }
        return Ok(());
    }
    let plan: SignedMetadata<SignedRolloutPlan> =
        parse_json_signed(&read(&rollout_path)?, "mirror rollout")?;
    trust.verify_rollout_plan(&plan, &snapshot, now)?;
    let release = format!("{bundle_id}@{bundle_version}");
    let stopped = matches!(
        plan.signed.publish_status,
        ReleasePublishStatus::Halted | ReleasePublishStatus::Withdrawn
    );
    if stopped && plan.signed.release_id == release {
        return Err(UpdateError::HaltedRelease(format!(
            "release {release} is {:?} by the imported rollout plan",
            plan.signed.publish_status
        ))
        .into());
    }
    Ok(())
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}

#[cfg(test)]
#[path = "airgap_update_import_tests.rs"]
mod tests;
