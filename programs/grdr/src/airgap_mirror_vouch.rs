// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `mirror vouch`: the deployment's fleet key signs a freshness statement for an imported project
//! snapshot, so devices behind the air gap accept it.

use std::path::PathBuf;

use clap::Args;
use grdr_crypto::SigningKeypair;
use grdr_update::{
    FreshnessVouchRequest, RootMetadata, SignedMetadata, SnapshotMetadata, UpdateError,
    issue_freshness_vouch, verify_root_self,
};
use jiff::Timestamp;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_ceremony::{io_err, write_json_pretty};
use crate::airgap::server_keys::{KeyStore, KeysBackendArgs, refused};
use crate::airgap::server_keys_cli::FleetSource;
use crate::airgap_limits::{airgap_limits, resolve_vouch_hours};
use crate::fs_safe::read_bounded_regular;

const SECONDS_PER_HOUR: i64 = 3_600;

#[derive(Debug, Clone, Args)]
pub struct MirrorVouchArgs {
    #[arg(long)]
    pub deployment_root: PathBuf,
    /// Sign with the fleet key the server holds in its Keys back end.
    #[command(flatten)]
    pub keys: KeysBackendArgs,
    #[arg(long, conflicts_with_all = ["data_dir", "object_store_dir", "keys_config"])]
    pub deployment_key_dir: Option<PathBuf>,
    /// Separate per-custodian deployment key file(s) (required when threshold >= 2).
    #[arg(long = "deployment-key", conflicts_with_all = ["data_dir", "object_store_dir", "keys_config"])]
    pub deployment_keys: Vec<PathBuf>,
    /// The deployment the statement is for; read from the server's state when --data-dir,
    /// --object-store-dir with --profile, or --keys-config names it.
    #[arg(long)]
    pub deployment_id: Option<String>,
    #[arg(long)]
    pub project_root_version: u64,
    #[arg(long)]
    pub project_snapshot: PathBuf,
    /// Hours the statement stays valid; defaults to and is capped by `airgap.*_freshness_vouch_hours`.
    #[arg(long)]
    pub valid_hours: Option<i64>,
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

struct PreparedMirrorVouch {
    dep_root: SignedMetadata<RootMetadata>,
    snap: SignedMetadata<SnapshotMetadata>,
    valid_hours: i64,
}

pub fn run_mirror_vouch(args: &MirrorVouchArgs) -> Result<(), AirgapCliError> {
    let has_files = args.deployment_key_dir.is_some() || !args.deployment_keys.is_empty();
    if args.keys.is_set() && has_files {
        return Err(refused(
            "sign with the server's fleet key or with key files, not both".into(),
        ));
    }
    if !args.keys.is_set() && !has_files {
        return Err(AirgapCliError::InvalidInput(
            "pass server storage flags (--data-dir, or --profile with --object-store-dir, and optional --keys-config) for the server's fleet key, or --deployment-key"
                .into(),
        ));
    }
    let now = Timestamp::now();
    let prepared = prepare_mirror_vouch_inputs(args, now)?;
    let store = if args.keys.is_set() {
        Some(args.keys.open_for_signing()?)
    } else {
        None
    };
    finish_mirror_vouch(args, store.as_ref(), &prepared, now)
}

/// `mirror vouch` with the server's Keys back end already opened, when the flags name one.
#[cfg(test)]
pub fn run_mirror_vouch_with(
    args: &MirrorVouchArgs,
    store: Option<&KeyStore>,
) -> Result<(), AirgapCliError> {
    let now = Timestamp::now();
    let prepared = prepare_mirror_vouch_inputs(args, now)?;
    finish_mirror_vouch(args, store, &prepared, now)
}

fn prepare_mirror_vouch_inputs(
    args: &MirrorVouchArgs,
    now: Timestamp,
) -> Result<PreparedMirrorVouch, AirgapCliError> {
    let limits = airgap_limits()?;
    let dep_raw = read_bounded_regular(&args.deployment_root, limits.max_ceremony_json_bytes)
        .map_err(|e| io_err(&args.deployment_root, &e.to_string()))?;
    let dep_root: SignedMetadata<RootMetadata> = serde_json::from_slice(&dep_raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid deployment root: {e}")))?;
    verify_root_self(&dep_root, now)?;

    let snap_raw = read_bounded_regular(&args.project_snapshot, limits.max_ceremony_json_bytes)
        .map_err(|e| io_err(&args.project_snapshot, &e.to_string()))?;
    let snap: SignedMetadata<SnapshotMetadata> = serde_json::from_slice(&snap_raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid snapshot: {e}")))?;
    let valid_hours = resolve_vouch_hours(args.valid_hours)?;
    Ok(PreparedMirrorVouch {
        dep_root,
        snap,
        valid_hours,
    })
}

fn finish_mirror_vouch(
    args: &MirrorVouchArgs,
    store: Option<&KeyStore>,
    prepared: &PreparedMirrorVouch,
    now: Timestamp,
) -> Result<(), AirgapCliError> {
    let source = FleetSource::select(
        store,
        args.deployment_key_dir.as_deref(),
        &args.deployment_keys,
        args.deployment_id.as_deref(),
    )?
    .ok_or_else(|| {
        AirgapCliError::InvalidInput(
            "pass server storage flags (--data-dir, or --profile with --object-store-dir, and optional --keys-config) for the server's fleet key, or --deployment-key"
                .into(),
        )
    })?;
    let (deployment_id, signers) = source.signers(&prepared.dep_root.signed)?;
    let key_refs: Vec<&SigningKeypair> = signers.iter().collect();
    let expires = Timestamp::from_second(
        now.as_second()
            .saturating_add(prepared.valid_hours.saturating_mul(SECONDS_PER_HOUR)),
    )
    .map_err(|e| AirgapCliError::InvalidInput(format!("freshness vouch expiry: {e}")))?;
    let vouch = issue_freshness_vouch(&FreshnessVouchRequest {
        deployment_root: &prepared.dep_root.signed,
        fleet_signers: &key_refs,
        deployment_id: &deployment_id,
        project_root_version: args.project_root_version,
        project_snapshot: &prepared.snap.signed,
        imported_at: now,
        issued_at: now,
        expires,
    })?;
    write_json_pretty(&args.out, &vouch)
}
