// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `grdr server mirror sync`: verify the upstream TUF chain, then copy consistent-snapshot targets
//! under immutable names so a failed sync leaves the previously committed snapshot intact.

use std::collections::BTreeMap;
use std::time::Duration;

use grdr_update::SignedRolloutPlan;
use grdr_update::mirror::{consistent_target_path, evaluate_mirror_convergence_scoped};
use grdr_update::tuf_types::canonical_json;
use grdr_update::{
    FreshnessStatement, RootMetadata, SignedMetadata, SnapshotMetadata, TargetDescriptor,
    TargetsMetadata, TimestampMetadata, TufRole, TufRootKind, UpdateError, UpdateTrust,
    canonical_sha256, roles_to_reset, target_matches_platforms,
};
use jiff::Timestamp;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_tuf::root_fingerprint;
use crate::airgap::airgap_mirror::{
    AcceptedRollout, MirrorSyncArgs, MirrorSyncState, MirrorSyncSummary, check_role_watermark,
    ensure_same_signed_root, io_err, parse_json_signed, read_json_signed,
    read_origin_optional_json, save_sync_state,
};
use crate::airgap::airgap_mirror_origin::MirrorOrigin;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{atomic_write_bytes, ensure_safe_dir_all};
use crate::tar_archive::validate_archive_rel_path;

pub fn merged_targets(
    targets: &TargetsMetadata,
    binaries: Option<&TargetsMetadata>,
) -> Result<TargetsMetadata, AirgapCliError> {
    let mut merged = targets.clone();
    for (path, descriptor) in binaries.map(|b| &b.targets).into_iter().flatten() {
        if let Some(existing) = merged.targets.insert(path.clone(), descriptor.clone())
            && existing.sha256 != descriptor.sha256
        {
            return Err(UpdateError::MixAndMatchDetected(format!(
                "`{path}` is listed by targets and binaries with different digests"
            ))
            .into());
        }
    }
    Ok(merged)
}

pub fn consistent_file_name(
    rel_path: &str,
    descriptor: &TargetDescriptor,
) -> Result<String, AirgapCliError> {
    Ok(consistent_target_path(rel_path, &descriptor.sha256)?)
}

pub fn run_mirror_sync(args: &MirrorSyncArgs) -> Result<MirrorSyncSummary, AirgapCliError> {
    let limits = airgap_limits()?;
    for dir in ["", "tuf", "targets"] {
        let path = args.mirror_dir.join(dir);
        ensure_safe_dir_all(&path, false).map_err(|e| io_err(&path, &e.to_string()))?;
    }
    let state_path = args.mirror_dir.join("mirror-sync-state.json");
    let mut state = crate::airgap::airgap_mirror::load_sync_state(&state_path)?;
    let now = Timestamp::now();
    let timeout = Duration::from_secs(
        args.http_timeout_secs
            .unwrap_or(limits.mirror_http_timeout_s),
    );
    let origin = MirrorOrigin::open(&args.from, timeout)?;

    let loaded = load_and_verify_mirror_root(args, &origin, &state, now)?;
    let (mut trust, active_root) = (loaded.trust, loaded.active_root);
    if let Some(previous) = &loaded.rotated_from {
        reset_rotated_watermarks(&mut state, previous, &active_root.signed);
    }
    if let Some(ref dep_path) = args.deployment_root {
        let dep_root: SignedMetadata<RootMetadata> = read_json_signed(dep_path, "deployment root")?;
        trust = trust.with_deployment_root(dep_root, now)?;
    }

    let json_cap = limits.max_mirror_json_bytes;
    let ts_raw = origin.read_required("tuf/timestamp.json", json_cap)?;
    let snap_raw = origin.read_required("tuf/snapshot.json", json_cap)?;
    let targets_raw = origin.read_required("tuf/targets.json", json_cap)?;
    let binaries_raw = origin.read("tuf/binaries.json", json_cap)?;
    let rollout_raw = origin.read("tuf/rollout.json", json_cap)?;

    let ts: SignedMetadata<TimestampMetadata> = parse_json_signed(&ts_raw, "timestamp")?;
    let snap: SignedMetadata<SnapshotMetadata> = parse_json_signed(&snap_raw, "snapshot")?;
    let targets: SignedMetadata<TargetsMetadata> = parse_json_signed(&targets_raw, "targets")?;
    let binaries: Option<SignedMetadata<TargetsMetadata>> = binaries_raw
        .as_deref()
        .map(|raw| parse_json_signed(raw, "binaries metadata"))
        .transpose()?;
    let freshness: Option<SignedMetadata<FreshnessStatement>> = args
        .freshness
        .as_deref()
        .map(|p| read_json_signed(p, "freshness statement"))
        .transpose()?;

    check_role_watermark(
        "project::timestamp",
        ts.signed.version,
        state.last_timestamp_version,
    )?;
    check_role_watermark(
        "project::snapshot",
        snap.signed.version,
        state.last_snapshot_version,
    )?;
    check_role_watermark(
        "project::targets",
        targets.signed.version,
        state.last_targets_version,
    )?;
    trust.verify_project_chain(
        &ts,
        &snap,
        &targets,
        binaries.as_ref(),
        freshness.as_ref(),
        now,
    )?;
    if binaries_raw.is_none() && snap.signed.meta.contains_key(&TufRole::Binaries) {
        return Err(UpdateError::MixAndMatchDetected(
            "snapshot lists binaries.json but the origin has none".into(),
        )
        .into());
    }
    let accepted_plan = match &rollout_raw {
        Some(raw) => {
            let plan: SignedMetadata<SignedRolloutPlan> = parse_json_signed(raw, "rollout")?;
            trust.verify_rollout_plan(&plan, &snap)?;
            check_rollout_not_replayed(&state, &plan.signed)?;
            Some(plan.signed)
        }
        None if snap.signed.meta.contains_key(&TufRole::Rollout) => {
            return Err(UpdateError::MixAndMatchDetected(
                "snapshot lists rollout.json but the origin has none".into(),
            )
            .into());
        }
        None => None,
    };

    let merged = merged_targets(&targets.signed, binaries.as_ref().map(|b| &b.signed))?;
    let scope: &[String] = if args.all || args.platforms.is_empty() {
        &[]
    } else {
        &args.platforms
    };
    let mut synced_files = 0usize;
    let mut cache_hits_immutable = 0usize;
    let mut missing_target: Option<String> = None;

    for (rel_path, desc) in &merged.targets {
        if !target_matches_platforms(rel_path, scope) {
            continue;
        }
        validate_archive_rel_path(rel_path)
            .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
        let file_name = consistent_file_name(rel_path, desc)?;
        let dest_path = file_name
            .split('/')
            .fold(args.mirror_dir.join("targets"), |acc, seg| acc.join(seg));
        if state.immutable_targets.get(rel_path) == Some(&desc.sha256) && dest_path.is_file() {
            cache_hits_immutable = cache_hits_immutable.saturating_add(1);
            continue;
        }
        let Some(raw) = origin.read(
            &format!("targets/{file_name}"),
            limits.max_mirror_target_bytes,
        )?
        else {
            missing_target.get_or_insert_with(|| rel_path.clone());
            continue;
        };
        let actual_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
        let actual_sha = canonical_sha256(&raw);
        if actual_len != desc.length || actual_sha != desc.sha256 {
            return Err(UpdateError::ArtifactIntegrity {
                target: rel_path.clone(),
                detail: format!(
                    "mirror target digest/size mismatch (sha={actual_sha} len={actual_len}, expected sha={} len={})",
                    desc.sha256, desc.length
                ),
            }
            .into());
        }
        atomic_write_bytes(&dest_path, &raw, false)
            .map_err(|e| io_err(&dest_path, &e.to_string()))?;
        state
            .etags
            .insert(rel_path.clone(), format!("\"{actual_sha}\""));
        state.immutable_targets.insert(rel_path.clone(), actual_sha);
        synced_files = synced_files.saturating_add(1);
    }

    if let Some(missing) = missing_target {
        save_sync_state(&state_path, &state)?;
        return Err(UpdateError::ArtifactIntegrity {
            target: missing,
            detail: "requested origin target file missing during mirror sync".into(),
        }
        .into());
    }

    let convergence = evaluate_mirror_convergence_scoped(&merged, &state.immutable_targets, scope);
    let snap_sha = canonical_sha256(&canonical_json(&snap.signed)?);
    let active_snapshot_committed = convergence.fully_converged;
    if active_snapshot_committed {
        let root_raw = serde_json::to_vec_pretty(&active_root)
            .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
        let mut metadata: Vec<(&str, &[u8])> = vec![("tuf/root.json", &root_raw)];
        let mut dropped: Vec<&str> = Vec::new();
        match &binaries_raw {
            Some(raw) => metadata.push(("tuf/binaries.json", raw)),
            None => dropped.push("tuf/binaries.json"),
        }
        match &rollout_raw {
            Some(raw) => metadata.push(("tuf/rollout.json", raw)),
            None => dropped.push("tuf/rollout.json"),
        }
        metadata.push(("tuf/targets.json", &targets_raw));
        metadata.push(("tuf/snapshot.json", &snap_raw));
        metadata.push(("tuf/timestamp.json", &ts_raw));
        for (rel, bytes) in metadata {
            let path = args.mirror_dir.join(rel);
            atomic_write_bytes(&path, bytes, false).map_err(|e| io_err(&path, &e.to_string()))?;
        }
        for rel in dropped {
            remove_stale_metadata(&args.mirror_dir.join(rel))?;
        }
        let target_digests: BTreeMap<String, String> = merged
            .targets
            .iter()
            .map(|(k, v)| (k.clone(), v.sha256.clone()))
            .collect();
        if let Some(plan) = &accepted_plan {
            state.accepted_rollouts.insert(
                plan.release_id.clone(),
                AcceptedRollout {
                    generation: plan.generation,
                    sha256: plan.snapshot_reference()?.0,
                },
            );
        }
        state.known_snapshot_digests.insert(snap_sha.clone());
        state
            .snapshot_targets
            .insert(snap_sha.clone(), target_digests);
        state.active_snapshot_sha256 = Some(snap_sha);
        state.last_root_version = active_root.signed.version;
        state.last_timestamp_version = ts.signed.version;
        state.last_snapshot_version = snap.signed.version;
        state.last_targets_version = targets.signed.version;
    }
    save_sync_state(&state_path, &state)?;

    Ok(MirrorSyncSummary {
        synced_files,
        cache_hits_immutable,
        convergence,
        active_snapshot_committed,
    })
}

/// A role the new snapshot no longer lists must not survive from an earlier sync, or the mirror
/// holds a file its own snapshot does not vouch for.
fn remove_stale_metadata(path: &std::path::Path) -> Result<(), AirgapCliError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(path, &e.to_string())),
    }
}

fn check_rollout_not_replayed(
    state: &MirrorSyncState,
    plan: &SignedRolloutPlan,
) -> Result<(), AirgapCliError> {
    let Some(previous) = state.accepted_rollouts.get(&plan.release_id) else {
        return Ok(());
    };
    if plan.generation < previous.generation {
        return Err(UpdateError::RollbackDetected {
            role: format!("rollout::{}", plan.release_id),
            found: plan.generation,
            trusted: previous.generation,
        }
        .into());
    }
    if plan.generation == previous.generation && plan.snapshot_reference()?.0 != previous.sha256 {
        return Err(UpdateError::MixAndMatchDetected(format!(
            "rollout plan for {} reuses generation {} with different content",
            plan.release_id, plan.generation
        ))
        .into());
    }
    Ok(())
}

struct LoadedMirrorRoot {
    trust: UpdateTrust,
    active_root: SignedMetadata<RootMetadata>,
    rotated_from: Option<RootMetadata>,
}

/// TUF 5.3.11: a rotated timestamp, snapshot or targets key drops the persisted version counters
/// of the roles it signs, so the recovered signer is not held to a compromised key's versions.
fn reset_rotated_watermarks(
    state: &mut MirrorSyncState,
    previous: &RootMetadata,
    next: &RootMetadata,
) {
    let reset = roles_to_reset(&previous.roles, &next.roles);
    if reset.contains(&TufRole::Timestamp) {
        state.last_timestamp_version = 0;
    }
    if reset.contains(&TufRole::Snapshot) {
        state.last_snapshot_version = 0;
    }
    if reset.contains(&TufRole::Targets) {
        state.last_targets_version = 0;
    }
}

fn load_and_verify_mirror_root(
    args: &MirrorSyncArgs,
    origin: &MirrorOrigin,
    state: &MirrorSyncState,
    now: Timestamp,
) -> Result<LoadedMirrorRoot, AirgapCliError> {
    let pinned_path = args.mirror_dir.join("tuf/root.json");
    let pinned: Option<SignedMetadata<RootMetadata>> =
        crate::airgap::airgap_mirror::read_optional_json(&pinned_path, "pinned mirror root")?;
    let supplied: Option<SignedMetadata<RootMetadata>> = args
        .root
        .as_deref()
        .map(|p| read_json_signed(p, "supplied root"))
        .transpose()?;
    let pinned_before = pinned.as_ref().map(|p| p.signed.clone());

    let mut active_root = match (pinned, supplied) {
        (Some(pin), Some(sup)) => {
            if sup.signed.version > pin.signed.version {
                let mut t = UpdateTrust::new(pin, now)?;
                t.rotate_root(TufRootKind::Project, sup.clone(), now)?;
                sup
            } else if sup.signed.version < pin.signed.version {
                return Err(UpdateError::RollbackDetected {
                    role: "project::root".into(),
                    found: sup.signed.version,
                    trusted: pin.signed.version,
                }
                .into());
            } else {
                ensure_same_signed_root(&pin, &sup)?;
                pin
            }
        }
        (Some(pin), None) => pin,
        (None, Some(sup)) => {
            let expected = args.expected_root_fingerprint.as_deref().ok_or_else(|| {
                UpdateError::UnauthorizedRoot(
                    "bootstrapping a mirror from --root requires --expected-root-fingerprint"
                        .into(),
                )
            })?;
            let actual = root_fingerprint(&sup.signed)?;
            if actual != expected {
                return Err(UpdateError::UnauthorizedRoot(format!(
                    "--root fingerprint {actual} does not match --expected-root-fingerprint"
                ))
                .into());
            }
            sup
        }
        (None, None) => {
            return Err(UpdateError::UnauthorizedRoot(
                "mirror sync requires --root or an already-pinned mirror tuf/root.json".into(),
            )
            .into());
        }
    };

    check_role_watermark(
        "project::root",
        active_root.signed.version,
        state.last_root_version,
    )?;
    let mut trust = UpdateTrust::new(active_root.clone(), now)?;

    if let Some(origin_root) = read_origin_optional_json::<SignedMetadata<RootMetadata>>(
        origin,
        "tuf/root.json",
        "origin root",
    )? {
        if origin_root.signed.version > active_root.signed.version {
            trust.rotate_root(TufRootKind::Project, origin_root.clone(), now)?;
            active_root = origin_root;
        } else if origin_root.signed.version < active_root.signed.version {
            return Err(UpdateError::RollbackDetected {
                role: "project::root".into(),
                found: origin_root.signed.version,
                trusted: active_root.signed.version,
            }
            .into());
        } else {
            ensure_same_signed_root(&active_root, &origin_root)?;
        }
    }
    let rotated_from = pinned_before.filter(|before| before.version < active_root.signed.version);
    Ok(LoadedMirrorRoot {
        trust,
        active_root,
        rotated_from,
    })
}
