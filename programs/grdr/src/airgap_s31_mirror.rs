// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Offline S31-04: signed TUF mirror convergence, fail-closed missing targets and delta export.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use grdr_crypto::SigningKeypair;
use grdr_update::SignedRolloutPlan;
use grdr_update::mirror::consistent_target_path;
use grdr_update::{
    SnapshotMetadata, SnapshotTargetRef, TargetDescriptor, TargetsMetadata, TimestampMetadata,
    TufRole, TufRootKind, canonical_sha256, sign_metadata,
};
use jiff::Timestamp;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_mirror::{
    MirrorExportArgs, MirrorKindCli, MirrorSyncArgs, run_mirror_export, run_mirror_sync,
};
use crate::airgap::airgap_s31::S31ScenarioReport;
use crate::airgap::airgap_s31_extended::{mk_s31_root, s31_ext_err, write_s31_file};

pub fn s31_mirror_convergence_and_yank(root: &Path) -> Result<S31ScenarioReport, AirgapCliError> {
    let origin = root.join("origin");
    let mirror = root.join("mirror");
    fs::create_dir_all(origin.join("tuf")).map_err(|e| s31_ext_err("S31-04", &e.to_string()))?;
    fs::create_dir_all(origin.join("targets/p"))
        .map_err(|e| s31_ext_err("S31-04", &e.to_string()))?;

    let k = SigningKeypair::generate().map_err(|e| s31_ext_err("S31-04", &e.to_string()))?;
    let exp = Timestamp::from_second(Timestamp::now().as_second().saturating_add(86_400))
        .unwrap_or(Timestamp::UNIX_EPOCH);
    let root_meta = mk_s31_root(TufRootKind::Project, &k, exp)?;
    let root_fp = crate::airgap::airgap_bundle_tuf::root_fingerprint(&root_meta.signed)?;
    let root_path = origin.join("tuf/root.json");
    write_s31_file(
        &root_path,
        &serde_json::to_vec(&root_meta).map_err(|e| s31_ext_err("S31-04", &e.to_string()))?,
    )?;

    let mut map = BTreeMap::new();
    for i in 0..10usize {
        let name = format!("p/f{i}.json");
        let payload = format!("{{\"n\":{i}}}").into_bytes();
        let sha = canonical_sha256(&payload);
        if i < 7 {
            write_s31_file(
                &origin
                    .join("targets")
                    .join(consistent_target_path(&name, &sha)?),
                &payload,
            )?;
        }
        map.insert(
            name,
            TargetDescriptor {
                role: TufRole::ContentPolicy,
                pack_kind: grdr_update::PackKind::SchemaPolicy,
                signer_class: grdr_update::SignerClass::ProjectContent,
                version: "1.0.0".into(),
                generation: 1,
                sha256: sha,
                length: u64::try_from(payload.len()).unwrap_or(0),
            },
        );
    }
    write_mirror_tuf_meta(&origin, &[&k], exp, 1, map.clone())?;

    if run_mirror_sync(&MirrorSyncArgs {
        from: origin.display().to_string(),
        http_timeout_secs: None,
        mirror_dir: mirror.clone(),
        root: Some(root_path.clone()),
        expected_root_fingerprint: Some(root_fp.clone()),
        deployment_root: None,
        freshness: None,
        platforms: Vec::new(),
        all: true,
        network_mode: crate::egress::NetworkMode::Standard,
        allow: Vec::new(),
        json: false,
    })
    .is_ok()
    {
        return Err(s31_ext_err(
            "S31-04",
            "mirror sync must fail when requested origin files are missing",
        ));
    }

    for i in 7..10usize {
        let payload = format!("{{\"n\":{i}}}").into_bytes();
        let name = format!("p/f{i}.json");
        write_s31_file(
            &origin
                .join("targets")
                .join(consistent_target_path(&name, &canonical_sha256(&payload))?),
            &payload,
        )?;
    }
    let sync_v1 = run_mirror_sync(&MirrorSyncArgs {
        from: origin.display().to_string(),
        http_timeout_secs: None,
        mirror_dir: mirror.clone(),
        root: None,
        expected_root_fingerprint: None,
        deployment_root: None,
        freshness: None,
        platforms: Vec::new(),
        all: true,
        network_mode: crate::egress::NetworkMode::Standard,
        allow: Vec::new(),
        json: false,
    });
    if sync_v1.is_ok() {
        return Err(s31_ext_err(
            "S31-04",
            "initial unpinned mirror sync without --root succeeded",
        ));
    }

    let second_sync = run_mirror_sync(&MirrorSyncArgs {
        from: origin.display().to_string(),
        http_timeout_secs: None,
        mirror_dir: mirror.clone(),
        root: Some(root_path),
        expected_root_fingerprint: Some(root_fp),
        deployment_root: None,
        freshness: None,
        platforms: Vec::new(),
        all: true,
        network_mode: crate::egress::NetworkMode::Standard,
        allow: Vec::new(),
        json: false,
    })?;
    if !second_sync.active_snapshot_committed || !second_sync.convergence.fully_converged {
        return Err(s31_ext_err(
            "S31-04",
            "completed mirror sync failed convergence",
        ));
    }

    let exp_v1 = run_mirror_export(&MirrorExportArgs {
        mirror_dir: mirror.clone(),
        out: root.join("content.tar"),
        kind: MirrorKindCli::Content,
        base: None,
        split_bytes: None,
        json: false,
    })?;
    if exp_v1.files_exported != 10 || exp_v1.metadata_files_exported < 4 {
        return Err(s31_ext_err(
            "S31-04",
            "mirror content export count != 10 or missing TUF metadata",
        ));
    }

    let delta_payload = br#"{"n":99}"#.to_vec();
    write_s31_file(
        &origin.join("targets").join(consistent_target_path(
            "p/f10.json",
            &canonical_sha256(&delta_payload),
        )?),
        &delta_payload,
    )?;
    map.insert(
        "p/f10.json".into(),
        TargetDescriptor {
            role: TufRole::ContentPolicy,
            pack_kind: grdr_update::PackKind::SchemaPolicy,
            signer_class: grdr_update::SignerClass::ProjectContent,
            version: "1.1.0".into(),
            generation: 2,
            sha256: canonical_sha256(&delta_payload),
            length: u64::try_from(delta_payload.len()).unwrap_or(0),
        },
    );
    write_mirror_tuf_meta(&origin, &[&k], exp, 2, map)?;
    run_mirror_sync(&MirrorSyncArgs {
        from: origin.display().to_string(),
        http_timeout_secs: None,
        mirror_dir: mirror.clone(),
        root: None,
        expected_root_fingerprint: None,
        deployment_root: None,
        freshness: None,
        platforms: Vec::new(),
        all: true,
        network_mode: crate::egress::NetworkMode::Standard,
        allow: Vec::new(),
        json: false,
    })?;
    let delta_exp = run_mirror_export(&MirrorExportArgs {
        mirror_dir: mirror,
        out: root.join("delta.tar"),
        kind: MirrorKindCli::Delta,
        base: Some(exp_v1.target_snapshot_sha256),
        split_bytes: None,
        json: false,
    })?;
    if delta_exp.files_exported != 1 || delta_exp.metadata_files_exported < 4 {
        return Err(s31_ext_err(
            "S31-04",
            "mirror delta export did not isolate single changed file",
        ));
    }

    Ok(S31ScenarioReport {
        id: "S31-04".into(),
        passed: true,
        detail: "10-target verified TUF mirror sync, fail-closed missing target check, and 1-file delta export verified"
            .into(),
    })
}

pub(crate) fn write_mirror_tuf_meta(
    origin: &Path,
    signers: &[&SigningKeypair],
    expires: Timestamp,
    version: u64,
    map: BTreeMap<String, TargetDescriptor>,
) -> Result<(), AirgapCliError> {
    write_mirror_tuf_meta_with_rollout(origin, signers, expires, version, map, None, &[])
}

/// Writes the chain and, when given, a `rollout.json` that the snapshot lists. Each role in
/// `unserved` is listed in the snapshot with no file behind it, as a hostile origin would.
pub(crate) fn write_mirror_tuf_meta_with_rollout(
    origin: &Path,
    signers: &[&SigningKeypair],
    expires: Timestamp,
    version: u64,
    map: BTreeMap<String, TargetDescriptor>,
    rollout: Option<&SignedRolloutPlan>,
    unserved: &[TufRole],
) -> Result<(), AirgapCliError> {
    let mut snapshot_meta = BTreeMap::new();
    for role in unserved {
        snapshot_meta.insert(
            *role,
            SnapshotTargetRef {
                version,
                sha256: canonical_sha256(b"unserved"),
                length: 1,
            },
        );
    }
    let targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version,
            expires,
            targets: map,
        },
        signers,
    )?;
    let tgt_raw =
        serde_json::to_vec(&targets.signed).map_err(|e| s31_ext_err("S31-04", &e.to_string()))?;
    snapshot_meta.insert(
        TufRole::Targets,
        SnapshotTargetRef {
            version,
            sha256: canonical_sha256(&tgt_raw),
            length: u64::try_from(tgt_raw.len()).unwrap_or(0),
        },
    );
    if let Some(plan) = rollout {
        let (sha256, length) = plan.snapshot_reference()?;
        snapshot_meta.insert(
            TufRole::Rollout,
            SnapshotTargetRef {
                version: plan.generation,
                sha256,
                length,
            },
        );
        let signed = sign_metadata(plan.clone(), signers)?;
        write_s31_file(
            &origin.join("tuf/rollout.json"),
            &serde_json::to_vec(&signed).map_err(|e| s31_ext_err("S31-04", &e.to_string()))?,
        )?;
    }
    let snap = sign_metadata(
        SnapshotMetadata {
            version,
            expires,
            meta: snapshot_meta,
            published_unix_s: None,
        },
        signers,
    )?;
    let snap_raw =
        serde_json::to_vec(&snap.signed).map_err(|e| s31_ext_err("S31-04", &e.to_string()))?;
    let ts = sign_metadata(
        TimestampMetadata {
            version,
            expires,
            snapshot: SnapshotTargetRef {
                version,
                sha256: canonical_sha256(&snap_raw),
                length: u64::try_from(snap_raw.len()).unwrap_or(0),
            },
        },
        signers,
    )?;
    write_s31_file(
        &origin.join("tuf/targets.json"),
        &serde_json::to_vec(&targets).map_err(|e| s31_ext_err("S31-04", &e.to_string()))?,
    )?;
    write_s31_file(
        &origin.join("tuf/snapshot.json"),
        &serde_json::to_vec(&snap).map_err(|e| s31_ext_err("S31-04", &e.to_string()))?,
    )?;
    write_s31_file(
        &origin.join("tuf/timestamp.json"),
        &serde_json::to_vec(&ts).map_err(|e| s31_ext_err("S31-04", &e.to_string()))?,
    )
}

#[cfg(test)]
pub struct SignedOrigin {
    pub origin: std::path::PathBuf,
    pub mirror: std::path::PathBuf,
    pub root_path: std::path::PathBuf,
    pub root_fingerprint: String,
    /// Every key that signs the origin's metadata; each role keeps the signatures of its own keys.
    pub keys: Vec<SigningKeypair>,
    expires: Timestamp,
    descriptors: BTreeMap<String, TargetDescriptor>,
}

#[cfg(test)]
impl SignedOrigin {
    /// Publishes the chain at `version`, listing `rollout` in the snapshot when given.
    pub fn publish(
        &self,
        version: u64,
        rollout: Option<&SignedRolloutPlan>,
    ) -> Result<(), AirgapCliError> {
        self.publish_listing(version, rollout, &[])
    }

    /// Publishes a snapshot that lists `unserved` roles the origin does not serve.
    pub fn publish_listing(
        &self,
        version: u64,
        rollout: Option<&SignedRolloutPlan>,
        unserved: &[TufRole],
    ) -> Result<(), AirgapCliError> {
        let signers: Vec<&SigningKeypair> = self.keys.iter().collect();
        write_mirror_tuf_meta_with_rollout(
            &self.origin,
            &signers,
            self.expires,
            version,
            self.descriptors.clone(),
            rollout,
            unserved,
        )
    }
}

/// A signed project TUF origin with `files` targets, laid out as `grdr server mirror sync` reads it.
#[cfg(test)]
pub fn signed_origin(work: &Path, files: usize) -> Result<SignedOrigin, AirgapCliError> {
    let key = SigningKeypair::generate().map_err(|e| s31_ext_err("S31-04", &e.to_string()))?;
    let expires = Timestamp::from_second(Timestamp::now().as_second().saturating_add(86_400))
        .map_err(|e| s31_ext_err("S31-04", &e.to_string()))?;
    let root_meta = mk_s31_root(TufRootKind::Project, &key, expires)?;
    signed_origin_with(work, files, root_meta, vec![key], expires)
}

/// The same origin under a given root, for example the ceremony root and its online keys.
#[cfg(test)]
pub fn signed_origin_with(
    work: &Path,
    files: usize,
    root_meta: grdr_update::SignedMetadata<grdr_update::RootMetadata>,
    keys: Vec<SigningKeypair>,
    expires: Timestamp,
) -> Result<SignedOrigin, AirgapCliError> {
    let origin = work.join("origin");
    fs::create_dir_all(origin.join("tuf")).map_err(|e| s31_ext_err("S31-04", &e.to_string()))?;
    let root_path = origin.join("tuf/root.json");
    write_s31_file(
        &root_path,
        &serde_json::to_vec(&root_meta).map_err(|e| s31_ext_err("S31-04", &e.to_string()))?,
    )?;
    let mut descriptors = BTreeMap::new();
    for i in 0..files {
        let name = format!("p/f{i}.json");
        let payload = format!("{{\"n\":{i}}}").into_bytes();
        let sha = canonical_sha256(&payload);
        write_s31_file(
            &origin
                .join("targets")
                .join(consistent_target_path(&name, &sha)?),
            &payload,
        )?;
        descriptors.insert(
            name,
            TargetDescriptor {
                role: TufRole::ContentPolicy,
                pack_kind: grdr_update::PackKind::SchemaPolicy,
                signer_class: grdr_update::SignerClass::ProjectContent,
                version: "1.0.0".into(),
                generation: 1,
                sha256: sha,
                length: u64::try_from(payload.len()).unwrap_or(0),
            },
        );
    }
    let signed = SignedOrigin {
        mirror: work.join("mirror"),
        origin,
        root_path,
        root_fingerprint: crate::airgap::airgap_bundle_tuf::root_fingerprint(&root_meta.signed)?,
        keys,
        expires,
        descriptors,
    };
    signed.publish(1, None)?;
    Ok(signed)
}
