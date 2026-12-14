// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Synchronous TUF Detailed Client Workflow (TUF section 5) over [`TufOriginReader`].
//!
//! Fetches and verifies root rotations, timestamp, snapshot, targets/delegations, optional
//! rollout admission metadata, and target payloads through [`UpdateTrust`] without performing
//! network transport directly.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::de::DeserializeOwned;

use crate::UpdateError;
use crate::dsse::{DsseEnvelope, DsseLimits};
use crate::mirror::consistent_target_path;
use crate::rollout_admission::{AdmissionDecision, SignedRolloutPlan, admit_device_at};
use crate::tuf::UpdateTrust;
use crate::tuf_artifact::TargetArtifact;
use crate::tuf_types::{
    FreshnessStatement, RootMetadata, SignedMetadata, SnapshotMetadata, SnapshotTargetRef,
    TargetDescriptor, TargetsMetadata, TimestampMetadata, TrustVerificationResult, TufRole,
    TufRootKind,
};

const MAX_ROOT_ROTATIONS: u64 = 64;
const MAX_METADATA_BYTES: usize = 4 * 1024 * 1024;
const PATH_TIMESTAMP: &str = "timestamp.json";
const PATH_SNAPSHOT: &str = "snapshot.json";
const PATH_TARGETS: &str = "targets.json";
const PATH_BINARIES: &str = "binaries.json";
const PATH_ROLLOUT: &str = "rollout.json";
const PATH_FRESHNESS: &str = "freshness.json";

/// Transport-neutral reader for an update repository snapshot (vendor, mirror, or staged dir).
pub trait TufOriginReader {
    fn read_metadata(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, UpdateError>;

    fn read_target(
        &self,
        rel_path: &str,
        expected_sha256: &str,
        expected_len: u64,
    ) -> Result<Vec<u8>, UpdateError>;
}

/// Inputs for a single repository metadata sync + target verification cycle.
#[derive(Clone, Copy, Debug)]
pub struct TufSyncRequest<'a> {
    pub device_id: &'a str,
    pub deployment_id: &'a str,
    pub is_self_hosted: bool,
    pub target_path: &'a str,
    pub pinned_version: Option<&'a str>,
    pub dsse: Option<&'a DsseEnvelope>,
    pub now: Timestamp,
    pub consistent_snapshots: bool,
}

/// Verified TUF repository state and downloaded target payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncedTufTarget {
    pub target_path: String,
    pub descriptor: TargetDescriptor,
    pub bytes: Vec<u8>,
    pub dsse: Option<DsseEnvelope>,
    pub verification: TrustVerificationResult,
    pub rotated_roots: u64,
    pub rollout: Option<AdmissionDecision>,
}

/// Verified TUF repository metadata state before choosing or downloading a payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncedTufMetadata {
    pub verification: TrustVerificationResult,
    pub rotated_roots: u64,
    pub snapshot: SignedMetadata<SnapshotMetadata>,
    pub targets: SignedMetadata<TargetsMetadata>,
    pub binaries: Option<SignedMetadata<TargetsMetadata>>,
    pub freshness: Option<SignedMetadata<FreshnessStatement>>,
    pub rollout: Option<SignedMetadata<SignedRolloutPlan>>,
}

enum SelectedTargets<'a> {
    Borrowed(&'a SignedMetadata<TargetsMetadata>),
    Owned(SignedMetadata<TargetsMetadata>),
}

impl SelectedTargets<'_> {
    fn as_ref(&self) -> &SignedMetadata<TargetsMetadata> {
        match self {
            Self::Borrowed(m) => m,
            Self::Owned(m) => m,
        }
    }
}

/// Run TUF §5.3-5.6 metadata sync and verification without downloading a target payload.
pub fn sync_tuf_metadata(
    trust: &mut UpdateTrust,
    reader: &dyn TufOriginReader,
    now: Timestamp,
    consistent_snapshots: bool,
) -> Result<SyncedTufMetadata, UpdateError> {
    let mut staged = trust.clone();
    let mut rotated_roots: u64 = 0;

    let mut rotations = Vec::new();
    let base_ver = staged.project_root_version();
    for step in 1..=MAX_ROOT_ROTATIONS {
        let Some(next_ver) = base_ver.checked_add(step) else {
            break;
        };
        let path = format!("{next_ver}.root.json");
        let Some(raw) = reader.read_metadata(&path, MAX_METADATA_BYTES)? else {
            break;
        };
        let parsed: SignedMetadata<RootMetadata> = parse_signed_json(&path, &raw)?;
        rotations.push(parsed);
        rotated_roots = rotated_roots.saturating_add(1);
    }
    if !rotations.is_empty() {
        staged.rotate_root_chain(TufRootKind::Project, &rotations, now)?;
    }

    let ts_raw = read_required_metadata(reader, PATH_TIMESTAMP)?;
    let timestamp: SignedMetadata<TimestampMetadata> = parse_signed_json(PATH_TIMESTAMP, &ts_raw)?;

    let freshness_raw = reader.read_metadata(PATH_FRESHNESS, MAX_METADATA_BYTES)?;
    let freshness: Option<SignedMetadata<FreshnessStatement>> = freshness_raw
        .as_deref()
        .map(|raw| parse_signed_json(PATH_FRESHNESS, raw))
        .transpose()?;

    let snap_path = metadata_fetch_path(
        PATH_SNAPSHOT,
        &timestamp.signed.snapshot,
        consistent_snapshots,
    )?;
    let snap_raw = read_required_metadata(reader, &snap_path)?;
    let snapshot: SignedMetadata<SnapshotMetadata> = parse_signed_json(&snap_path, &snap_raw)?;

    let targets_ref = snapshot.signed.meta.get(&TufRole::Targets).ok_or_else(|| {
        UpdateError::MixAndMatchDetected("snapshot metadata does not reference targets.json".into())
    })?;
    let targets_path = metadata_fetch_path(PATH_TARGETS, targets_ref, consistent_snapshots)?;
    let targets_raw = read_required_metadata(reader, &targets_path)?;
    let targets: SignedMetadata<TargetsMetadata> = parse_signed_json(&targets_path, &targets_raw)?;

    let binaries = load_optional_snapshot_targets(
        reader,
        &snapshot.signed.meta,
        TufRole::Binaries,
        PATH_BINARIES,
        consistent_snapshots,
    )?;

    let verification = staged.verify_project_chain(
        &timestamp,
        &snapshot,
        &targets,
        binaries.as_ref(),
        freshness.as_ref(),
        now,
    )?;

    let rollout = if let Some(roll_ref) = snapshot.signed.meta.get(&TufRole::Rollout) {
        let roll_path = metadata_fetch_path(PATH_ROLLOUT, roll_ref, consistent_snapshots)?;
        let roll_raw = read_required_metadata(reader, &roll_path)?;
        let parsed: SignedMetadata<SignedRolloutPlan> = parse_signed_json(&roll_path, &roll_raw)?;
        staged.verify_rollout_plan(&parsed, &snapshot, now)?;
        Some(parsed)
    } else {
        None
    };

    *trust = staged;
    Ok(SyncedTufMetadata {
        verification,
        rotated_roots,
        snapshot,
        targets,
        binaries,
        freshness,
        rollout,
    })
}

/// Execute the full TUF Detailed Client Workflow: sync metadata, enforce pin/rollout, download,
/// and cryptographically verify the requested target payload before committing trust state.
pub fn sync_and_verify_tuf_repository(
    trust: &mut UpdateTrust,
    reader: &dyn TufOriginReader,
    req: &TufSyncRequest<'_>,
) -> Result<SyncedTufTarget, UpdateError> {
    let mut staged = trust.clone();
    let meta = sync_tuf_metadata(&mut staged, reader, req.now, req.consistent_snapshots)?;

    let rollout_decision = if let Some(plan) = &meta.rollout {
        let decision = admit_device_at(
            req.device_id,
            &plan.signed,
            req.is_self_hosted,
            req.deployment_id,
            req.now,
        );
        match &decision {
            AdmissionDecision::Admitted { .. } => Some(decision),
            AdmissionDecision::Deferred {
                ring_index,
                not_before,
            } => {
                return Err(UpdateError::HaltedRelease(format!(
                    "release {} deferred in ring {ring_index} until {not_before}",
                    plan.signed.release_id
                )));
            }
            AdmissionDecision::Held { reason } => {
                return Err(UpdateError::HaltedRelease(format!(
                    "release {} held: {reason}",
                    plan.signed.release_id
                )));
            }
        }
    } else {
        None
    };

    let selected =
        select_targets_metadata(reader, &meta, req.target_path, req.consistent_snapshots)?;
    let chosen_targets = selected.as_ref();

    let Some(descriptor) = chosen_targets.signed.targets.get(req.target_path).cloned() else {
        return Err(UpdateError::TargetNotFound(req.target_path.to_owned()));
    };

    if let Some(pinned) = req.pinned_version
        && descriptor.version != pinned
    {
        return Err(UpdateError::InvalidSlotTransition(format!(
            "target `{}` version `{}` ignored because version pin `{pinned}` is active",
            req.target_path, descriptor.version
        )));
    }

    let fetch_path = if req.consistent_snapshots {
        consistent_target_path(req.target_path, &descriptor.sha256)?
    } else {
        req.target_path.to_owned()
    };
    let target_bytes = reader.read_target(&fetch_path, &descriptor.sha256, descriptor.length)?;
    let resolved_dsse = match req.dsse {
        Some(env) => Some(env.clone()),
        None => load_target_dsse(reader, &fetch_path, req.target_path)?,
    };

    staged.verify_target_artifact(
        TufRootKind::Project,
        &meta.snapshot,
        chosen_targets,
        meta.freshness.as_ref(),
        &TargetArtifact {
            path: req.target_path,
            bytes: &target_bytes,
            dsse: resolved_dsse.as_ref(),
        },
        req.now,
    )?;

    *trust = staged;
    Ok(SyncedTufTarget {
        target_path: req.target_path.to_owned(),
        descriptor,
        bytes: target_bytes,
        dsse: resolved_dsse,
        verification: meta.verification,
        rotated_roots: meta.rotated_roots,
        rollout: rollout_decision,
    })
}

fn select_targets_metadata<'a>(
    reader: &dyn TufOriginReader,
    meta: &'a SyncedTufMetadata,
    target_path: &str,
    consistent: bool,
) -> Result<SelectedTargets<'a>, UpdateError> {
    if let Some(bin) = &meta.binaries
        && bin.signed.targets.contains_key(target_path)
    {
        return Ok(SelectedTargets::Borrowed(bin));
    }
    if meta.targets.signed.targets.contains_key(target_path) {
        return Ok(SelectedTargets::Borrowed(&meta.targets));
    }
    const CONTENT_ROLES: &[(TufRole, &str)] = &[
        (TufRole::Content, "content.json"),
        (TufRole::ContentDetection, "content_detection.json"),
        (TufRole::ContentPolicy, "content_policy.json"),
        (TufRole::ContentAdapters, "content_adapters.json"),
        (TufRole::ContentDictionary, "content_dictionary.json"),
        (TufRole::IntelBase, "intel_base.json"),
        (TufRole::IntelRapid, "intel_rapid.json"),
    ];
    for (role, file_name) in CONTENT_ROLES {
        if let Some(parsed) = load_optional_snapshot_targets(
            reader,
            &meta.snapshot.signed.meta,
            *role,
            file_name,
            consistent,
        )? && parsed.signed.targets.contains_key(target_path)
        {
            return Ok(SelectedTargets::Owned(parsed));
        }
    }
    Err(UpdateError::TargetNotFound(target_path.to_owned()))
}

fn load_optional_snapshot_targets(
    reader: &dyn TufOriginReader,
    meta_map: &BTreeMap<TufRole, SnapshotTargetRef>,
    role: TufRole,
    base_name: &str,
    consistent: bool,
) -> Result<Option<SignedMetadata<TargetsMetadata>>, UpdateError> {
    let Some(snapshot_ref) = meta_map.get(&role) else {
        return Ok(None);
    };
    let fetch_path = metadata_fetch_path(base_name, snapshot_ref, consistent)?;
    let raw = read_required_metadata(reader, &fetch_path)?;
    let parsed: SignedMetadata<TargetsMetadata> = parse_signed_json(&fetch_path, &raw)?;
    Ok(Some(parsed))
}

fn read_required_metadata(
    reader: &dyn TufOriginReader,
    rel_path: &str,
) -> Result<Vec<u8>, UpdateError> {
    reader
        .read_metadata(rel_path, MAX_METADATA_BYTES)?
        .ok_or_else(|| UpdateError::TargetNotFound(format!("missing TUF metadata `{rel_path}`")))
}

fn metadata_fetch_path(
    base_name: &str,
    snap_ref: &SnapshotTargetRef,
    consistent: bool,
) -> Result<String, UpdateError> {
    if consistent {
        consistent_target_path(base_name, &snap_ref.sha256)
    } else {
        Ok(base_name.to_owned())
    }
}

fn parse_signed_json<T: DeserializeOwned>(rel_path: &str, bytes: &[u8]) -> Result<T, UpdateError> {
    serde_json::from_slice(bytes)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid `{rel_path}` JSON: {e}")))
}

fn load_target_dsse(
    reader: &dyn TufOriginReader,
    fetch_path: &str,
    target_path: &str,
) -> Result<Option<DsseEnvelope>, UpdateError> {
    let limits = DsseLimits::from_limits()?;
    let max_bytes = limits
        .max_payload_bytes
        .saturating_mul(2)
        .clamp(4096, MAX_METADATA_BYTES);
    let candidates = [
        format!("{fetch_path}.intoto.jsonl"),
        format!("{fetch_path}.dsse.json"),
        format!("{target_path}.intoto.jsonl"),
        format!("{target_path}.dsse.json"),
    ];
    for candidate in candidates {
        if let Some(raw) = reader.read_metadata(&candidate, max_bytes)? {
            let env: DsseEnvelope = parse_signed_json(&candidate, &raw)?;
            return Ok(Some(env));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsse::sign_dsse_envelope;
    use crate::tuf_types::{
        PackKind, RootKeyRole, SignerClass, canonical_json, canonical_sha256, sign_metadata,
    };
    use grdr_crypto::SigningKeypair;
    use grdr_model::TrustedKeyInfo;
    use std::collections::BTreeMap;

    struct MapOrigin {
        files: BTreeMap<String, Vec<u8>>,
    }

    impl TufOriginReader for MapOrigin {
        fn read_metadata(
            &self,
            rel_path: &str,
            max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, UpdateError> {
            let Some(bytes) = self.files.get(rel_path) else {
                return Ok(None);
            };
            if bytes.len() > max_bytes {
                return Err(UpdateError::MalformedMetadata(format!(
                    "`{rel_path}` exceeds {max_bytes} bytes"
                )));
            }
            Ok(Some(bytes.clone()))
        }

        fn read_target(
            &self,
            rel_path: &str,
            _expected_sha256: &str,
            _expected_len: u64,
        ) -> Result<Vec<u8>, UpdateError> {
            self.files
                .get(rel_path)
                .cloned()
                .ok_or_else(|| UpdateError::TargetNotFound(rel_path.to_owned()))
        }
    }

    fn key_pair_info() -> (SigningKeypair, TrustedKeyInfo) {
        let kp = SigningKeypair::generate().unwrap();
        let info = TrustedKeyInfo::general(kp.key_id(), kp.public_key_b64());
        (kp, info)
    }

    fn snap_ref(version: u64, bytes: &[u8]) -> SnapshotTargetRef {
        SnapshotTargetRef {
            version,
            sha256: canonical_sha256(bytes),
            length: u64::try_from(bytes.len()).unwrap_or(0),
        }
    }

    struct RepoFixture {
        root_v1: SignedMetadata<RootMetadata>,
        root_v2: SignedMetadata<RootMetadata>,
        origin: MapOrigin,
        now: Timestamp,
    }

    fn build_repo_fixture(target_bytes: &[u8], version: &str) -> RepoFixture {
        let now = Timestamp::from_second(1_760_000_000).unwrap();
        let expires = Timestamp::from_second(1_790_000_000).unwrap();
        let (r1, ri1) = key_pair_info();
        let (r2, ri2) = key_pair_info();
        let (t1, ti1) = key_pair_info();
        let (t2, ti2) = key_pair_info();
        let (b1, bi1) = key_pair_info();
        let (b2, bi2) = key_pair_info();
        let (snap_k, snap_i) = key_pair_info();
        let (ts_k, ts_i) = key_pair_info();
        let (content_k, content_i) = key_pair_info();
        let (rollout_k, rollout_i) = key_pair_info();

        let keys = BTreeMap::from([
            (ri1.key_id.clone(), ri1.clone()),
            (ri2.key_id.clone(), ri2.clone()),
            (ti1.key_id.clone(), ti1.clone()),
            (ti2.key_id.clone(), ti2.clone()),
            (bi1.key_id.clone(), bi1.clone()),
            (bi2.key_id.clone(), bi2.clone()),
            (snap_i.key_id.clone(), snap_i.clone()),
            (ts_i.key_id.clone(), ts_i.clone()),
            (content_i.key_id.clone(), content_i.clone()),
            (rollout_i.key_id.clone(), rollout_i.clone()),
        ]);
        let roles = BTreeMap::from([
            (
                TufRole::Root,
                RootKeyRole {
                    key_ids: vec![r1.key_id().into(), r2.key_id().into()],
                    threshold: 2,
                },
            ),
            (
                TufRole::Targets,
                RootKeyRole {
                    key_ids: vec![t1.key_id().into(), t2.key_id().into()],
                    threshold: 2,
                },
            ),
            (
                TufRole::Binaries,
                RootKeyRole {
                    key_ids: vec![b1.key_id().into(), b2.key_id().into()],
                    threshold: 2,
                },
            ),
            (
                TufRole::Snapshot,
                RootKeyRole {
                    key_ids: vec![snap_k.key_id().into()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Timestamp,
                RootKeyRole {
                    key_ids: vec![ts_k.key_id().into()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Content,
                RootKeyRole {
                    key_ids: vec![content_k.key_id().into()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Rollout,
                RootKeyRole {
                    key_ids: vec![rollout_k.key_id().into()],
                    threshold: 1,
                },
            ),
        ]);

        let root1 = sign_metadata(
            RootMetadata {
                root_kind: TufRootKind::Project,
                version: 1,
                expires,
                keys: keys.clone(),
                roles: roles.clone(),
                consistent_snapshot: None,
            },
            &[&r1, &r2],
        )
        .unwrap();
        let root2 = sign_metadata(
            RootMetadata {
                root_kind: TufRootKind::Project,
                version: 2,
                expires,
                keys,
                roles,
                consistent_snapshot: None,
            },
            &[&r1, &r2],
        )
        .unwrap();

        let target_sha = canonical_sha256(target_bytes);
        let target_len = u64::try_from(target_bytes.len()).unwrap_or(0);
        let desc = TargetDescriptor {
            role: TufRole::Binaries,
            pack_kind: PackKind::Binary,
            signer_class: SignerClass::ProjectBinaries,
            version: version.into(),
            generation: 5,
            sha256: target_sha.clone(),
            length: target_len,
        };
        let targets_meta = sign_metadata(
            TargetsMetadata {
                role: TufRole::Targets,
                version: 1,
                expires,
                targets: BTreeMap::new(),
            },
            &[&t1, &t2],
        )
        .unwrap();
        let binaries_meta = sign_metadata(
            TargetsMetadata {
                role: TufRole::Binaries,
                version: 5,
                expires,
                targets: BTreeMap::from([("grdr-linux-x86_64.grdrpack".into(), desc)]),
            },
            &[&b1, &b2],
        )
        .unwrap();

        let targets_canonical = canonical_json(&targets_meta.signed).unwrap();
        let binaries_canonical = canonical_json(&binaries_meta.signed).unwrap();
        let targets_ref = snap_ref(1, &targets_canonical);
        let binaries_ref = snap_ref(5, &binaries_canonical);
        let targets_bytes = canonical_json(&targets_meta).unwrap();
        let binaries_bytes = canonical_json(&binaries_meta).unwrap();
        let snapshot_meta = sign_metadata(
            SnapshotMetadata {
                version: 7,
                expires,
                meta: BTreeMap::from([
                    (TufRole::Targets, targets_ref.clone()),
                    (TufRole::Binaries, binaries_ref.clone()),
                ]),
                published_unix_s: None,
            },
            &[&snap_k],
        )
        .unwrap();
        let snapshot_canonical = canonical_json(&snapshot_meta.signed).unwrap();
        let snapshot_ref = snap_ref(7, &snapshot_canonical);
        let snapshot_bytes = canonical_json(&snapshot_meta).unwrap();
        let timestamp_meta = sign_metadata(
            TimestampMetadata {
                version: 7,
                expires,
                snapshot: snapshot_ref.clone(),
            },
            &[&ts_k],
        )
        .unwrap();
        let timestamp_bytes = canonical_json(&timestamp_meta).unwrap();
        let root2_bytes = canonical_json(&root2).unwrap();

        let consistent_target =
            consistent_target_path("grdr-linux-x86_64.grdrpack", &target_sha).unwrap();
        let dsse_stmt = serde_json::to_vec(&crate::dsse::DsseTargetStatement {
            target_path: "grdr-linux-x86_64.grdrpack".into(),
            sha256: target_sha.clone(),
            length: target_len,
        })
        .unwrap();
        let dsse_env = sign_dsse_envelope(
            "application/vnd.grdr.binary-manifest+json",
            &dsse_stmt,
            &[&b1, &b2],
        )
        .unwrap();
        let dsse_bytes = canonical_json(&dsse_env).unwrap();

        let files = BTreeMap::from([
            ("2.root.json".into(), root2_bytes),
            ("timestamp.json".into(), timestamp_bytes),
            (
                consistent_target_path("snapshot.json", &snapshot_ref.sha256).unwrap(),
                snapshot_bytes,
            ),
            (
                consistent_target_path("targets.json", &targets_ref.sha256).unwrap(),
                targets_bytes,
            ),
            (
                consistent_target_path("binaries.json", &binaries_ref.sha256).unwrap(),
                binaries_bytes,
            ),
            (format!("{consistent_target}.intoto.jsonl"), dsse_bytes),
            (consistent_target, target_bytes.to_vec()),
        ]);

        RepoFixture {
            root_v1: root1,
            root_v2: root2,
            origin: MapOrigin { files },
            now,
        }
    }

    #[test]
    fn tuf_client_rotates_root_verifies_target_and_enforces_pin_and_tamper() {
        let payload = b"signed-pack-payload".to_vec();
        let mut fixture = build_repo_fixture(&payload, "2.1.0");
        let mut trust = UpdateTrust::new(fixture.root_v1.clone(), fixture.now).unwrap();

        let pin_err = sync_and_verify_tuf_repository(
            &mut trust,
            &fixture.origin,
            &TufSyncRequest {
                device_id: "dev-1",
                deployment_id: "dep-1",
                is_self_hosted: false,
                target_path: "grdr-linux-x86_64.grdrpack",
                pinned_version: Some("2.0.0"),
                dsse: None,
                now: fixture.now,
                consistent_snapshots: true,
            },
        );
        assert!(
            matches!(pin_err, Err(UpdateError::InvalidSlotTransition(_))),
            "unexpected pin_err: {pin_err:?}"
        );
        assert_eq!(trust.project_root_version(), 1);

        let synced = sync_and_verify_tuf_repository(
            &mut trust,
            &fixture.origin,
            &TufSyncRequest {
                device_id: "dev-1",
                deployment_id: "dep-1",
                is_self_hosted: false,
                target_path: "grdr-linux-x86_64.grdrpack",
                pinned_version: None,
                dsse: None,
                now: fixture.now,
                consistent_snapshots: true,
            },
        )
        .unwrap();
        assert_eq!(synced.bytes, payload);
        assert_eq!(synced.rotated_roots, 1);
        assert_eq!(trust.project_root_version(), fixture.root_v2.signed.version);

        let consistent_payload_key =
            consistent_target_path("grdr-linux-x86_64.grdrpack", &synced.descriptor.sha256)
                .unwrap();
        fixture
            .origin
            .files
            .insert(consistent_payload_key, b"tampered-pack-payload".to_vec());
        let tamper_err = sync_and_verify_tuf_repository(
            &mut trust,
            &fixture.origin,
            &TufSyncRequest {
                device_id: "dev-1",
                deployment_id: "dep-1",
                is_self_hosted: false,
                target_path: "grdr-linux-x86_64.grdrpack",
                pinned_version: None,
                dsse: None,
                now: fixture.now,
                consistent_snapshots: true,
            },
        );
        assert!(matches!(
            tamper_err,
            Err(UpdateError::ArtifactIntegrity { .. })
        ));
    }
}
