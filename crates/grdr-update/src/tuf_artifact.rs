// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use crate::UpdateError;
use crate::dsse::{DsseEnvelope, validate_dsse_payload_type_for_pack, verify_dsse_envelope};
use crate::tuf::UpdateTrust;
use crate::tuf_helpers::{
    evaluate_deployment_vouch, validate_target_signing_role, verify_dsse_binding,
};
use crate::tuf_types::{
    FreshnessStatement, SignedMetadata, SnapshotMetadata, TargetDescriptor, TargetsMetadata,
    TufRole, TufRootKind, canonical_sha256, check_monotonic, collect_role_keys,
    enforce_root_separation, verify_role_signatures, verify_snapshot_link,
};

#[derive(Debug, Clone, Copy)]
pub struct TargetArtifact<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
    pub dsse: Option<&'a DsseEnvelope>,
}

#[derive(Debug, Clone, Copy)]
pub struct TargetSubject<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
}

impl UpdateTrust {
    pub fn verify_target_artifact(
        &mut self,
        root_kind: TufRootKind,
        snapshot: &SignedMetadata<SnapshotMetadata>,
        targets_meta: &SignedMetadata<TargetsMetadata>,
        freshness: Option<&SignedMetadata<FreshnessStatement>>,
        target: &TargetArtifact<'_>,
        now: Timestamp,
    ) -> Result<TargetDescriptor, UpdateError> {
        let TargetArtifact {
            path: target_path,
            bytes: artifact_bytes,
            dsse,
        } = *target;
        let subject = TargetSubject {
            path: target_path,
            bytes: artifact_bytes,
        };
        let (signing_role, descriptor) = self.verify_signed_target_entry(
            root_kind,
            snapshot,
            targets_meta,
            freshness,
            &subject,
            now,
        )?;
        let env = dsse.ok_or_else(|| {
            UpdateError::InvalidSignature(format!(
                "target `{target_path}` requires a signed DSSE envelope"
            ))
        })?;
        validate_dsse_payload_type_for_pack(&env.payload_type, descriptor.pack_kind)?;
        let root = self.root_for_kind(root_kind)?;
        let (keys, threshold) = collect_role_keys(root, descriptor.role)?;
        let payload_bytes = verify_dsse_envelope(env, &keys, threshold)?;
        verify_dsse_binding(&payload_bytes, target_path, &descriptor, artifact_bytes)?;

        self.trusted_snapshots
            .insert(root_kind, snapshot.signed.version);
        self.trusted_targets
            .insert((root_kind, signing_role), targets_meta.signed.version);
        Ok(descriptor)
    }

    /// Verifies TUF targets metadata, snapshot binding, and artefact digest when the caller
    /// authenticates the artefact bytes separately (for instance, via a Sigstore bundle).
    pub fn verify_targets_digest_attestation(
        &mut self,
        root_kind: TufRootKind,
        snapshot: &SignedMetadata<SnapshotMetadata>,
        targets_meta: &SignedMetadata<TargetsMetadata>,
        freshness: Option<&SignedMetadata<FreshnessStatement>>,
        target: &TargetSubject<'_>,
        now: Timestamp,
    ) -> Result<TargetDescriptor, UpdateError> {
        let (signing_role, descriptor) = self.verify_signed_target_entry(
            root_kind,
            snapshot,
            targets_meta,
            freshness,
            target,
            now,
        )?;
        self.trusted_snapshots
            .insert(root_kind, snapshot.signed.version);
        self.trusted_targets
            .insert((root_kind, signing_role), targets_meta.signed.version);
        Ok(descriptor)
    }

    fn verify_signed_target_entry(
        &self,
        root_kind: TufRootKind,
        snapshot: &SignedMetadata<SnapshotMetadata>,
        targets_meta: &SignedMetadata<TargetsMetadata>,
        freshness: Option<&SignedMetadata<FreshnessStatement>>,
        target: &TargetSubject<'_>,
        now: Timestamp,
    ) -> Result<(TufRole, TargetDescriptor), UpdateError> {
        let TargetSubject {
            path: target_path,
            bytes: artifact_bytes,
        } = *target;
        if snapshot.signed.version < 1 || targets_meta.signed.version < 1 {
            return Err(UpdateError::MalformedMetadata(
                "TUF snapshot and targets versions must be >= 1".into(),
            ));
        }
        let signing_role = validate_target_signing_role(root_kind, targets_meta.signed.role)?;

        let root = self.root_for_kind(root_kind)?;
        if root.expires <= now {
            return Err(UpdateError::MetadataExpired {
                role: format!("{root_kind:?}::root"),
                expired_at: root.expires.to_string(),
            });
        }
        verify_role_signatures(root, TufRole::Snapshot, snapshot)?;
        verify_role_signatures(root, signing_role, targets_meta)?;

        if targets_meta.signed.expires <= now {
            return Err(UpdateError::MetadataExpired {
                role: format!("{root_kind:?}::{signing_role:?}"),
                expired_at: targets_meta.signed.expires.to_string(),
            });
        }
        if snapshot.signed.expires <= now {
            let permitted = root_kind == TufRootKind::Project
                && freshness
                    .zip(self.deployment_root.as_ref())
                    .map(|(stmt, dep)| {
                        evaluate_deployment_vouch(
                            dep,
                            self.deployment_id.as_deref(),
                            self.project_root.version,
                            &snapshot.signed,
                            stmt,
                            now,
                        )
                        .is_ok_and(|ev| ev.install_permitted)
                    })
                    .unwrap_or(false);
            if !permitted {
                return Err(UpdateError::MetadataExpired {
                    role: format!("{root_kind:?}::snapshot"),
                    expired_at: snapshot.signed.expires.to_string(),
                });
            }
        }

        let trusted_snap = self.trusted_snapshots.get(&root_kind).copied().unwrap_or(0);
        check_monotonic(
            &format!("{root_kind:?}::snapshot"),
            snapshot.signed.version,
            trusted_snap,
        )?;
        let trusted_role = self
            .trusted_targets
            .get(&(root_kind, signing_role))
            .copied()
            .unwrap_or(0);
        check_monotonic(
            &format!("{root_kind:?}::{signing_role:?}"),
            targets_meta.signed.version,
            trusted_role,
        )?;

        verify_snapshot_link(
            &snapshot.signed,
            signing_role,
            targets_meta.signed.version,
            &targets_meta.signed,
        )?;

        let Some(descriptor) = targets_meta.signed.targets.get(target_path) else {
            return Err(UpdateError::TargetNotFound(target_path.to_owned()));
        };
        enforce_root_separation(root_kind, signing_role, descriptor)?;

        let actual_len = u64::try_from(artifact_bytes.len()).unwrap_or(u64::MAX);
        if actual_len != descriptor.length {
            return Err(UpdateError::ArtifactIntegrity {
                target: target_path.to_owned(),
                detail: format!("length {actual_len} != expected {}", descriptor.length),
            });
        }
        let actual_sha = canonical_sha256(artifact_bytes);
        if actual_sha != descriptor.sha256 {
            return Err(UpdateError::ArtifactIntegrity {
                target: target_path.to_owned(),
                detail: format!("sha256 {actual_sha} != expected {}", descriptor.sha256),
            });
        }

        Ok((signing_role, descriptor.clone()))
    }
}
