// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_model::TrustedKeyInfo;
use jiff::Timestamp;

use crate::UpdateError;
use crate::rollout_admission::SignedRolloutPlan;
use crate::tuf_helpers::{
    ProjectFreshnessInput, evaluate_deployment_vouch, evaluate_project_freshness,
    verify_timestamp_snapshot_pair,
};
use crate::tuf_rotation::roles_to_reset;
use crate::tuf_types::{
    FreshnessEvaluation, FreshnessStatement, RootMetadata, SignedMetadata, SnapshotMetadata,
    TargetsMetadata, TimestampMetadata, TrustVerificationResult, TufRole, TufRootKind,
    UpdateFreshness, check_monotonic, collect_role_keys, validate_deployment_id,
    verify_role_signatures, verify_root_self, verify_snapshot_link,
};

#[derive(Debug, Clone)]
pub struct UpdateTrust {
    pub(crate) project_root: RootMetadata,
    pub(crate) deployment_root: Option<RootMetadata>,
    pub(crate) deployment_id: Option<String>,
    pub(crate) trusted_timestamps: BTreeMap<TufRootKind, u64>,
    pub(crate) trusted_snapshots: BTreeMap<TufRootKind, u64>,
    pub(crate) trusted_targets: BTreeMap<(TufRootKind, TufRole), u64>,
}

impl UpdateTrust {
    pub fn new(
        project_root: SignedMetadata<RootMetadata>,
        now: Timestamp,
    ) -> Result<Self, UpdateError> {
        if project_root.signed.root_kind != TufRootKind::Project {
            return Err(UpdateError::UnauthorizedRoot(
                "initial root must be TufRootKind::Project".into(),
            ));
        }
        verify_root_self(&project_root, now)?;
        Ok(Self {
            project_root: project_root.signed,
            deployment_root: None,
            deployment_id: None,
            trusted_timestamps: BTreeMap::new(),
            trusted_snapshots: BTreeMap::new(),
            trusted_targets: BTreeMap::new(),
        })
    }

    pub fn with_deployment_root(
        mut self,
        deployment_root: SignedMetadata<RootMetadata>,
        now: Timestamp,
    ) -> Result<Self, UpdateError> {
        if self.deployment_root.is_some() {
            return Err(UpdateError::UnauthorizedRoot(
                "deployment root already pinned; use rotate_root".into(),
            ));
        }
        if deployment_root.signed.root_kind != TufRootKind::Deployment {
            return Err(UpdateError::UnauthorizedRoot(
                "deployment root must be TufRootKind::Deployment".into(),
            ));
        }
        verify_root_self(&deployment_root, now)?;
        self.deployment_root = Some(deployment_root.signed);
        Ok(self)
    }

    pub fn with_deployment_id(
        mut self,
        deployment_id: impl Into<String>,
    ) -> Result<Self, UpdateError> {
        let id = deployment_id.into();
        validate_deployment_id(&id)?;
        self.deployment_id = Some(id);
        Ok(self)
    }

    /// Recovers from an expired pinned project root by verifying its self-signatures and
    /// stepping through `chain` to a non-expired successor root.
    pub fn recover_expired_project_root(
        old_root: SignedMetadata<RootMetadata>,
        chain: &[SignedMetadata<RootMetadata>],
        now: Timestamp,
    ) -> Result<Self, UpdateError> {
        if old_root.signed.root_kind != TufRootKind::Project || old_root.signed.version < 1 {
            return Err(UpdateError::UnauthorizedRoot(
                "expired pin recovery requires valid TufRootKind::Project root".into(),
            ));
        }
        verify_role_signatures(&old_root.signed, TufRole::Root, &old_root)?;
        let mut trust = Self {
            project_root: old_root.signed,
            deployment_root: None,
            deployment_id: None,
            trusted_timestamps: BTreeMap::new(),
            trusted_snapshots: BTreeMap::new(),
            trusted_targets: BTreeMap::new(),
        };
        trust.rotate_root_chain(TufRootKind::Project, chain, now)?;
        Ok(trust)
    }

    #[must_use]
    pub fn project_root(&self) -> &RootMetadata {
        &self.project_root
    }

    #[must_use]
    pub fn project_root_expires(&self) -> Timestamp {
        self.project_root.expires
    }

    #[must_use]
    pub fn project_root_version(&self) -> u64 {
        self.project_root.version
    }

    pub fn project_content_role_keys(&self) -> Result<(Vec<TrustedKeyInfo>, u32), UpdateError> {
        collect_role_keys(&self.project_root, TufRole::Content)
    }

    pub fn project_binaries_role_keys(&self) -> Result<(Vec<TrustedKeyInfo>, u32), UpdateError> {
        collect_role_keys(&self.project_root, TufRole::Binaries)
    }

    pub fn rotate_root(
        &mut self,
        kind: TufRootKind,
        next_root: SignedMetadata<RootMetadata>,
        now: Timestamp,
    ) -> Result<(), UpdateError> {
        self.step_root(kind, next_root, now, false)
    }

    pub fn rotate_root_chain(
        &mut self,
        kind: TufRootKind,
        roots: &[SignedMetadata<RootMetadata>],
        now: Timestamp,
    ) -> Result<(), UpdateError> {
        if roots.is_empty() {
            return Err(UpdateError::MalformedMetadata(
                "root rotation chain must contain at least one root".into(),
            ));
        }
        let mut staged = self.clone();
        for next in roots {
            staged.step_root(kind, next.clone(), now, true)?;
        }
        let final_root = staged.root_for_kind(kind)?;
        if final_root.expires <= now {
            return Err(UpdateError::MetadataExpired {
                role: format!("{kind:?}::root"),
                expired_at: final_root.expires.to_string(),
            });
        }
        *self = staged;
        Ok(())
    }

    fn step_root(
        &mut self,
        kind: TufRootKind,
        next_root: SignedMetadata<RootMetadata>,
        now: Timestamp,
        allow_expired_intermediate: bool,
    ) -> Result<(), UpdateError> {
        if next_root.signed.root_kind != kind {
            return Err(UpdateError::UnauthorizedRoot(
                "root rotation kind mismatch".into(),
            ));
        }
        if !allow_expired_intermediate && next_root.signed.expires <= now {
            return Err(UpdateError::MetadataExpired {
                role: format!("{kind:?}::root"),
                expired_at: next_root.signed.expires.to_string(),
            });
        }
        let current = self.root_for_kind(kind)?;
        let expected_next = current.version.checked_add(1).ok_or_else(|| {
            UpdateError::MalformedMetadata(format!("{kind:?}::root version overflow"))
        })?;
        if next_root.signed.version <= current.version {
            return Err(UpdateError::RollbackDetected {
                role: format!("{kind:?}::root"),
                found: next_root.signed.version,
                trusted: current.version,
            });
        }
        if next_root.signed.version != expected_next {
            return Err(UpdateError::MalformedMetadata(format!(
                "{kind:?}::root rotation must advance sequentially from {} to {}, got {}",
                current.version, expected_next, next_root.signed.version
            )));
        }
        verify_role_signatures(current, TufRole::Root, &next_root)?;
        verify_role_signatures(&next_root.signed, TufRole::Root, &next_root)?;

        let previous = current.clone();
        match kind {
            TufRootKind::Project => self.project_root = next_root.signed.clone(),
            TufRootKind::Deployment => self.deployment_root = Some(next_root.signed.clone()),
        }
        self.recover_from_rotated_keys(kind, &previous, &next_root.signed);
        Ok(())
    }

    /// TUF 5.3.11: when the keys of the timestamp, snapshot or targets role change, the trusted
    /// version counters of the roles they sign are dropped so a recovered signer can publish
    /// lower version numbers than the compromised key did.
    fn recover_from_rotated_keys(
        &mut self,
        kind: TufRootKind,
        previous: &RootMetadata,
        next: &RootMetadata,
    ) {
        let reset = roles_to_reset(&previous.roles, &next.roles);
        if reset.contains(&TufRole::Timestamp) {
            self.trusted_timestamps.remove(&kind);
        }
        if reset.contains(&TufRole::Snapshot) {
            self.trusted_snapshots.remove(&kind);
        }
        self.trusted_targets
            .retain(|(root_kind, role), _| *root_kind != kind || !reset.contains(role));
    }

    /// Verifies that `snapshot` is non-expired and signed by the project root's `Snapshot` role.
    pub fn verify_snapshot_signed(
        &self,
        snapshot: &SignedMetadata<SnapshotMetadata>,
        now: Timestamp,
    ) -> Result<(), UpdateError> {
        if self.project_root.expires <= now {
            return Err(UpdateError::MetadataExpired {
                role: "Project::root".into(),
                expired_at: self.project_root.expires.to_string(),
            });
        }
        if snapshot.signed.expires <= now {
            return Err(UpdateError::MetadataExpired {
                role: "Project::snapshot".into(),
                expired_at: snapshot.signed.expires.to_string(),
            });
        }
        verify_role_signatures(&self.project_root, TufRole::Snapshot, snapshot)
    }

    /// Checks `rollout.json`: signed by the project root's `Rollout` role threshold, and listed in
    /// a non-expired snapshot signed by the `Snapshot` role with matching version and digest, so an
    /// older or expired plan cannot be substituted for the current one.
    pub fn verify_rollout_plan(
        &self,
        plan: &SignedMetadata<SignedRolloutPlan>,
        snapshot: &SignedMetadata<SnapshotMetadata>,
        now: Timestamp,
    ) -> Result<(), UpdateError> {
        self.verify_snapshot_signed(snapshot, now)?;
        verify_role_signatures(&self.project_root, TufRole::Rollout, plan)?;
        let listed = snapshot.signed.meta.get(&TufRole::Rollout).ok_or_else(|| {
            UpdateError::MixAndMatchDetected("snapshot does not list rollout.json".into())
        })?;
        if listed.version != plan.signed.generation {
            return Err(UpdateError::MixAndMatchDetected(format!(
                "rollout.json generation {} does not match snapshot version {}",
                plan.signed.generation, listed.version
            )));
        }
        let (sha256, length) = plan.signed.snapshot_reference()?;
        if listed.sha256 != sha256 || listed.length != length {
            return Err(UpdateError::MixAndMatchDetected(
                "rollout.json does not match its snapshot entry".into(),
            ));
        }
        Ok(())
    }

    pub fn verify_project_chain(
        &mut self,
        timestamp: &SignedMetadata<TimestampMetadata>,
        snapshot: &SignedMetadata<SnapshotMetadata>,
        targets: &SignedMetadata<TargetsMetadata>,
        binaries: Option<&SignedMetadata<TargetsMetadata>>,
        freshness: Option<&SignedMetadata<FreshnessStatement>>,
        now: Timestamp,
    ) -> Result<TrustVerificationResult, UpdateError> {
        self.verify_chain_core(TufRootKind::Project, timestamp, snapshot, targets, now)?;

        if let Some(bin_meta) = binaries {
            if bin_meta.signed.role != TufRole::Binaries {
                return Err(UpdateError::UnauthorizedRoot(
                    "binaries metadata role must be TufRole::Binaries".into(),
                ));
            }
            if bin_meta.signed.version < 1 {
                return Err(UpdateError::MalformedMetadata(
                    "binaries metadata version must be >= 1".into(),
                ));
            }
            verify_role_signatures(&self.project_root, TufRole::Binaries, bin_meta)?;
            let trusted_bin = self
                .trusted_targets
                .get(&(TufRootKind::Project, TufRole::Binaries))
                .copied()
                .unwrap_or(0);
            check_monotonic("project::binaries", bin_meta.signed.version, trusted_bin)?;
            verify_snapshot_link(
                &snapshot.signed,
                TufRole::Binaries,
                bin_meta.signed.version,
                &bin_meta.signed,
            )?;
        }

        let eval = self.evaluate_freshness(
            &timestamp.signed,
            &snapshot.signed,
            &targets.signed,
            binaries.map(|b| &b.signed),
            freshness,
            now,
        )?;
        if !eval.install_permitted {
            return Err(UpdateError::MetadataExpired {
                role: "project::chain".into(),
                expired_at: eval.reason.unwrap_or_else(|| "expired".into()),
            });
        }

        self.record_verified(
            TufRootKind::Project,
            timestamp.signed.version,
            snapshot.signed.version,
            targets.signed.version,
        );
        if let Some(bin_meta) = binaries {
            self.trusted_targets.insert(
                (TufRootKind::Project, TufRole::Binaries),
                bin_meta.signed.version,
            );
        }

        Ok(TrustVerificationResult {
            root_kind: TufRootKind::Project,
            freshness: eval.freshness,
            enforcement_active: true,
            snapshot_version: snapshot.signed.version,
            targets_version: targets.signed.version,
        })
    }

    pub fn verify_project_timestamp_snapshot(
        &mut self,
        timestamp: &SignedMetadata<TimestampMetadata>,
        snapshot: &SignedMetadata<SnapshotMetadata>,
        freshness: Option<&SignedMetadata<FreshnessStatement>>,
        now: Timestamp,
    ) -> Result<(), UpdateError> {
        let trusted_ts = self
            .trusted_timestamps
            .get(&TufRootKind::Project)
            .copied()
            .unwrap_or(0);
        let trusted_snap = self
            .trusted_snapshots
            .get(&TufRootKind::Project)
            .copied()
            .unwrap_or(0);
        verify_timestamp_snapshot_pair(
            TufRootKind::Project,
            &self.project_root,
            timestamp,
            snapshot,
            trusted_ts,
            trusted_snap,
            now,
        )?;
        if (timestamp.signed.expires <= now || snapshot.signed.expires <= now)
            && !freshness
                .zip(self.deployment_root.as_ref())
                .is_some_and(|(stmt, dep)| {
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
        {
            return Err(UpdateError::MetadataExpired {
                role: "Project::timestamp".into(),
                expired_at: timestamp
                    .signed
                    .expires
                    .min(snapshot.signed.expires)
                    .to_string(),
            });
        }
        self.trusted_timestamps
            .insert(TufRootKind::Project, timestamp.signed.version);
        self.trusted_snapshots
            .insert(TufRootKind::Project, snapshot.signed.version);
        Ok(())
    }

    pub fn verify_deployment_chain(
        &mut self,
        timestamp: &SignedMetadata<TimestampMetadata>,
        snapshot: &SignedMetadata<SnapshotMetadata>,
        targets: &SignedMetadata<TargetsMetadata>,
        now: Timestamp,
    ) -> Result<TrustVerificationResult, UpdateError> {
        self.verify_chain_core(TufRootKind::Deployment, timestamp, snapshot, targets, now)?;

        if timestamp.signed.expires <= now
            || snapshot.signed.expires <= now
            || targets.signed.expires <= now
        {
            return Err(UpdateError::MetadataExpired {
                role: "deployment::chain".into(),
                expired_at: now.to_string(),
            });
        }

        self.record_verified(
            TufRootKind::Deployment,
            timestamp.signed.version,
            snapshot.signed.version,
            targets.signed.version,
        );

        Ok(TrustVerificationResult {
            root_kind: TufRootKind::Deployment,
            freshness: UpdateFreshness::Current,
            enforcement_active: true,
            snapshot_version: snapshot.signed.version,
            targets_version: targets.signed.version,
        })
    }

    pub fn evaluate_freshness(
        &self,
        timestamp: &TimestampMetadata,
        snapshot: &SnapshotMetadata,
        targets: &TargetsMetadata,
        binaries: Option<&TargetsMetadata>,
        freshness: Option<&SignedMetadata<FreshnessStatement>>,
        now: Timestamp,
    ) -> Result<FreshnessEvaluation, UpdateError> {
        evaluate_project_freshness(&ProjectFreshnessInput {
            project_root: &self.project_root,
            deployment_root: self.deployment_root.as_ref(),
            expected_deployment_id: self.deployment_id.as_deref(),
            timestamp,
            snapshot,
            targets,
            binaries,
            freshness,
            now,
        })
    }

    pub(crate) fn root_for_kind(&self, kind: TufRootKind) -> Result<&RootMetadata, UpdateError> {
        match kind {
            TufRootKind::Project => Ok(&self.project_root),
            TufRootKind::Deployment => self
                .deployment_root
                .as_ref()
                .ok_or_else(|| UpdateError::UnauthorizedRoot("no deployment root pinned".into())),
        }
    }

    fn verify_chain_core(
        &self,
        kind: TufRootKind,
        timestamp: &SignedMetadata<TimestampMetadata>,
        snapshot: &SignedMetadata<SnapshotMetadata>,
        targets: &SignedMetadata<TargetsMetadata>,
        now: Timestamp,
    ) -> Result<(), UpdateError> {
        if targets.signed.version < 1 {
            return Err(UpdateError::MalformedMetadata(
                "TUF targets version must be >= 1".into(),
            ));
        }
        if targets.signed.role != TufRole::Targets {
            return Err(UpdateError::UnauthorizedRoot(
                "top-level targets metadata must carry TufRole::Targets".into(),
            ));
        }
        let root = self.root_for_kind(kind)?;
        let trusted_ts = self.trusted_timestamps.get(&kind).copied().unwrap_or(0);
        let trusted_snap = self.trusted_snapshots.get(&kind).copied().unwrap_or(0);
        verify_timestamp_snapshot_pair(
            kind,
            root,
            timestamp,
            snapshot,
            trusted_ts,
            trusted_snap,
            now,
        )?;
        verify_role_signatures(root, TufRole::Targets, targets)?;
        let trusted_tgt = self
            .trusted_targets
            .get(&(kind, TufRole::Targets))
            .copied()
            .unwrap_or(0);
        check_monotonic(
            &format!("{kind:?}::targets"),
            targets.signed.version,
            trusted_tgt,
        )?;
        verify_snapshot_link(
            &snapshot.signed,
            TufRole::Targets,
            targets.signed.version,
            &targets.signed,
        )
    }

    fn record_verified(&mut self, kind: TufRootKind, ts_ver: u64, snap_ver: u64, targets_ver: u64) {
        self.trusted_timestamps.insert(kind, ts_ver);
        self.trusted_snapshots.insert(kind, snap_ver);
        self.trusted_targets
            .insert((kind, TufRole::Targets), targets_ver);
    }
}
