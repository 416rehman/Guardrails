// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Dual-root TUF + DSSE verification, signed artifact typestate witness, CDN lag
//! gating, and compatibility range verification (`D-22`, `D-36`, `D-37`, `D-71`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use grdr_compat::{CompatMatrix, ProtocolCapability, SemVer};
use grdr_crypto::SigningKeypair;
use grdr_model::api::TrustedKeyInfo;
use grdr_os_clock::Clock;
use grdr_update::{
    DsseEnvelope, DsseLimits, FreshnessStatement, PackKind, RootKeyRole, RootMetadata,
    SignedMetadata, SnapshotMetadata, TargetArtifact, TargetsMetadata, TimestampMetadata, TufRole,
    TufRootKind, UpdateTrust, canonical_sha256,
};

use crate::dsse_guard::verify_dsse_envelope_strict;
use crate::error::UpdaterError;
use crate::p7_delta::{
    SignedPackCompatHeader, enforce_p7_json_purity_for_kind, max_bytes_for_pack,
    validate_safe_target_path,
};
use crate::tuf_freshness::{assess_cdn_lag_window, verify_bundle_freshness_window};
use crate::tuf_journal::{
    TufJournalState, check_persisted_versions, collect_chain_resets, persist_bundle_versions,
    persist_rotated_tuf_journal, trusted_keys_for_root_role,
};

pub use crate::p7_delta::{ComponentVersionCheck, check_bundle_compatibility};

const DEFAULT_HOST_CAPABILITIES: [ProtocolCapability; 6] = [
    ProtocolCapability::McpToolPinning,
    ProtocolCapability::SignedReceipts,
    ProtocolCapability::SessionLabels,
    ProtocolCapability::FastpathFloor,
    ProtocolCapability::Ocsf19Export,
    ProtocolCapability::StepUpApproval,
];

static EMPTY_ROLES: BTreeMap<TufRole, RootKeyRole> = BTreeMap::new();

/// CDN replication freshness classification relative to trusted clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdnFreshnessStatus {
    Current,
    ToleratedCdnLag { lag_s: i64 },
}

/// Bundle passed to [`DualRootVerifier::verify_bundle`] prior to A/B slot activation.
pub struct StagedUpdateBundle<'a> {
    pub root_kind: TufRootKind,
    pub pack_kind: PackKind,
    pub channel: &'a str,
    pub target_path: &'a str,
    pub component_name: &'a str,
    pub snapshot_published_unix_s: i64,
    pub artifact_bytes: &'a [u8],
    pub timestamp: &'a SignedMetadata<TimestampMetadata>,
    pub snapshot: &'a SignedMetadata<SnapshotMetadata>,
    pub targets: &'a SignedMetadata<TargetsMetadata>,
    pub binaries_targets: Option<&'a SignedMetadata<TargetsMetadata>>,
    pub freshness: Option<&'a SignedMetadata<FreshnessStatement>>,
    pub dsse_envelope: &'a DsseEnvelope,
    pub compat_matrix: &'a CompatMatrix,
}

/// Outcome of opening persisted TUF state for the updater worker.
pub enum WorkerVerifierOpen {
    Active(Box<DualRootVerifier>),
    ExpiredProjectRoot {
        deployment_root: Option<SignedMetadata<RootMetadata>>,
        deployment_id: Option<String>,
    },
}

pub(crate) struct VerifierPersistence {
    pub(crate) state_root: PathBuf,
    pub(crate) signer: SigningKeypair,
    pub(crate) state: TufJournalState,
}

/// Dual-root TUF + DSSE + compatibility gate verifier (`ARCH-004`).
pub struct DualRootVerifier {
    trust: UpdateTrust,
    project_root: RootMetadata,
    deployment_root: Option<RootMetadata>,
    deployment_id: Option<String>,
    max_cdn_lag_s: i64,
    dsse_limits: DsseLimits,
    host_capabilities: Vec<ProtocolCapability>,
    pub(crate) persistence: Option<VerifierPersistence>,
}

impl DualRootVerifier {
    /// Construct a verifier rooted at pinned `Project` root (and optional `Deployment` root).
    pub fn new(
        project_root: SignedMetadata<RootMetadata>,
        deployment_root: Option<SignedMetadata<RootMetadata>>,
        clock: &dyn Clock,
    ) -> Result<Self, UpdaterError> {
        let now = clock.now_wall().map_err(|e| UpdaterError::ClockFailed {
            detail: e.to_string(),
        })?;
        Self::with_timestamp(project_root, deployment_root, now)
    }

    /// Construct and persist TUF root + monotonic metadata version watermarks under `state_root`.
    pub fn open_or_init(
        state_root: &Path,
        signer: &SigningKeypair,
        project_root: SignedMetadata<RootMetadata>,
        deployment_root: Option<SignedMetadata<RootMetadata>>,
        clock: &dyn Clock,
    ) -> Result<Self, UpdaterError> {
        Self::open_or_init_bound(
            state_root,
            signer,
            Some(project_root),
            deployment_root,
            None,
            clock,
        )
    }

    /// Pin the expected `deployment_id` enforced on offline `FreshnessStatement`s.
    pub fn with_deployment_id(
        mut self,
        deployment_id: impl Into<String>,
    ) -> Result<Self, UpdaterError> {
        let dep_id = deployment_id.into();
        self.trust = self.trust.with_deployment_id(dep_id.clone()).map_err(|e| {
            UpdaterError::TufVerification {
                detail: e.to_string(),
            }
        })?;
        self.deployment_id = Some(dep_id);
        Ok(self)
    }

    /// Construct deterministically at explicit `jiff::Timestamp`.
    pub fn with_timestamp(
        project_root: SignedMetadata<RootMetadata>,
        deployment_root: Option<SignedMetadata<RootMetadata>>,
        now: jiff::Timestamp,
    ) -> Result<Self, UpdaterError> {
        let project_meta = project_root.signed.clone();
        let dep_meta = deployment_root.as_ref().map(|d| d.signed.clone());
        let mut trust =
            UpdateTrust::new(project_root, now).map_err(|e| UpdaterError::TufVerification {
                detail: e.to_string(),
            })?;
        if let Some(dep_root) = deployment_root {
            trust = trust.with_deployment_root(dep_root, now).map_err(|e| {
                UpdaterError::TufVerification {
                    detail: e.to_string(),
                }
            })?;
        }
        Self::build_from_trust(trust, project_meta, dep_meta, None, None)
    }

    pub(crate) fn build_from_trust(
        trust: UpdateTrust,
        project_root: RootMetadata,
        deployment_root: Option<RootMetadata>,
        deployment_id: Option<String>,
        persistence: Option<VerifierPersistence>,
    ) -> Result<Self, UpdaterError> {
        let max_cdn_lag_s =
            i64::try_from(crate::limits::limits()?.max_cdn_lag_s).unwrap_or(i64::MAX);
        Ok(Self {
            trust,
            project_root,
            deployment_root,
            deployment_id,
            max_cdn_lag_s,
            dsse_limits: DsseLimits::from_limits().map_err(|e| UpdaterError::TufVerification {
                detail: e.to_string(),
            })?,
            host_capabilities: DEFAULT_HOST_CAPABILITIES.to_vec(),
            persistence,
        })
    }

    /// The project root the verifier trusts now: the persisted one after rotations, else the pinned one.
    #[must_use]
    pub fn project_root_signed(&self) -> Option<&SignedMetadata<RootMetadata>> {
        self.persistence.as_ref().map(|p| &p.state.project_root)
    }

    /// Restrict supported host capabilities used during `D-71` compatibility negotiation.
    #[must_use]
    pub fn with_host_capabilities(mut self, host_capabilities: Vec<ProtocolCapability>) -> Self {
        self.host_capabilities = host_capabilities;
        self
    }

    /// Configure strict DSSE decode bounds enforced before TUF target payload parsing.
    #[must_use]
    pub fn with_dsse_limits(mut self, dsse_limits: DsseLimits) -> Self {
        self.dsse_limits = dsse_limits;
        self
    }

    /// Perform single-step TUF root rotation via `UpdateTrust`, persisting signed state if enabled.
    pub fn rotate_root(
        &mut self,
        kind: TufRootKind,
        next_root: SignedMetadata<RootMetadata>,
        now: jiff::Timestamp,
    ) -> Result<(), UpdaterError> {
        let mut staged_trust = self.trust.clone();
        staged_trust
            .rotate_root(kind, next_root.clone(), now)
            .map_err(|e| UpdaterError::TufVerification {
                detail: e.to_string(),
            })?;
        let reset =
            collect_chain_resets(self.current_roles(kind), std::slice::from_ref(&next_root));
        self.apply_root_rotation_state(kind, staged_trust, next_root, &reset)
    }

    /// Perform multi-hop TUF root chain rotation (across expired intermediates) with final expiry check.
    pub fn rotate_root_chain(
        &mut self,
        kind: TufRootKind,
        roots: &[SignedMetadata<RootMetadata>],
        now: jiff::Timestamp,
    ) -> Result<(), UpdaterError> {
        let final_root = roots
            .last()
            .cloned()
            .ok_or_else(|| UpdaterError::TufVerification {
                detail: "root rotation chain must contain at least one root".to_string(),
            })?;
        let mut staged_trust = self.trust.clone();
        staged_trust
            .rotate_root_chain(kind, roots, now)
            .map_err(|e| UpdaterError::TufVerification {
                detail: e.to_string(),
            })?;
        let reset = collect_chain_resets(self.current_roles(kind), roots);
        self.apply_root_rotation_state(kind, staged_trust, final_root, &reset)
    }

    fn current_roles(&self, kind: TufRootKind) -> &BTreeMap<TufRole, RootKeyRole> {
        match kind {
            TufRootKind::Project => &self.project_root.roles,
            TufRootKind::Deployment => self
                .deployment_root
                .as_ref()
                .map_or(&EMPTY_ROLES, |r| &r.roles),
        }
    }

    fn apply_root_rotation_state(
        &mut self,
        kind: TufRootKind,
        staged_trust: UpdateTrust,
        final_root: SignedMetadata<RootMetadata>,
        reset: &BTreeSet<TufRole>,
    ) -> Result<(), UpdaterError> {
        let final_meta = final_root.signed.clone();
        if let Some(pers) = &mut self.persistence {
            persist_rotated_tuf_journal(
                &pers.state_root,
                &pers.signer,
                &mut pers.state,
                kind,
                final_root,
                reset,
            )?;
        }
        self.trust = staged_trust;
        match kind {
            TufRootKind::Project => self.project_root = final_meta,
            TufRootKind::Deployment => self.deployment_root = Some(final_meta),
        }
        Ok(())
    }

    /// Verify CDN freshness, dual-root authority, DSSE limits + TUF, P7 purity, and compatibility.
    pub fn verify_bundle(
        &mut self,
        bundle: &StagedUpdateBundle<'_>,
        now: jiff::Timestamp,
    ) -> Result<VerifiedUpdateArtifact, UpdaterError> {
        validate_safe_target_path(bundle.target_path)?;
        if bundle.component_name.trim().is_empty() {
            return Err(UpdaterError::CompatibilityRejected {
                component: String::new(),
                code: "GRDR-COMPAT-0003".to_string(),
                reason: "bundle component_name cannot be empty".to_string(),
            });
        }
        enforce_pack_authority(bundle.root_kind, bundle.pack_kind)?;

        let max_bytes = max_bytes_for_pack(bundle.pack_kind);
        let actual_bytes = u64::try_from(bundle.artifact_bytes.len()).unwrap_or(u64::MAX);
        if actual_bytes > max_bytes {
            return Err(UpdaterError::BudgetExceeded {
                channel: bundle.channel.to_string(),
                actual_bytes,
                max_bytes,
            });
        }

        if let Some(pers) = &self.persistence {
            check_persisted_versions(
                &pers.state,
                bundle.root_kind,
                bundle.timestamp.signed.version,
                bundle.snapshot.signed.version,
                bundle.targets.signed.version,
                bundle.binaries_targets.as_ref().map(|b| b.signed.version),
            )?;
        }

        let mut staged_trust = self.trust.clone();
        match bundle.root_kind {
            TufRootKind::Project => {
                staged_trust
                    .verify_project_chain(
                        bundle.timestamp,
                        bundle.snapshot,
                        bundle.targets,
                        bundle.binaries_targets,
                        bundle.freshness,
                        now,
                    )
                    .map_err(|e| UpdaterError::TufVerification {
                        detail: e.to_string(),
                    })?;
            }
            TufRootKind::Deployment => {
                staged_trust
                    .verify_deployment_chain(bundle.timestamp, bundle.snapshot, bundle.targets, now)
                    .map_err(|e| UpdaterError::TufVerification {
                        detail: e.to_string(),
                    })?;
            }
        }

        let cdn_status = verify_bundle_freshness_window(
            bundle,
            self.deployment_root.as_ref(),
            self.deployment_id.as_deref(),
            self.project_root.version,
            self.max_cdn_lag_s,
            now,
        )?;

        let target_meta = if bundle.pack_kind == PackKind::Binary {
            bundle
                .binaries_targets
                .ok_or_else(|| UpdaterError::TufVerification {
                    detail: "PackKind::Binary requires mandatory TufRole::Binaries metadata"
                        .to_string(),
                })?
        } else {
            bundle.targets
        };

        let target_descriptor = target_meta
            .signed
            .targets
            .get(bundle.target_path)
            .ok_or_else(|| UpdaterError::TufVerification {
                detail: format!(
                    "target path '{}' missing from TUF metadata",
                    bundle.target_path
                ),
            })?;
        let (trusted_keys, threshold) =
            self.trusted_keys_for_role(bundle.root_kind, target_descriptor.role)?;
        verify_dsse_envelope_strict(
            bundle.dsse_envelope,
            bundle.pack_kind,
            &trusted_keys,
            threshold,
            &self.dsse_limits,
        )?;

        let verified_target = staged_trust
            .verify_target_artifact(
                bundle.root_kind,
                bundle.snapshot,
                target_meta,
                bundle.freshness,
                &TargetArtifact {
                    path: bundle.target_path,
                    bytes: bundle.artifact_bytes,
                    dsse: Some(bundle.dsse_envelope),
                },
                now,
            )
            .map_err(|e| UpdaterError::TufVerification {
                detail: e.to_string(),
            })?;

        let parsed_target_ver = SemVer::parse(&verified_target.version).map_err(|e| {
            UpdaterError::CompatibilityRejected {
                component: bundle.component_name.to_string(),
                code: "GRDR-UPDATER-0002".to_string(),
                reason: format!("invalid signed TUF target version: {e}"),
            }
        })?;

        if bundle.pack_kind == PackKind::Binary {
            let specs = [ComponentVersionCheck {
                component: bundle.component_name.to_string(),
                version: parsed_target_ver,
            }];
            check_bundle_compatibility(bundle.compat_matrix, &specs, &[], &self.host_capabilities)?;
        } else {
            enforce_p7_json_purity_for_kind(
                Some(bundle.pack_kind),
                bundle.channel,
                bundle.artifact_bytes,
            )?;
            let signed_compat: SignedPackCompatHeader =
                serde_json::from_slice(bundle.artifact_bytes).map_err(|e| {
                    UpdaterError::TufVerification {
                        detail: format!("failed to inspect signed pack compat header: {e}"),
                    }
                })?;
            let mut specs = signed_compat.components;
            specs.push(ComponentVersionCheck {
                component: bundle.component_name.to_string(),
                version: parsed_target_ver,
            });
            check_bundle_compatibility(
                bundle.compat_matrix,
                &specs,
                &signed_compat.required_capabilities,
                &self.host_capabilities,
            )?;
        }

        if let Some(pers) = &mut self.persistence {
            persist_bundle_versions(
                &pers.state_root,
                &pers.signer,
                &mut pers.state,
                bundle.root_kind,
                (
                    bundle.timestamp.signed.version,
                    bundle.snapshot.signed.version,
                    bundle.targets.signed.version,
                    bundle.binaries_targets.as_ref().map(|b| b.signed.version),
                ),
            )?;
        }
        self.trust = staged_trust;

        Ok(VerifiedUpdateArtifact {
            root_kind: bundle.root_kind,
            pack_kind: bundle.pack_kind,
            channel: bundle.channel.to_string(),
            target_path: bundle.target_path.to_string(),
            version: verified_target.version.clone(),
            generation: verified_target.generation,
            sha256: canonical_sha256(bundle.artifact_bytes),
            verified_bytes: bundle.artifact_bytes.to_vec(),
            cdn_status,
        })
    }

    /// Distinguish tolerated CDN replication lag from hard >24h staleness or clock rollback.
    pub fn assess_cdn_lag(
        &self,
        snapshot_published_unix_s: i64,
        trusted_now_unix_s: i64,
    ) -> Result<CdnFreshnessStatus, UpdaterError> {
        assess_cdn_lag_window(
            self.max_cdn_lag_s,
            snapshot_published_unix_s,
            trusted_now_unix_s,
        )
    }

    fn trusted_keys_for_role(
        &self,
        root_kind: TufRootKind,
        role: TufRole,
    ) -> Result<(Vec<TrustedKeyInfo>, u32), UpdaterError> {
        let root = match root_kind {
            TufRootKind::Project => &self.project_root,
            TufRootKind::Deployment => {
                self.deployment_root
                    .as_ref()
                    .ok_or_else(|| UpdaterError::TufVerification {
                        detail: "deployment root not initialized".to_string(),
                    })?
            }
        };
        trusted_keys_for_root_role(root, role)
    }
}

#[path = "verify_artifact.rs"]
mod artifact;
#[path = "verify_sync.rs"]
mod sync;
pub use artifact::{VerifiedUpdateArtifact, enforce_pack_authority};
pub use sync::ConfinedOriginDirReader;
