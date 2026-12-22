// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

mod airgap_bundle_verify;
mod airgap_journal;
pub mod ceremony;
mod ceremony_custody;
pub mod ceremony_online;
pub mod ceremony_phases;
mod ceremony_verify;
pub mod countersign;
pub mod dsse;
pub mod fips_pq;
pub mod grdrpack;
pub mod handshake;
pub mod mirror;
pub mod project_root_layout;
pub mod rollout;
pub mod rollout_admission;
mod rollout_resume;
pub mod rollout_sketch;
pub mod slots;
pub mod tuf;
mod tuf_artifact;
pub mod tuf_client;
mod tuf_helpers;
mod tuf_rotation;
pub mod tuf_types;
mod updater_limits;

#[cfg(test)]
mod tests;

pub use ceremony::{
    CeremonyParticipant, CeremonyTranscript, FreshnessVouchRequest, MirrorConvergenceReport,
    MirrorExportKind, MirrorExportPlan, RootCeremonyBundle, evaluate_mirror_convergence,
    evaluate_mirror_convergence_scoped, issue_freshness_vouch, plan_mirror_export,
};
pub use ceremony_custody::KeyCustody;
pub use ceremony_online::{DEPLOYMENT_ONLINE_ROLES, OnlineKeyContribution, tuf_role_name};
pub use ceremony_phases::{
    CeremonyContribution, DraftSignature, RootDraft, SignDraftRequest, combine_draft, contribute,
    contribute_with_custody, draft_deployment_root, draft_project_root, sign_draft,
};
pub use countersign::{countersign_dsse_envelope, countersign_metadata};
pub use dsse::{
    DsseEnvelope, DsseLimits, DsseSignature, DsseTargetStatement, airgap_manifest_payload_type,
    dsse_pae, sign_dsse_envelope, validate_dsse_payload_type_for_pack, verify_dsse_envelope,
    verify_dsse_envelope_with_limits,
};
pub use fips_pq::{
    DualSignedPayload, FailClosedPqBackend, FipsKatCheck, FipsMode, FipsSbomProperty,
    FipsSelfTestReport, FipsSelfTestState, HostOsProfile, KatOutcome, ML_DSA_65_PUBKEY_BYTES,
    ML_DSA_65_SIG_BYTES, ML_DSA_65_SIG_DOMAIN, PqPolicyActivation, PqPublicKeyRecord,
    PqSignatureEntry, PqVerifierBackend, ml_dsa_65_signing_message, run_fips_startup_self_test,
    verify_dual_signed_payload,
};
pub use handshake::{
    HandshakeContractOffer, HandshakePolicy, HandshakeResolution, evaluate_offer_handshake,
};
pub use mirror::{
    DEFAULT_PLATFORM_MARKERS, ensure_staged_rel_parent_dir, target_matches_platforms,
    validate_staged_rel_path,
};
pub use project_root_layout::{
    PROJECT_ROOT_KEYS, ProjectCustodian, ProjectRootKey, check_project_root_separation,
};
pub use rollout::{
    AdmissionDecision, HaltRollbackStatus, OperatorResumeStatement, ReleasePublishStatus,
    ResumeAuthorization, RingDefinition, RolloutCoordinator, RolloutPhase, RolloutScope,
    SignedRolloutPlan, admit_device_at, default_canary_rings,
};
pub use rollout_sketch::{
    BPS_DENOM, CohortGateVerdict, CohortTelemetrySnapshot, DDSKETCH_MAX_BUCKET_INDEX, HaltReason,
    LatencyDdSketch, RollbackDirective, RollbackTargetKind, RolloutGatePolicy,
};
pub use slots::{
    AIRGAP_STATE_JOURNAL_DOMAIN, AirgapArtifact, AirgapArtifactDigest, AirgapBundleEntry,
    AirgapBundleEpoch, AirgapBundleManifest, AirgapBundlePayload, AirgapDigestPayload,
    AirgapStateJournal, AirgapTufChain, AirgapVerificationOutcome, BundleApprovalState,
    BundleSemVer, RolloutHaltEntry, SignedAirgapStateJournal, SlotState, UpdateSlot,
    parse_bundle_semver, root_fingerprint, verify_airgap_bundle, verify_airgap_digests,
};
pub use tuf::UpdateTrust;
pub use tuf_artifact::{TargetArtifact, TargetSubject};
pub use tuf_helpers::{verify_deployment_fleet_key, verify_deployment_root};
pub use tuf_rotation::roles_to_reset;
pub use tuf_types::{
    FreshnessEvaluation, FreshnessStatement, PackKind, RootKeyRole, RootMetadata,
    SignatureAlgorithm, SignedMetadata, SignerClass, SnapshotMetadata, SnapshotTargetRef,
    TargetDescriptor, TargetsMetadata, TimestampMetadata, TrustVerificationResult, TufRole,
    TufRootKind, TufSignature, UpdateFreshness, YankReason, YankRecord, canonical_sha256,
    decode_base64, decode_ed25519_pubkey, encode_base64, enforce_root_separation, sign_metadata,
    validate_deployment_id, verify_root_self,
};
pub use updater_limits::updater_limits;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    #[error("GRDR-UPD-0001: malformed update metadata or DSSE encoding: {0}")]
    MalformedMetadata(String),
    #[error("GRDR-UPD-0002: signature threshold or cryptographic verification failed: {0}")]
    InvalidSignature(String),
    #[error("GRDR-UPD-0003: rollback rejected for {role}: version {found} < trusted {trusted}")]
    RollbackDetected {
        role: String,
        found: u64,
        trusted: u64,
    },
    #[error("GRDR-UPD-0004: metadata freeze or expiry detected for {role} at {expired_at}")]
    MetadataExpired { role: String, expired_at: String },
    #[error("GRDR-UPD-0005: mix-and-match metadata mismatch: {0}")]
    MixAndMatchDetected(String),
    #[error("GRDR-UPD-0006: unauthorized root for target or role: {0}")]
    UnauthorizedRoot(String),
    #[error("GRDR-UPD-0007: artifact digest or length mismatch for {target}: {detail}")]
    ArtifactIntegrity { target: String, detail: String },
    #[error("GRDR-UPD-0008: security floor violation: generation {found} < floor {floor}")]
    SecurityFloorViolation { found: u64, floor: u64 },
    #[error("GRDR-UPD-0009: target {0} is halted by rollout metadata")]
    HaltedRelease(String),
    #[error("GRDR-UPD-0010: air-gap bundle requires operator terms acceptance before serving")]
    TermsNotAccepted,
    #[error("GRDR-UPD-0011: invalid A/B slot transition: {0}")]
    InvalidSlotTransition(String),
    #[error("GRDR-UPD-0012: target {0} not found in signed TUF targets")]
    TargetNotFound(String),
}
