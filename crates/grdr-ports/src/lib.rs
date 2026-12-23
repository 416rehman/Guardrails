// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

pub mod ai;
pub mod ai_conformance;
pub mod ai_setting;
#[cfg(test)]
mod ai_tests;
pub mod ai_verdict;
pub mod ai_wire;
pub mod blob;
pub mod bus;
pub mod clock;
pub mod dist;
mod dist_closure;
pub mod dist_target;
mod dist_trust;
pub mod dlp;
pub mod events;
pub mod fs;
pub mod hunt_sql;
pub mod jobs;
pub mod judge_cache;
pub mod keys;
pub mod operator_namespaces;
pub mod outbox;
pub mod relational;
pub mod schema_migration;
mod schema_steps;
pub mod seal;
pub mod sensor;
pub mod server_boot;
pub mod tenant;
pub mod transport;
pub mod workspace_capture;

use serde::{Deserialize, Serialize};

pub use ai::{
    ANTHROPIC_API_VERSION, BackendInfo, BackendProtocol, BatchHandle, BatchState,
    CODE_AI_BACKEND_UNAVAILABLE, CODE_AI_COMMITMENT_FAILED, CODE_AI_CONFORMANCE_FAILED,
    CODE_AI_MALFORMED_RESPONSE, CODE_AI_PERMISSIVE_REJECTED, CODE_AI_POLICY_DENIED,
    CODE_AI_SETTING_INVALID, CODE_AI_TIMEOUT, CODE_AI_TOKEN_BUDGET_EXCEEDED, CouldNotLookCause,
    JudgeAvailability, JudgeBackend, JudgeError, JudgeErrorKind, JudgeFuture, JudgePurpose,
    JudgeRequest, JudgeResponse, ResidencyClass, TokenUsageLedger,
};
pub use ai_conformance::{
    ConformanceReport, ConformanceThresholds, RESTRICT_ONLY_ACTIONS, is_floating_model_alias,
    verify_backend_certification, verify_backend_conformance, verify_backend_conformance_with,
};
pub use ai_setting::{
    JudgePayer, JudgeSecretRef, OrgJudgeSetting, save_org_judge_setting_checked,
    validate_org_judge_setting, validate_org_judge_setting_with_limits, validate_secret_ref,
};
pub use ai_verdict::{
    CorroborationProof, EscalationOrigin, FieldRepresentation, FinalVerdictOutcome,
    JudgeEscalationFact, JudgeInputField, JudgeReceiptRecord, JudgeVerdict, ObservedSignal,
    TokenOffsetMap, TokenReplacement, UsageLedgerRecord, apply_judge_verdict, filter_judge_fields,
    tokenise_for_remote, verdict_strictness, verify_corroboration,
};
pub use ai_wire::{AnthropicMessagesWire, OpenAiCompatibleWire};
pub use blob::{
    BlobMetadata, BlobObject, BlobPort, BlobVersionCondition, ByteRange, CODE_BLOB_ALREADY_EXISTS,
    CODE_BLOB_INVALID_RANGE, CODE_BLOB_IO, CODE_BLOB_VERSION_CONFLICT,
};
pub use bus::{
    BusAppendMessage, BusLag, BusMessage, BusOffsetRange, BusPort, BusSubscription,
    CODE_BUS_BEYOND_LOG, CODE_BUS_INVALID_INPUT, CODE_BUS_IO, CODE_BUS_STALE_FENCE,
};
pub use clock::Clock;
pub use dist::{
    CODE_CFG_PROFILE_CLOSURE, DistAdapters, DistEndpoints, DistLinks, DistManifest, DistRegistries,
    DistSigning, DistSourceRole, DistTrust, DistTrustMode, DistUpdateSource, DistUpdates,
    ProfileAdapterRule, ProfileClosureRequest, ResolvedProfileClosure, is_valid_apple_team_id,
    is_valid_macos_signing_id_prefix, is_valid_sha256_lower_hex, load_embedded_dist_manifest,
    parse_dist_toml, resolve_profile_closure,
};
pub use dlp::{
    BaselineLifecycle, CODE_DLP_BASELINE_FAILED, CODE_DLP_DECLASSIFY_MISMATCH, CODE_DLP_HONEYTOKEN,
    CODE_DLP_IO, CODE_DLP_MASS_CHANGE, CaptureScope, ConfidenceMethod,
    DEFAULT_MASS_CHANGE_THRESHOLD, DEFAULT_MASS_CHANGE_WINDOW_SECS, DeclassificationGrantSpec,
    DetectedSpan, DetectorCoverageStatus, DetectorFact, DetectorInput, DetectorOutput,
    DetectorPort, DeterministicFactKind, ExternalSensitivityLabel, FactOrigin,
    GoogleDriveLabelReader, HoneytokenRecord, LabelReaderPort, ModelFactKind, MsipLabelReader,
    OrgLabelTable, ProtectionMarking, PurviewLabelReader, RestoreOutcome, SensitivitySource,
    SensitivityTier, WorkspaceBaselinePort, WorkspaceSnapshotRef, inspect_with_origin_guard,
};
pub use events::{
    CODE_LAKE_HOLD_ACTIVE, CODE_LAKE_INVALID_QUERY, CODE_LAKE_IO, CODE_LAKE_KEY_DESTROYED,
    CODE_LAKE_NOT_FOUND, CODE_LAKE_STALE_FENCE, ContentKeyState, ErasureReceipt, EventsPort,
    LakeAggOp, LakeAggSpec, LakeBatch, LakeCompactionResult, LakeCoverage, LakeFlushResult,
    LakeManifest, LakeManifestEntry, LakeObservable, LakePredicate, LakeQueryIr, LakeQueryResult,
    LakeQueryRow, LakeRecord, LakeTimeWindow, LegalHold, LegalHoldRequest, LegalHoldScope,
    LegalHoldState, RetentionClass, SessionContentKey,
};
pub use fs::{LocalFsPort, RegularEntryKind, validate_safe_rel_path};
pub use hunt_sql::{HuntTable, ParsedHunt, parse_hunt_sql};
pub use jobs::{
    CODE_JOBS_INVALID_STATE, CODE_JOBS_IO, CODE_JOBS_NOT_FOUND, CODE_JOBS_STALE_FENCE,
    DELIVERY_JOB_KIND_PREFIX, JobEnqueueOutcome, JobEnqueueRequest, JobExport, JobPort, JobRecord,
    JobState, JobStepRecord, JobStepState, LeaseAcquireOutcome, LeaseRecord, LeaseState,
    cancellation_refusal,
};
pub use sensor::{SensorEvent, SensorProcessMetadata};
pub use judge_cache::{
    JudgeCacheClaim, JudgeCacheEntry, JudgeCacheKey, JudgeCacheLookup, JudgeCacheStatus,
    JudgeVerdictCacheRepo, RawJudgeCacheRow, SQLITE_JUDGE_CACHE_CLAIM_SQL,
    SQLITE_JUDGE_CACHE_COUNT_SQL, SQLITE_JUDGE_CACHE_EVICT_SQL, SQLITE_JUDGE_CACHE_GET_SQL,
    SQLITE_JUDGE_CACHE_RELEASE_PENDING_SQL, SQLITE_JUDGE_CACHE_STORE_SQL,
    SQLITE_JUDGE_CACHE_TOUCH_SQL, decode_cache_entry, default_judge_expired_before_ms,
    judge_cache_limits, validate_judge_cache_key, validate_judge_cache_max_entries,
    validate_judge_pending_lease_ms, validate_judge_reason_code, validate_storable_judge_verdict,
};
mod token_use;

pub use keys::{
    CODE_KEYS_CONFIG, CODE_KEYS_DENIED, CODE_KEYS_INTEGRITY, CODE_KEYS_UNAVAILABLE, KeyBackendKind,
    KeyError, KeyFailure, KeyPort, RootBinding, SecretBytes, WrappedRootSecret,
};
pub use outbox::{
    InvalidOutboxRow, OUTBOX_DEAD_LETTER_TABLE, OUTBOX_DESTINATION_TABLE, OUTBOX_EGRESS_TABLE,
    OutboxConfigSnapshot, OutboxDeadLetterRow, OutboxDeliveryKey, OutboxDeliverySigner,
    OutboxDestinationRow, OutboxImportPort, OutboxRowCount, dead_letter_destination,
    validate_dead_letter_batch, validate_dead_letter_export_bounds, validate_dead_letter_row,
    validate_destination_row, validate_egress_json,
};
pub use relational::{
    DeviceRepo, EntityKind, EntitySearchHit, FindingRepo, KvSnapshotRepo, OperatorKvRepo,
    PolicyRepo, RelationalStorePort, SessionSummaryRepo, StoredPolicyPack, TenantUserRecord,
    UserRepo,
};
pub use schema_migration::{
    CODE_MIGRATION_CATALOGUE, CODE_MIGRATION_DIVERGED, CODE_MIGRATION_LOCK_TIMEOUT,
    CODE_MIGRATION_PENDING, CODE_MIGRATION_RELEASE, CODE_MIGRATION_SCHEMA_TOO_NEW,
    DialectMigration, MigrationPhase, MigrationRecord, MigrationStep, PendingMigration,
    SchemaApply, SchemaLedger, SchemaReport, SchemaStatus, run_schema, validate_catalogue,
};
pub use schema_steps::{
    DEVICE_LAST_SEEN_INDEX_SQL, RELATIONAL_SCHEMA_STEPS, SQLITE_CORE_TABLES_SQL,
    SQLITE_JUDGE_VERDICT_CACHE_SQL, SQLITE_NO_OP_SQL, SQLITE_OPERATOR_KV_SQL,
    SQLITE_TOKEN_USE_LEDGER_SQL, STEP_CORE_TABLES, STEP_DEVICE_LAST_SEEN_INDEX, STEP_ENTITY_SEARCH,
    STEP_JOBS_AND_OUTBOX, STEP_JUDGE_VERDICT_CACHE, STEP_OPERATOR_KV, STEP_OPERATOR_KV_REALM,
    STEP_OPERATOR_KV_ROLE, STEP_TOKEN_USE_LEDGER,
};
pub use seal::{HpkeSuite, SealKeyBroker, SealRecipient, SealedField};
pub use tenant::{
    CODE_BLOB_INVALID_PATH, CODE_TENANT_INVALID_ID, CODE_TENANT_SCOPE_MISMATCH,
    CODE_TENANT_WRITE_FORBIDDEN, FencingToken, OrgId, ProfileKind, SetCtx, SingleCtx, TenantCtx,
    TenantPath, TenantRelPath,
};
pub use token_use::{
    CODE_TOKEN_USE_WINDOW, TOKEN_USE_SQLITE_ACTIVE_SQL, TOKEN_USE_SQLITE_CONSUME_SQL,
    TOKEN_USE_SQLITE_PRUNE_SQL, TOKEN_USE_SQLITE_RELEASE_SQL, TOKEN_USE_SQLITE_REVOKE_SQL,
    TokenConsumeOutcome, TokenRevocationQuery, TokenUseKind, TokenUseRepo,
    is_token_revoked_by_reads, validate_token_revocation_query, validate_token_revocations,
    validate_token_use_consume, validate_token_use_jti,
};
pub use workspace_capture::WorkspaceCapturePort;

use grdr_model::{
    ActionAttempt, CodedError, DecisionReceipt, Grant, KillSwitchState, LiveEvent, PolicyPack,
    TrustedKeyInfo,
};

pub const PORT_SNAPSHOT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortSnapshot {
    pub schema_version: u32,
    pub device_id: String,
    pub hostname: String,
    pub packs: Vec<PolicyPack>,
    pub grants: Vec<Grant>,
    pub trusted_keys: Vec<TrustedKeyInfo>,
    pub kill_switch: KillSwitchState,
    pub attempts: Vec<ActionAttempt>,
    pub receipts: Vec<DecisionReceipt>,
    pub pending_attempts: Vec<ActionAttempt>,
    pub pending_receipts: Vec<DecisionReceipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentMode {
    Advisory,
    Restricted,
    Isolated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedContainment {
    pub mode: ContainmentMode,
    pub binary: String,
    pub sanitized_args: Vec<String>,
    pub stripped_env_keys: Vec<String>,
}

pub trait StorePort {
    fn save_snapshot(&self, snapshot: &PortSnapshot) -> Result<(), CodedError>;
    fn load_snapshot(&self) -> Result<Option<PortSnapshot>, CodedError>;
    fn append_receipt(&self, receipt: &DecisionReceipt) -> Result<(), CodedError>;
    fn read_receipts(&self) -> Result<Vec<DecisionReceipt>, CodedError>;
}

pub trait EventSinkPort {
    fn publish(&mut self, event: LiveEvent) -> Result<(), CodedError>;
    fn drain(&mut self) -> Result<Vec<LiveEvent>, CodedError>;
    fn pending_len(&self) -> usize;
}

pub trait DecisionEnginePort {
    fn load_packs(&mut self, packs: Vec<PolicyPack>) -> Result<(), CodedError>;
    fn add_grant(&mut self, grant: Grant) -> Result<(), CodedError>;
    fn evaluate(&mut self, attempt: &ActionAttempt) -> Result<DecisionReceipt, CodedError>;
}

pub trait SensorPort {
    fn sensor_name(&self) -> &'static str;
    fn poll_events(&mut self, max_events: usize) -> Result<Vec<ActionAttempt>, CodedError>;
    fn poll_observations(&mut self, max_events: usize) -> Result<Vec<SensorEvent>, CodedError> {
        self.poll_events(max_events).map(|attempts| {
            attempts
                .into_iter()
                .map(SensorEvent::from_attempt)
                .collect()
        })
    }
}

pub trait SandboxPort {
    fn containment_mode(&self) -> ContainmentMode;
    fn prepare_command(
        &self,
        binary: &str,
        args: &[String],
    ) -> Result<PreparedContainment, CodedError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_snapshot_roundtrips_json() {
        let snapshot = PortSnapshot {
            schema_version: PORT_SNAPSHOT_VERSION,
            device_id: "dev-port-1".into(),
            hostname: "host-port".into(),
            packs: Vec::new(),
            grants: Vec::new(),
            trusted_keys: Vec::new(),
            kill_switch: KillSwitchState::Inactive,
            attempts: Vec::new(),
            receipts: Vec::new(),
            pending_attempts: Vec::new(),
            pending_receipts: Vec::new(),
        };
        let encoded = serde_json::to_string(&snapshot).unwrap();
        let decoded: PortSnapshot = serde_json::from_str(&encoded).unwrap();
        assert_eq!(snapshot, decoded);
    }
}
