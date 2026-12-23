// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! CLI arguments, error types, and snapshot/authored-record envelopes for `grdr-engine`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::Parser;
use grdr_core::analyze::path::{OsKind, VolumeCase};
use grdr_core::detect::types::DetectState;
use grdr_core::policy::EngineSnapshot;
use grdr_core::session::baseline::WorkspaceBaselineFile;
use grdr_core::session::taint::ReturnFieldSchema;
use grdr_model::{InstallProfile, Mode, TrustedKeyInfo};
use grdr_wire::defaults::{
    ResolvedDefaults, parse_detect_mode, parse_install_profile as parse_wire_profile,
};
use grdr_wire::frame::DEFAULT_INITIAL_CREDIT;
use serde::{Deserialize, Serialize};
use thiserror::Error;

// Tolerates 4-vCPU CI scheduling stalls and initial daemon listener/sensor startup while still reaping orphaned engines promptly.
pub(crate) const DAEMON_HEARTBEAT_TIMEOUT_MS: u64 = 15_000;
pub(crate) const CREDIT_REPLENISH_BATCH: u32 = DEFAULT_INITIAL_CREDIT / 2;

pub(crate) const RESERVED_INTERNAL_REQUEST_PREFIX: &str = "__grdr_";
pub(crate) const LOCAL_CMD_SNAPSHOT_SYNC: &str = "snapshot_sync";
pub(crate) const LOCAL_CMD_SNAPSHOT_EXPORT: &str = "snapshot_export";
pub(crate) const LOCAL_CMD_TRUST_KEYS_SYNC: &str = "trust_keys_sync";
pub(crate) const LOCAL_CMD_INTEL_PACKS_SYNC: &str = "intel_packs_sync";
pub(crate) const LOCAL_CMD_POLICY_PACKS_VALIDATE: &str = "policy_packs_validate";
pub(crate) const LOCAL_CMD_CATALOGUE_PACKS_SYNC: &str = "catalogue_packs_sync";
pub(crate) const LOCAL_CMD_DISCOVER: &str = "discover";
pub(crate) const LOCAL_CMD_SPAWN_QUARANTINED_CHILD: &str = "spawn_quarantined_child";
pub(crate) const LOCAL_CMD_BIND_BASELINE: &str = "bind_workspace_baseline";
pub(crate) const LOCAL_CMD_ISSUE_DECLASSIFICATION_GRANT: &str = "issue_declassification_grant";
pub(crate) const LOCAL_CMD_RECORD_MCP_OBSERVATION: &str = "record_mcp_observation";

pub(crate) const ERROR_CODE_INVALID_BUNDLE: &str = "GRDR-ENGINE-0003";
pub(crate) const ERROR_CODE_INVALID_DISCOVERY: &str = "GRDR-ENGINE-0010";

pub(crate) const RECORD_LANE_DECISION: &str = "decision";
pub(crate) const RECORD_LANE_SPINE: &str = "spine";
pub(crate) const RECORD_LANE_DETECTION: &str = "detection";
pub(crate) const RECORD_LANE_STATE: &str = "state";
pub(crate) const RECORD_LANE_CONFIG: &str = "config";

pub(crate) const RECORD_TYPE_UNSIGNED_RECEIPT: &str = "unsigned_receipt";
pub(crate) const RECORD_TYPE_ACTION_ATTEMPT: &str = "action_attempt";
pub(crate) const RECORD_TYPE_DETECTION_FINDING: &str = "detection_finding";
pub(crate) const RECORD_TYPE_ENGINE_SNAPSHOT: &str = "engine_snapshot";
pub(crate) const RECORD_TYPE_COMPILED_DOWN: &str = "compiled_down";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(crate) enum EngineError {
    #[error("GRDR-ENGINE-0001: IPC framing error: {0}")]
    IpcFrame(String),
    #[error("GRDR-ENGINE-0002: inherited peer handshake rejected: {0}")]
    PeerRejected(String),
    #[error("GRDR-ENGINE-0003: invalid policy bundle payload: {0}")]
    InvalidBundle(String),
    #[error("GRDR-ENGINE-0004: invalid engine command sequence: {0}")]
    ProtocolError(String),
    #[error("GRDR-ENGINE-0005: daemon heartbeat watchdog timeout after {elapsed_ms} ms")]
    DaemonHeartbeatLost { elapsed_ms: u64 },
    #[error("GRDR-ENGINE-0006: engine self-test failed: {0}")]
    SelfTestFailed(String),
    #[error("GRDR-ENGINE-0009: embedded limits unavailable: {0}")]
    LimitsUnavailable(String),
    #[error("GRDR-ENGINE-0010: invalid discovery request: {0}")]
    InvalidDiscovery(String),
}

#[derive(Debug, Parser)]
#[command(
    name = "grdr-engine",
    about = "Stateless Guardrails ADR policy evaluator"
)]
pub(crate) struct Args {
    #[arg(long)]
    pub(crate) self_test: bool,
    /// Step counters kept in memory; defaults to `endpoint.session.hot_engine_counters`.
    #[arg(long)]
    pub(crate) max_sessions: Option<usize>,
    #[arg(long, default_value = "local-endpoint")]
    pub(crate) device_id: String,
    #[arg(long)]
    pub(crate) infer_bin: Option<PathBuf>,
    #[arg(long)]
    pub(crate) profile: Option<String>,
    #[arg(long)]
    pub(crate) detect_mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedEngineSnapshot {
    pub(crate) policy: EngineSnapshot,
    pub(crate) detect: DetectState,
    pub(crate) device_max_grade: grdr_model::ApprovalGrade,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SnapshotRestoreEnvelope {
    pub(crate) snapshot_key_hex: String,
    #[serde(default)]
    pub(crate) pack_blobs: Vec<Vec<u8>>,
    #[serde(default)]
    pub(crate) trusted_keys: Vec<TrustedKeyInfo>,
    #[serde(default)]
    pub(crate) enforce_pack_signatures: bool,
    pub(crate) snapshot: Option<PersistedEngineSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TrustKeysSyncEnvelope {
    #[serde(default)]
    pub(crate) trusted_keys: Vec<TrustedKeyInfo>,
    #[serde(default)]
    pub(crate) enforce_signatures: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IntelPackSource {
    pub(crate) name: String,
    pub(crate) pack_json: String,
    pub(crate) mode: grdr_model::Mode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IntelPacksSyncEnvelope {
    pub(crate) packs: Vec<IntelPackSource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RefusedOrgIntelPack {
    pub(crate) name: String,
    pub(crate) reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IntelPacksSyncReport {
    pub(crate) loaded: usize,
    pub(crate) refused: Vec<RefusedOrgIntelPack>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SpawnQuarantinedChildEnvelope {
    pub(crate) parent_session_id: String,
    pub(crate) child_session_id: String,
    #[serde(default)]
    pub(crate) allowed_return_fields: BTreeMap<String, ReturnFieldSchema>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RecordMcpObservationEnvelope {
    pub(crate) session_id: String,
    #[serde(default)]
    pub(crate) caller_principal: String,
    #[serde(default)]
    pub(crate) os_logon_session_id: Option<u32>,
    pub(crate) labels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BindWorkspaceBaselineEnvelope {
    pub(crate) session_id: String,
    pub(crate) snapshot_id: String,
    pub(crate) workspace_root: String,
    #[serde(default)]
    pub(crate) os: Option<OsKind>,
    #[serde(default)]
    pub(crate) volume_case: Option<VolumeCase>,
    #[serde(default)]
    pub(crate) files: Vec<WorkspaceBaselineFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CompiledDownPayload {
    pub(crate) bundle_hash: String,
    pub(crate) claude_settings_json: String,
    pub(crate) codex_requirements_toml: String,
    pub(crate) claude_rules: usize,
    pub(crate) codex_rules: usize,
}

pub(crate) fn resolve_max_sessions(requested: Option<usize>) -> Result<usize, EngineError> {
    match requested {
        Some(cap) => Ok(cap),
        None => grdr_schema::limits::embedded_limits()
            .map(|limits| limits.endpoint.session.hot_engine_counters)
            .map_err(|err| EngineError::LimitsUnavailable(err.to_string())),
    }
}

pub(crate) fn parse_install_profile(
    raw: Option<&str>,
    defaults: &ResolvedDefaults,
) -> Result<InstallProfile, EngineError> {
    let target = raw.unwrap_or(&defaults.config.install.profile);
    parse_wire_profile(target).map_err(|e| EngineError::ProtocolError(e.to_string()))
}

pub(crate) fn resolve_default_detect_mode(
    profile: InstallProfile,
    override_mode: Option<&str>,
    defaults: &ResolvedDefaults,
) -> Result<Mode, EngineError> {
    let target = match override_mode {
        Some(raw) => raw,
        None => match profile {
            InstallProfile::Protected => &defaults.config.baseline.protected_detect_mode,
            InstallProfile::User => &defaults.config.baseline.detect_mode,
        },
    };
    parse_detect_mode(target).map_err(|e| EngineError::ProtocolError(e.to_string()))
}
