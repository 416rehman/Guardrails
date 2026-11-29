// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Command payloads of the updater worker.

use super::*;

#[derive(Debug, Deserialize)]
pub(super) struct HandoverDirective {
    pub(super) slot: String,
    pub(super) binary_path: PathBuf,
    pub(super) expected_sha256: String,
    #[serde(default = "default_handover_ms")]
    pub(super) window_ms: u64,
}

#[derive(Debug, Deserialize)]
pub(super) struct RotateRootDirective {
    pub(super) root_kind: TufRootKind,
    pub(super) next_root: SignedMetadata<RootMetadata>,
}

#[derive(Debug, Deserialize)]
pub(super) struct VerifyAndActivateDirective {
    pub(super) channel: String,
    pub(super) target_path: String,
    pub(super) component_name: String,
    pub(super) snapshot_published_unix_s: i64,
    pub(super) artifact_bytes: Vec<u8>,
    pub(super) timestamp: SignedMetadata<TimestampMetadata>,
    pub(super) snapshot: SignedMetadata<SnapshotMetadata>,
    pub(super) targets: SignedMetadata<TargetsMetadata>,
    pub(super) binaries_targets: Option<SignedMetadata<TargetsMetadata>>,
    pub(super) freshness: Option<SignedMetadata<FreshnessStatement>>,
    pub(super) dsse_envelope: DsseEnvelope,
    #[serde(default)]
    pub(super) compat_matrix_dsse: Option<DsseEnvelope>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct SignedBinaryStatement {
    #[serde(default)]
    pub(super) security_floor: Option<u64>,
}
