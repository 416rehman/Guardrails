// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Serializable command directive payloads exchanged over updater worker IPC.

use std::path::{Path, PathBuf};

use grdr_os_clock::Clock;
use grdr_update::{
    DsseEnvelope, FreshnessStatement, PackKind, RootMetadata, SignedMetadata, SnapshotMetadata,
    TargetsMetadata, TimestampMetadata, TufRootKind, UpdateSlot,
};
use serde::Deserialize;

use crate::confine::confine_path_under_root;
use crate::error::UpdaterError;
use crate::handover::{DEFAULT_HANDOVER_WINDOW_MS, HandoverCoordinator};
use crate::slots::SlotActivationManager;

const fn default_handover_ms() -> u64 {
    DEFAULT_HANDOVER_WINDOW_MS
}

#[derive(Debug, Deserialize)]
pub(crate) struct HandoverDirective {
    pub(crate) slot: String,
    pub(crate) binary_path: PathBuf,
    pub(crate) expected_sha256: String,
    #[serde(default = "default_handover_ms")]
    pub(crate) window_ms: u64,
}

pub(crate) enum RotateRootPlan {
    Single(SignedMetadata<RootMetadata>),
    Chain(Vec<SignedMetadata<RootMetadata>>),
}

#[derive(Debug, Deserialize)]
pub(crate) struct RotateRootDirective {
    pub(crate) root_kind: TufRootKind,
    #[serde(default)]
    pub(crate) next_root: Option<SignedMetadata<RootMetadata>>,
    #[serde(default)]
    pub(crate) roots: Vec<SignedMetadata<RootMetadata>>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct VerifyAndActivateDirective {
    pub(crate) channel: String,
    pub(crate) target_path: String,
    pub(crate) component_name: String,
    pub(crate) snapshot_published_unix_s: i64,
    #[serde(default)]
    pub(crate) artifact_bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub(crate) staged_pack_path: Option<PathBuf>,
    #[serde(default)]
    pub(crate) delta_patch_path: Option<PathBuf>,
    #[serde(default)]
    pub(crate) root_kind: Option<TufRootKind>,
    #[serde(default)]
    pub(crate) pack_kind: Option<PackKind>,
    pub(crate) timestamp: SignedMetadata<TimestampMetadata>,
    pub(crate) snapshot: SignedMetadata<SnapshotMetadata>,
    pub(crate) targets: SignedMetadata<TargetsMetadata>,
    #[serde(default)]
    pub(crate) binaries_targets: Option<SignedMetadata<TargetsMetadata>>,
    #[serde(default)]
    pub(crate) freshness: Option<SignedMetadata<FreshnessStatement>>,
    pub(crate) dsse_envelope: DsseEnvelope,
    #[serde(default)]
    pub(crate) compat_matrix_dsse: Option<DsseEnvelope>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct VerifyTufRepoDirective {
    pub(crate) repo_dir: PathBuf,
    pub(crate) device_id: String,
    pub(crate) target_path: String,
    #[serde(default)]
    pub(crate) consistent_snapshots: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PinDirective {
    #[serde(default)]
    pub(crate) version: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PauseDirective {
    #[serde(default)]
    pub(crate) reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RollbackDirective {
    #[serde(default)]
    pub(crate) reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct SignedBinaryStatement {
    #[serde(default)]
    pub(crate) security_floor: Option<u64>,
}

impl VerifyAndActivateDirective {
    pub(crate) fn resolved_root_kind(&self) -> TufRootKind {
        self.root_kind.unwrap_or(TufRootKind::Project)
    }

    pub(crate) fn resolved_pack_kind(&self) -> PackKind {
        if let Some(kind) = self.pack_kind {
            return kind;
        }
        if let Some(desc) = self
            .binaries_targets
            .as_ref()
            .and_then(|b| b.signed.targets.get(&self.target_path))
            .or_else(|| self.targets.signed.targets.get(&self.target_path))
        {
            return desc.pack_kind;
        }
        match self.channel.as_str() {
            "binary" | "binaries" => PackKind::Binary,
            "detection" => PackKind::Detection,
            "schema-policy" | "policy" => PackKind::SchemaPolicy,
            "intel" | "intel-base" | "intel-rapid" => PackKind::Intel,
            "agent-adapter" | "adapters" => PackKind::AgentAdapter,
            "dictionary" | "zstd-dictionary" => PackKind::ZstdDictionary,
            _ => PackKind::Binary,
        }
    }
}

impl HandoverDirective {
    pub(crate) fn prepare(
        &self,
        state_root: &Path,
        slots: &SlotActivationManager,
        handover: &HandoverCoordinator,
        clock: &dyn Clock,
    ) -> Result<u64, UpdaterError> {
        let slot = parse_slot(&self.slot)?;
        let active = slots.active_slot();
        if slot != active.slot {
            return Err(UpdaterError::HandoverInvalid {
                detail: format!(
                    "handover target slot {:?} does not match active slot {:?}",
                    slot, active.slot
                ),
            });
        }
        if self.expected_sha256 != active.sha256 {
            return Err(UpdaterError::HandoverInvalid {
                detail: "handover expected_sha256 does not match active slot digest".to_string(),
            });
        }
        let canonical_root = std::fs::canonicalize(state_root).map_err(|e| UpdaterError::Io {
            detail: format!("failed to canonicalize state root: {e}"),
        })?;
        let requested_path = confine_path_under_root(&canonical_root, &self.binary_path)?;
        let expected_path = std::fs::canonicalize(slots.slot_binary_path(slot)).map_err(|e| {
            UpdaterError::HandoverInvalid {
                detail: format!("active slot binary unreadable: {e}"),
            }
        })?;
        if requested_path != expected_path {
            return Err(UpdaterError::HandoverInvalid {
                detail: format!(
                    "handover binary_path {} must match active slot binary {}",
                    requested_path.display(),
                    expected_path.display()
                ),
            });
        }
        let marker = handover.prepare_handover(
            slot,
            &requested_path,
            &active.sha256,
            self.window_ms,
            clock,
        )?;
        Ok(marker.expires_mono_ms)
    }
}

fn parse_slot(raw: &str) -> Result<UpdateSlot, UpdaterError> {
    match raw.to_ascii_lowercase().as_str() {
        "a" | "slot_a" | "slota" => Ok(UpdateSlot::SlotA),
        "b" | "slot_b" | "slotb" => Ok(UpdateSlot::SlotB),
        _ => Err(UpdaterError::HandoverInvalid {
            detail: format!("invalid slot `{raw}` (expected slot_a or slot_b)"),
        }),
    }
}

impl RotateRootDirective {
    pub(crate) fn into_plan(self) -> Result<(TufRootKind, RotateRootPlan), UpdaterError> {
        match (self.next_root, self.roots.is_empty()) {
            (Some(next), true) => Ok((self.root_kind, RotateRootPlan::Single(next))),
            (None, false) => Ok((self.root_kind, RotateRootPlan::Chain(self.roots))),
            _ => Err(UpdaterError::TufVerification {
                detail: "rotate_root directive must set either next_root or non-empty roots"
                    .to_string(),
            }),
        }
    }
}
