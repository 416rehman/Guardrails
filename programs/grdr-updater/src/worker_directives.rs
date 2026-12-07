// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Command payloads of the updater worker.

use std::path::Path;

use super::*;

#[derive(Debug, Deserialize)]
pub(super) struct HandoverDirective {
    pub(super) slot: String,
    pub(super) binary_path: PathBuf,
    pub(super) expected_sha256: String,
    #[serde(default = "default_handover_ms")]
    pub(super) window_ms: u64,
}

pub(super) enum RotateRootPlan {
    Single(SignedMetadata<RootMetadata>),
    Chain(Vec<SignedMetadata<RootMetadata>>),
}

#[derive(Debug, Deserialize)]
pub(super) struct RotateRootDirective {
    pub(super) root_kind: TufRootKind,
    #[serde(default)]
    pub(super) next_root: Option<SignedMetadata<RootMetadata>>,
    #[serde(default)]
    pub(super) roots: Vec<SignedMetadata<RootMetadata>>,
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

impl HandoverDirective {
    pub(super) fn prepare(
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
            &self.expected_sha256,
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
    pub(super) fn into_plan(self) -> Result<(TufRootKind, RotateRootPlan), UpdaterError> {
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
