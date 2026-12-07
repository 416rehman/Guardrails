// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Signed `<= 2s` (`1,800ms` bounded window) atomic handover marker coordination and
//! `--self-test` verification for `grdr-updater` (`D-11`).

use std::path::{Path, PathBuf};

use grdr_crypto::{SigningKeypair, verify_bytes};
use grdr_os_clock::Clock;
use grdr_update::{UpdateSlot, canonical_sha256};
use serde::{Deserialize, Serialize};

use crate::confine::confine_path_under_root;
use crate::error::UpdaterError;
use crate::fs_safe::{atomic_write_mode_bytes, ensure_safe_dir, read_bounded_bytes};

/// Default handover retry ceiling matching the shim retry window (`1,800ms < 2,000ms` SLA).
pub const DEFAULT_HANDOVER_WINDOW_MS: u64 = 1_800;
/// Hard ceiling beyond which a handover marker violates the `<= 2s` outage budget.
pub const MAX_HANDOVER_WINDOW_MS: u64 = 2_000;
pub const HANDOVER_MARKER_DOMAIN: &str = "grdr-handover-marker-v1";
const MAX_HANDOVER_MARKER_BYTES: u64 = 65_536;
const MAX_HANDOVER_BINARY_BYTES: u64 = 134_217_728;

/// Explicit handover lifecycle status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoverMarkerStatus {
    Active,
    Consumed,
}

/// Signed canonical payload covered by `signature_b64`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverMarkerBody {
    pub version: u32,
    pub marker_status: HandoverMarkerStatus,
    pub target_slot: UpdateSlot,
    pub target_binary_path: PathBuf,
    pub target_sha256: String,
    pub boot_id: String,
    pub created_mono_ms: u64,
    pub expires_mono_ms: u64,
    pub issued_wall_unix_ms: i64,
    pub expires_wall_unix_ms: i64,
}

/// On-disk `state/handover` marker coordinating binary swap within `<= 2s`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverMarker {
    pub version: u32,
    pub marker_status: HandoverMarkerStatus,
    pub target_slot: UpdateSlot,
    pub target_binary_path: PathBuf,
    pub target_sha256: String,
    #[serde(default)]
    pub boot_id: String,
    pub created_mono_ms: u64,
    pub expires_mono_ms: u64,
    pub issued_wall_unix_ms: i64,
    pub expires_wall_unix_ms: i64,
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub signature_b64: String,
}

impl HandoverMarker {
    fn canonical_body(&self) -> HandoverMarkerBody {
        HandoverMarkerBody {
            version: self.version,
            marker_status: self.marker_status,
            target_slot: self.target_slot,
            target_binary_path: self.target_binary_path.clone(),
            target_sha256: self.target_sha256.clone(),
            boot_id: self.boot_id.clone(),
            created_mono_ms: self.created_mono_ms,
            expires_mono_ms: self.expires_mono_ms,
            issued_wall_unix_ms: self.issued_wall_unix_ms,
            expires_wall_unix_ms: self.expires_wall_unix_ms,
        }
    }

    fn sign_with(&mut self, signer: &SigningKeypair) -> Result<(), UpdaterError> {
        let raw = serde_json::to_vec(&self.canonical_body()).map_err(|e| UpdaterError::Io {
            detail: format!("failed to canonicalize handover marker body: {e}"),
        })?;
        self.key_id = signer.key_id().to_owned();
        self.signature_b64 = signer.sign_bytes(HANDOVER_MARKER_DOMAIN, &raw);
        Ok(())
    }

    fn verify_signature(&self, signer: &SigningKeypair) -> Result<(), UpdaterError> {
        if self.key_id != signer.key_id() || self.signature_b64.is_empty() {
            return Err(UpdaterError::HandoverInvalid {
                detail: "handover marker signature key_id mismatch or unsigned".into(),
            });
        }
        let raw = serde_json::to_vec(&self.canonical_body()).map_err(|e| UpdaterError::Io {
            detail: format!("failed to canonicalize handover marker body: {e}"),
        })?;
        let pub_b64 = signer.public_key_b64();
        verify_bytes(&pub_b64, HANDOVER_MARKER_DOMAIN, &raw, &self.signature_b64).map_err(|e| {
            UpdaterError::HandoverInvalid {
                detail: format!("handover marker signature verification failed: {e}"),
            }
        })
    }
}

/// Coordinates atomic signed `state/handover` marker creation and verification inside `state_root`.
#[derive(Clone)]
pub struct HandoverCoordinator {
    state_root: PathBuf,
    marker_path: PathBuf,
    signer: Option<SigningKeypair>,
    public_export_dir: Option<PathBuf>,
}

impl HandoverCoordinator {
    /// Bind handover coordinator to `<state_root>/handover`.
    #[must_use]
    pub fn new(state_root: &Path) -> Self {
        Self {
            state_root: state_root.to_path_buf(),
            marker_path: state_root.join("handover"),
            signer: None,
            public_export_dir: None,
        }
    }

    /// Attach the device-local artefact signing key and optional readable export directory (`<state_dir>`).
    #[must_use]
    pub fn with_signing(mut self, signer: SigningKeypair, export_dir: Option<PathBuf>) -> Self {
        self.signer = Some(signer);
        self.public_export_dir = export_dir;
        self
    }

    /// Write a bounded `<= 2s` `handover` marker confined inside `state_root` (signed when configured).
    pub fn prepare_handover(
        &self,
        target_slot: UpdateSlot,
        target_binary_path: &Path,
        expected_sha256: &str,
        window_ms: u64,
        clock: &dyn Clock,
    ) -> Result<HandoverMarker, UpdaterError> {
        if window_ms == 0 || window_ms > MAX_HANDOVER_WINDOW_MS {
            return Err(UpdaterError::HandoverInvalid {
                detail: format!(
                    "handover window {window_ms}ms violates 1..={MAX_HANDOVER_WINDOW_MS}ms SLA"
                ),
            });
        }
        validate_sha256_hex(expected_sha256)?;
        ensure_safe_dir(&self.state_root)?;
        let canonical_root =
            std::fs::canonicalize(&self.state_root).map_err(|e| UpdaterError::Io {
                detail: format!("failed to canonicalize state root: {e}"),
            })?;
        let confined_bin = confine_path_under_root(&canonical_root, target_binary_path)?;

        let binary_bytes = read_bounded_bytes(&confined_bin, MAX_HANDOVER_BINARY_BYTES)?;
        let actual_sha256 = canonical_sha256(&binary_bytes);
        if actual_sha256 != expected_sha256 {
            return Err(UpdaterError::HandoverInvalid {
                detail: format!(
                    "handover binary digest mismatch (expected {expected_sha256}, got {actual_sha256})"
                ),
            });
        }

        let now_mono_ms = boot_mono_ms(clock)?;
        let boot_id = clock.boot_id().map_err(|e| UpdaterError::ClockFailed {
            detail: e.to_string(),
        })?;
        let issued_wall_unix_ms = clock
            .now_wall()
            .map_err(|e| UpdaterError::ClockFailed {
                detail: e.to_string(),
            })?
            .as_millisecond();
        let window_i64 = i64::try_from(window_ms).unwrap_or(2_000);

        let mut marker = HandoverMarker {
            version: 1,
            marker_status: HandoverMarkerStatus::Active,
            target_slot,
            target_binary_path: confined_bin,
            target_sha256: actual_sha256,
            boot_id,
            created_mono_ms: now_mono_ms,
            expires_mono_ms: now_mono_ms.saturating_add(window_ms),
            issued_wall_unix_ms,
            expires_wall_unix_ms: issued_wall_unix_ms.saturating_add(window_i64),
            key_id: String::new(),
            signature_b64: String::new(),
        };
        if let Some(signer) = &self.signer {
            marker.sign_with(signer)?;
        }
        self.write_marker_files(&marker)?;
        Ok(marker)
    }

    /// Non-destructively check whether an unexpired active `state/handover` marker exists.
    pub fn peek_active(&self, clock: &dyn Clock) -> Result<Option<HandoverMarker>, UpdaterError> {
        match std::fs::symlink_metadata(&self.marker_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(UpdaterError::Io {
                    detail: format!("failed to inspect handover marker: {err}"),
                });
            }
            Ok(_) => {}
        }
        self.inspect_marker(clock).map(Some).or_else(|e| match e {
            UpdaterError::HandoverInvalid { .. } => Ok(None),
            other => Err(other),
        })
    }

    /// Validate an active `state/handover` marker across boot, signature, monotonic, and wall bounds and consume once.
    pub fn validate_and_consume(&self, clock: &dyn Clock) -> Result<HandoverMarker, UpdaterError> {
        let mut marker = self.inspect_marker(clock)?;
        marker.marker_status = HandoverMarkerStatus::Consumed;
        if let Some(signer) = &self.signer {
            marker.sign_with(signer)?;
        }
        self.write_marker_files(&marker)?;
        Ok(marker)
    }

    fn write_marker_files(&self, marker: &HandoverMarker) -> Result<(), UpdaterError> {
        let encoded = serde_json::to_vec_pretty(marker).map_err(|e| UpdaterError::Io {
            detail: format!("failed to serialize handover marker: {e}"),
        })?;
        // Mode 0o644 lets co-resident unprivileged grdr-hook read the signed non-secret marker.
        atomic_write_mode_bytes(&self.marker_path, &encoded, 0o644)?;
        if let Some(signer) = &self.signer {
            let pub_line = format!("{}:{}\n", signer.key_id(), signer.public_key_b64());
            atomic_write_mode_bytes(
                &self.state_root.join("handover.pub"),
                pub_line.as_bytes(),
                0o644,
            )?;
            if let Some(export_dir) = &self.public_export_dir
                && export_dir != &self.state_root
            {
                ensure_safe_dir(export_dir)?;
                atomic_write_mode_bytes(&export_dir.join("handover"), &encoded, 0o644)?;
                atomic_write_mode_bytes(
                    &export_dir.join("handover.pub"),
                    pub_line.as_bytes(),
                    0o644,
                )?;
            }
        }
        Ok(())
    }

    fn inspect_marker(&self, clock: &dyn Clock) -> Result<HandoverMarker, UpdaterError> {
        ensure_safe_dir(&self.state_root)?;
        let canonical_root =
            std::fs::canonicalize(&self.state_root).map_err(|e| UpdaterError::Io {
                detail: format!("failed to canonicalize state root: {e}"),
            })?;
        let confined_marker = confine_path_under_root(&canonical_root, &self.marker_path)?;
        let raw = read_bounded_bytes(&confined_marker, MAX_HANDOVER_MARKER_BYTES).map_err(|e| {
            UpdaterError::HandoverInvalid {
                detail: format!("missing or unreadable handover marker: {e}"),
            }
        })?;
        let marker: HandoverMarker =
            serde_json::from_slice(&raw).map_err(|e| UpdaterError::HandoverInvalid {
                detail: format!("corrupt handover marker: {e}"),
            })?;

        if marker.version != 1 {
            return Err(UpdaterError::HandoverInvalid {
                detail: format!("unsupported handover marker version {}", marker.version),
            });
        }
        validate_sha256_hex(&marker.target_sha256)?;
        if marker.marker_status != HandoverMarkerStatus::Active {
            return Err(UpdaterError::HandoverInvalid {
                detail: "handover marker already consumed".into(),
            });
        }
        if let Some(signer) = &self.signer {
            marker.verify_signature(signer)?;
        }
        if !marker.boot_id.is_empty() {
            let current_boot = clock.boot_id().map_err(|e| UpdaterError::ClockFailed {
                detail: e.to_string(),
            })?;
            if marker.boot_id != current_boot {
                return Err(UpdaterError::HandoverInvalid {
                    detail: format!(
                        "handover marker issued for boot `{}` != current `{current_boot}`",
                        marker.boot_id
                    ),
                });
            }
        }
        let duration = marker
            .expires_mono_ms
            .saturating_sub(marker.created_mono_ms);
        let wall_duration = marker
            .expires_wall_unix_ms
            .saturating_sub(marker.issued_wall_unix_ms);
        if duration == 0
            || duration > MAX_HANDOVER_WINDOW_MS
            || wall_duration <= 0
            || wall_duration > i64::try_from(MAX_HANDOVER_WINDOW_MS).unwrap_or(2_000)
        {
            return Err(UpdaterError::HandoverInvalid {
                detail: format!(
                    "handover marker window {duration}ms violates {MAX_HANDOVER_WINDOW_MS}ms SLA"
                ),
            });
        }

        let now_mono_ms = boot_mono_ms(clock)?;
        if now_mono_ms < marker.created_mono_ms || now_mono_ms > marker.expires_mono_ms {
            return Err(UpdaterError::HandoverInvalid {
                detail: format!(
                    "handover marker outside monotonic window ({}..={}, now {now_mono_ms}ms)",
                    marker.created_mono_ms, marker.expires_mono_ms
                ),
            });
        }
        let now_wall_ms = clock
            .now_wall()
            .map_err(|e| UpdaterError::ClockFailed {
                detail: e.to_string(),
            })?
            .as_millisecond();
        // Tolerate bounded NTP step inside an active monotonic window.
        let ntp_step_tol_ms: i64 = 60_000;
        if now_wall_ms < marker.issued_wall_unix_ms.saturating_sub(ntp_step_tol_ms)
            || now_wall_ms > marker.expires_wall_unix_ms.saturating_add(ntp_step_tol_ms)
        {
            return Err(UpdaterError::HandoverInvalid {
                detail: format!(
                    "handover marker wall clock far outside window ({} vs {})",
                    now_wall_ms, marker.expires_wall_unix_ms
                ),
            });
        }

        let confined_bin = confine_path_under_root(&canonical_root, &marker.target_binary_path)?;
        let bin_bytes =
            read_bounded_bytes(&confined_bin, MAX_HANDOVER_BINARY_BYTES).map_err(|e| {
                UpdaterError::HandoverInvalid {
                    detail: format!("handover target binary invalid: {e}"),
                }
            })?;
        let actual_sha = canonical_sha256(&bin_bytes);
        if actual_sha != marker.target_sha256 {
            return Err(UpdaterError::HandoverInvalid {
                detail: format!(
                    "handover target binary digest drifted ({actual_sha} != {})",
                    marker.target_sha256
                ),
            });
        }

        Ok(marker)
    }
}

pub fn run_updater_self_test(clock: &dyn Clock) -> Result<(), UpdaterError> {
    let _mono = boot_mono_ms(clock)?;
    let _boot = clock.boot_id().map_err(|e| UpdaterError::ClockFailed {
        detail: e.to_string(),
    })?;
    let _wall = clock.now_wall().map_err(|e| UpdaterError::ClockFailed {
        detail: e.to_string(),
    })?;
    let _matrix = crate::compat_config::load_support_toml_compat_matrix()?;
    Ok(())
}

pub(crate) fn boot_mono_ms(clock: &dyn Clock) -> Result<u64, UpdaterError> {
    let uptime = clock.boot_uptime().map_err(|e| UpdaterError::ClockFailed {
        detail: e.to_string(),
    })?;
    Ok(u64::try_from(uptime.as_millis()).unwrap_or(u64::MAX))
}

fn validate_sha256_hex(sha256: &str) -> Result<(), UpdaterError> {
    if sha256.len() != 64
        || !sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(UpdaterError::HandoverInvalid {
            detail: format!("invalid SHA-256 hex digest '{sha256}'"),
        });
    }
    Ok(())
}
