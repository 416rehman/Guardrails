// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Staged `.grdrpack` / `zstd --patch-from` materialization, platform-native binary signature
//! verification (`WinVerifyTrust`, `SecStaticCode`, OpenPGP), and staged `--self-test` gate.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use grdr_peer_os::binary_sig::{BinarySignatureOutcome, verify_platform_binary_signature};
pub use grdr_peer_os::binary_sig::{BinarySignaturePin, DistTrust};
use grdr_update::PackKind;
use grdr_update::grdrpack::{
    ExtractedGrdrPack, extract_and_verify_grdrpack, reconstruct_delta_and_extract_grdrpack,
};

use crate::confine::confine_path_under_root;
use crate::error::UpdaterError;
use crate::fs_safe::{read_bounded_bytes, reject_parent_traversal};
use crate::slot_store::DEFAULT_SLOT_ENTRY_BINARY;

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const MAX_STAGED_PACK_BYTES: u64 = 256 * 1024 * 1024;
const SELF_TEST_POLL_MS: u64 = 15;

/// Policy governing native platform binary signature verification during slot staging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformSignatureEnforcement<'a> {
    Required(BinarySignaturePin<'a>),
    OptionalWhenUnenrolled,
}

/// Extracted candidate ready for atomic slot directory placement and verification.
pub enum PreparedArtifact {
    PackDirectory {
        files: BTreeMap<String, (u32, Vec<u8>)>,
        entry_rel_path: String,
        binary_sig_rel_path: Option<String>,
        raw_pack_bytes: Vec<u8>,
    },
    SingleBinary {
        files: BTreeMap<String, (u32, Vec<u8>)>,
        entry_rel_path: String,
    },
}

/// Read candidate bytes either from confined disk `staged_pack_path` (or delta) or legacy inline bytes.
pub fn resolve_staged_payload_bytes(
    state_root: &Path,
    staged_pack_path: Option<&Path>,
    delta_patch_path: Option<&Path>,
    base_pack_path: Option<&Path>,
    inline_bytes: Option<&[u8]>,
) -> Result<(Vec<u8>, bool), UpdaterError> {
    if let Some(patch_rel) = delta_patch_path {
        let patch_bytes = read_confined_staging_file(state_root, patch_rel)?;
        let target_label = patch_rel.display().to_string();
        let base_file = base_pack_path.ok_or_else(|| UpdaterError::DeltaFallbackRequired {
            target_path: target_label.clone(),
            expected_sha256: String::new(),
            actual_sha256: "missing active base pack".into(),
        })?;
        let base_bytes = read_confined_staging_file(state_root, base_file)?;
        let _extracted = reconstruct_delta_and_extract_grdrpack(&patch_bytes, &base_bytes)
            .map_err(|e| UpdaterError::DeltaFallbackRequired {
                target_path: target_label.clone(),
                expected_sha256: String::new(),
                actual_sha256: e.to_string(),
            })?;
        // Reconstruct raw full .grdrpack bytes via zstd prefix decoder so caller hashes match TUF target.
        let limits = grdr_wire::tar_archive::tar_limits().map_err(|e| UpdaterError::Io {
            detail: format!("load tar limits: {e}"),
        })?;
        let cap = usize::try_from(limits.max_reassembled_archive_bytes).unwrap_or(64 * 1024 * 1024);
        let full =
            grdr_wire::zstd_codec::decode_zstd_frame_with_prefix(&patch_bytes, &base_bytes, cap)
                .map_err(|e| UpdaterError::DeltaFallbackRequired {
                    target_path: target_label,
                    expected_sha256: String::new(),
                    actual_sha256: format!("delta reconstruction failed: {e}"),
                })?;
        return Ok((full, true));
    }
    if let Some(staged_rel) = staged_pack_path {
        let bytes = read_confined_staging_file(state_root, staged_rel)?;
        return Ok((bytes, false));
    }
    match inline_bytes {
        Some(bytes) if !bytes.is_empty() => Ok((bytes.to_vec(), false)),
        _ => Err(UpdaterError::TufVerification {
            detail: "verify_and_activate requires staged_pack_path or non-empty artifact_bytes"
                .into(),
        }),
    }
}

fn read_confined_staging_file(
    state_root: &Path,
    candidate: &Path,
) -> Result<Vec<u8>, UpdaterError> {
    reject_parent_traversal(candidate)?;
    let canonical_root = std::fs::canonicalize(state_root).map_err(|e| UpdaterError::Io {
        detail: format!("canonicalize state root for staged artifact: {e}"),
    })?;
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        state_root.join(candidate)
    };
    let confined = confine_path_under_root(&canonical_root, &joined)?;
    read_bounded_bytes(&confined, MAX_STAGED_PACK_BYTES)
}

#[must_use]
pub fn looks_like_zstd_grdrpack(bytes: &[u8]) -> bool {
    bytes.get(..4) == Some(&ZSTD_MAGIC)
}

/// Unpack a Zstd `.grdrpack` or prepare a standalone binary artifact into `files`.
pub fn prepare_binary_artifact(
    bytes: &[u8],
    expected_version: &str,
    expected_generation: u64,
) -> Result<PreparedArtifact, UpdaterError> {
    if !looks_like_zstd_grdrpack(bytes) {
        let entry_rel = DEFAULT_SLOT_ENTRY_BINARY.to_owned();
        let files = BTreeMap::from([(entry_rel.clone(), (0o755, bytes.to_vec()))]);
        return Ok(PreparedArtifact::SingleBinary {
            files,
            entry_rel_path: entry_rel,
        });
    }
    let ExtractedGrdrPack { manifest, files } =
        extract_and_verify_grdrpack(bytes).map_err(|e| UpdaterError::TufVerification {
            detail: format!("grdrpack verification failed: {e}"),
        })?;
    if manifest.kind != PackKind::Binary {
        return Err(UpdaterError::SlotTransitionInvalid {
            detail: format!(
                "expected PackKind::Binary archive, found {:?}",
                manifest.kind
            ),
        });
    }
    if manifest.version != expected_version || manifest.generation != expected_generation {
        return Err(UpdaterError::TufVerification {
            detail: format!(
                "grdrpack metadata {}@{} diverges from TUF descriptor {expected_version}@{expected_generation}",
                manifest.version, manifest.generation
            ),
        });
    }
    let entry_rel = manifest
        .entry_binary
        .ok_or_else(|| UpdaterError::SlotTransitionInvalid {
            detail: "binary grdrpack missing entry_binary".into(),
        })?;
    let mut map: BTreeMap<String, (u32, Vec<u8>)> = files
        .into_iter()
        .map(|(path, item)| (path, (item.mode, item.bytes)))
        .collect();
    // Preserve raw pack archive in the slot directory so future zstd --patch-from deltas have a local base.
    map.insert("pack.grdrpack".into(), (0o600, bytes.to_vec()));
    Ok(PreparedArtifact::PackDirectory {
        files: map,
        entry_rel_path: entry_rel,
        binary_sig_rel_path: manifest.binary_signature_path,
        raw_pack_bytes: bytes.to_vec(),
    })
}

/// Returns `true` when `dist.toml` or runtime artifacts require fail-closed platform signature verification.
#[must_use]
pub fn should_require_platform_signature(
    dist_trust: &DistTrust,
    pgp_keyring: Option<&[u8]>,
    binary_sig_rel_path: Option<&str>,
) -> bool {
    dist_trust.require_platform_signature
        || dist_trust.has_any_platform_pin()
        || pgp_keyring.is_some()
        || binary_sig_rel_path.is_some()
}

/// Resolve `dist.toml` trust pins + runtime keyring and enforce slot signature and `--self-test`.
pub fn verify_staged_slot_with_trust(
    slot_dir: &Path,
    entry_binary_path: &Path,
    binary_sig_rel_path: Option<&str>,
    pgp_keyring: Option<&[u8]>,
    dist_trust: &DistTrust,
    self_test_timeout_ms: u64,
) -> Result<(), UpdaterError> {
    if !should_require_platform_signature(dist_trust, pgp_keyring, binary_sig_rel_path) {
        return verify_staged_slot_executable(
            slot_dir,
            entry_binary_path,
            binary_sig_rel_path,
            PlatformSignatureEnforcement::OptionalWhenUnenrolled,
            self_test_timeout_ms,
        );
    }
    let thumbprints: Vec<&str> = dist_trust
        .windows_authenticode_thumbprints
        .iter()
        .map(String::as_str)
        .collect();
    let subjects: Vec<&str> = dist_trust
        .windows_authenticode_subjects
        .iter()
        .map(String::as_str)
        .collect();
    let pin = BinarySignaturePin {
        windows_sha256_thumbprints: &thumbprints,
        windows_subjects: &subjects,
        macos_team_id: (!dist_trust.macos_team_id.is_empty())
            .then_some(dist_trust.macos_team_id.as_str()),
        macos_signing_id_prefix: (!dist_trust.macos_signing_id_prefix.is_empty())
            .then_some(dist_trust.macos_signing_id_prefix.as_str()),
        linux_pgp_keyring: pgp_keyring,
    };
    verify_staged_slot_executable(
        slot_dir,
        entry_binary_path,
        binary_sig_rel_path,
        PlatformSignatureEnforcement::Required(pin),
        self_test_timeout_ms,
    )
}

/// Enforce platform binary signature (`WinVerifyTrust` / `SecStaticCode` / OpenPGP) + `--self-test`.
pub fn verify_staged_slot_executable(
    slot_dir: &Path,
    entry_binary_path: &Path,
    binary_sig_rel_path: Option<&str>,
    enforcement: PlatformSignatureEnforcement<'_>,
    self_test_timeout_ms: u64,
) -> Result<(), UpdaterError> {
    match enforcement {
        PlatformSignatureEnforcement::Required(pin) => {
            let detached_sig: Option<PathBuf> = binary_sig_rel_path.map(|rel| slot_dir.join(rel));
            let sig_outcome =
                verify_platform_binary_signature(entry_binary_path, detached_sig.as_deref(), &pin)
                    .map_err(|e| UpdaterError::BinarySignatureRejected {
                        detail: e.to_string(),
                    })?;
            match sig_outcome {
                BinarySignatureOutcome::Verified { .. } => {}
                BinarySignatureOutcome::MissingSignature(msg)
                | BinarySignatureOutcome::UntrustedChain(msg)
                | BinarySignatureOutcome::InvalidSignature(msg) => {
                    return Err(UpdaterError::BinarySignatureRejected { detail: msg });
                }
            }
        }
        PlatformSignatureEnforcement::OptionalWhenUnenrolled => {
            tracing::warn!(
                entry = %entry_binary_path.display(),
                "platform binary signature verification skipped because publisher pins are unenrolled and require_platform_signature is false"
            );
        }
    }

    run_staged_binary_self_test(entry_binary_path, self_test_timeout_ms)
}

/// Spawn `<staged_binary> --self-test` in an ephemeral temp state dir and enforce timeout + exit 0.
pub fn run_staged_binary_self_test(
    entry_binary_path: &Path,
    timeout_ms: u64,
) -> Result<(), UpdaterError> {
    let mut cmd = Command::new(entry_binary_path);
    cmd.arg("--self-test")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| UpdaterError::SelfTestFailed {
        detail: format!(
            "failed to spawn `{}` --self-test: {e}",
            entry_binary_path.display()
        ),
    })?;

    let budget = Duration::from_millis(timeout_ms.clamp(250, 30_000));
    let deadline = Instant::now()
        .checked_add(budget)
        .unwrap_or_else(Instant::now);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(UpdaterError::SelfTestFailed {
                    detail: format!(
                        "`{}` --self-test exited with status {status}",
                        entry_binary_path.display()
                    ),
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(UpdaterError::SelfTestFailed {
                        detail: format!(
                            "`{}` --self-test timed out after {}ms",
                            entry_binary_path.display(),
                            budget.as_millis()
                        ),
                    });
                }
                std::thread::sleep(Duration::from_millis(SELF_TEST_POLL_MS));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(UpdaterError::SelfTestFailed {
                    detail: format!("wait failed during --self-test: {e}"),
                });
            }
        }
    }
}
