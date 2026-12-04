// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Bundle signing against the ceremony root: the manifest is signed by each custodian in its own
//! environment (`sign-manifest`), the online metadata by the `release-ops` key, and `build` only
//! assembles signatures it can verify. No build step holds more than one custodian key.

use std::fs;
use std::path::{Path, PathBuf};

use grdr_crypto::{SigningKeypair, constant_time_eq};
use grdr_update::{
    AirgapBundleManifest, DsseEnvelope, RootMetadata, SignedMetadata, TufRole, UpdateError,
    UpdateTrust, airgap_manifest_payload_type, sign_dsse_envelope, verify_dsse_envelope,
    verify_root_self,
};
use jiff::Timestamp;

use grdr_update::canonical_sha256;

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_bundle_tuf::{load_existing_private_keypair, root_fingerprint};
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{atomic_write_bytes, read_bounded_regular};

#[derive(Debug, Clone, Copy)]
pub enum BuildSigning<'a> {
    /// Write the manifest the custodians must sign and stop.
    Stage,
    /// Assemble the bundle from the ceremony root and the custodians' signatures.
    Assemble(AssembleSigning<'a>),
}

#[derive(Debug, Clone, Copy)]
pub struct AssembleSigning<'a> {
    pub project_root: &'a Path,
    pub expected_root_fingerprint: &'a str,
    pub ops_key: &'a Path,
    pub manifest_signatures: &'a [PathBuf],
}

#[derive(Debug, Clone)]
pub struct PinnedProject {
    pub root: SignedMetadata<RootMetadata>,
    pub fingerprint: String,
    pub root_json: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSummary {
    pub bundle_id: String,
    pub bundle_version: String,
    pub sha256: String,
}

pub fn load_pinned_project_root(
    path: &Path,
    expected_fingerprint: &str,
    now: Timestamp,
) -> Result<PinnedProject, AirgapCliError> {
    let root_json = read_bounded_regular(path, airgap_limits()?.max_root_metadata_bytes)
        .map_err(|e| io_err(path, &e.to_string()))?;
    let root: SignedMetadata<RootMetadata> = serde_json::from_slice(&root_json)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid project root: {e}")))?;
    verify_root_self(&root, now)?;
    if root.signed.root_kind != grdr_update::TufRootKind::Project {
        return Err(
            UpdateError::UnauthorizedRoot("the bundle root must be a project root".into()).into(),
        );
    }
    let fingerprint = root_fingerprint(&root.signed)?;
    if !constant_time_eq(fingerprint.as_bytes(), expected_fingerprint.as_bytes()) {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "project root fingerprint {fingerprint} does not match --expected-root-fingerprint"
        ))
        .into());
    }
    Ok(PinnedProject {
        root,
        fingerprint,
        root_json,
    })
}

/// The `release-ops` key that signs timestamp, snapshot and targets, checked against the root.
pub fn load_ops_signer(path: &Path, root: &RootMetadata) -> Result<SigningKeypair, AirgapCliError> {
    refuse_shared_key_file_directory(path)?;
    let key = load_existing_private_keypair(path)?;
    for role in [TufRole::Timestamp, TufRole::Snapshot, TufRole::Targets] {
        let authorised = root
            .roles
            .get(&role)
            .is_some_and(|def| def.threshold == 1 && def.key_ids.iter().any(|k| k == key.key_id()));
        if !authorised {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "the ops key is not the single signer of the {role:?} role in the ceremony root"
            ))
            .into());
        }
    }
    Ok(key)
}

pub fn refuse_shared_key_file_directory(key_path: &Path) -> Result<(), AirgapCliError> {
    let file_name = key_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            AirgapCliError::InvalidInput(format!(
                "GRDR-AIRGAP-0003: key path `{}` has a non-UTF-8 or missing filename",
                key_path.display()
            ))
        })?;
    let parent = match key_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    refuse_shared_key_directory(parent, file_name)
}

/// Refuses when `dir` already contains another `.key` file beside `expected_file`, so two
/// threshold custodians never share a single key directory.
pub fn refuse_shared_key_directory(dir: &Path, expected_file: &str) -> Result<(), AirgapCliError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(io_err(dir, &err.to_string())),
    };
    let expected_lower = expected_file.to_ascii_lowercase();
    for entry in entries {
        let entry = entry.map_err(|e| io_err(dir, &e.to_string()))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err(AirgapCliError::InvalidInput(format!(
                "GRDR-AIRGAP-0003: key directory `{}` contains a non-UTF-8 entry",
                dir.display()
            )));
        };
        let name_lower = name_str.to_ascii_lowercase();
        if name_lower.ends_with(".key") && name_lower != expected_lower {
            return Err(AirgapCliError::InvalidInput(format!(
                "GRDR-AIRGAP-0003: key directory `{}` holds another signing key `{name_str}`; store each custodian key in its own --key-dir",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// Signs the staged manifest with one custodian key and writes a single-signature envelope. The
/// file must be a bundle manifest whose digest equals `expected_sha256`; `announce` sees what is
/// about to be signed before anything is.
pub fn sign_manifest_file(
    manifest: &Path,
    expected_sha256: &str,
    key_path: &Path,
    out: &Path,
    announce: &dyn Fn(&ManifestSummary),
) -> Result<String, AirgapCliError> {
    refuse_shared_key_file_directory(key_path)?;
    let limits = airgap_limits()?;
    let bytes = read_bounded_regular(manifest, limits.max_meta_json_bytes)
        .map_err(|e| io_err(manifest, &e.to_string()))?;
    let sha256 = canonical_sha256(&bytes);
    if !constant_time_eq(sha256.as_bytes(), expected_sha256.as_bytes()) {
        return Err(UpdateError::MixAndMatchDetected(format!(
            "manifest sha256 {sha256} is not the expected {expected_sha256}; refusing to sign"
        ))
        .into());
    }
    let parsed: AirgapBundleManifest = serde_json::from_slice(&bytes).map_err(|e| {
        UpdateError::MalformedMetadata(format!(
            "`{}` is not a bundle manifest: {e}",
            manifest.display()
        ))
    })?;
    announce(&ManifestSummary {
        bundle_id: parsed.bundle_id,
        bundle_version: parsed.bundle_version,
        sha256,
    });
    let key = load_existing_private_keypair(key_path)?;
    let payload_type = airgap_manifest_payload_type()?;
    let envelope = sign_dsse_envelope(&payload_type, &bytes, &[&key])?;
    let encoded = serde_json::to_vec_pretty(&envelope)
        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    atomic_write_bytes(out, &encoded, false).map_err(|e| io_err(out, &e.to_string()))?;
    Ok(key.key_id().to_owned())
}

/// Merges custodian envelopes over `manifest_bytes` and refuses unless the root's 2-of-2
/// `TufRole::Binaries` threshold is met.
pub fn assemble_manifest_dsse(
    project: &PinnedProject,
    manifest_bytes: &[u8],
    signature_files: &[PathBuf],
    now: Timestamp,
) -> Result<DsseEnvelope, AirgapCliError> {
    let max = airgap_limits()?.max_meta_json_bytes;
    let expected_payload_type = airgap_manifest_payload_type()?;
    let mut merged: Option<DsseEnvelope> = None;
    for path in signature_files {
        let raw = read_bounded_regular(path, max).map_err(|e| io_err(path, &e.to_string()))?;
        let envelope: DsseEnvelope = serde_json::from_slice(&raw).map_err(|e| {
            UpdateError::MalformedMetadata(format!("invalid DSSE `{}`: {e}", path.display()))
        })?;
        if envelope.payload_type != expected_payload_type
            || envelope.decode_payload()? != manifest_bytes
        {
            return Err(UpdateError::MixAndMatchDetected(format!(
                "`{}` signs a different manifest than the one being built",
                path.display()
            ))
            .into());
        }
        match merged.as_mut() {
            None => merged = Some(envelope),
            Some(target) => {
                for signature in envelope.signatures {
                    if !target.signatures.iter().any(|s| s.keyid == signature.keyid) {
                        target.signatures.push(signature);
                    }
                }
            }
        }
    }
    let envelope = merged.ok_or_else(|| {
        AirgapCliError::InvalidInput("assembling a bundle needs --manifest-signature files".into())
    })?;
    let trust = UpdateTrust::new(project.root.clone(), now)?;
    let (keys, threshold) = trust.project_binaries_role_keys()?;
    if threshold < 2 {
        return Err(UpdateError::UnauthorizedRoot(
            "project root TufRole::Binaries must enforce threshold >= 2".into(),
        )
        .into());
    }
    verify_dsse_envelope(&envelope, &keys, threshold)?;
    Ok(envelope)
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
