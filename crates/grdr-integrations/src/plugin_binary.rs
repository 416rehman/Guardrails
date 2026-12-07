// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Pre-launch plugin binary digest and signing-identity verification.

use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{Sha256Hasher, constant_time_eq};

use crate::IntegrationError;

const MAX_SIG_FILE_BYTES: u64 = 512;
const SIG_DOMAIN_PREFIX: &str = "grdr.plugin.binary.v1:";
const HEX_SHA256_CHARS: usize = 64;
const READ_CHUNK_BYTES: usize = 16_384;

#[derive(Debug, Clone)]
pub struct PinnedPluginBinary {
    pub path: PathBuf,
    pub sha256_hex: String,
    pub signing_identity: String,
    pub pinned_file: Option<Arc<File>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginBinaryPolicy {
    /// Require an Ed25519 detached signature `<binary_path>.sig` signed by `<pubkey_b64>`.
    DetachedEd25519 { expected_pubkey_b64: String },
    /// Delegate platform signature attestation (such as Authenticode/Codesign) to the OS platform adapter.
    PlatformAttested { expected_identity: String },
}

pub fn parse_binary_policy(raw: &str) -> Result<PluginBinaryPolicy, IntegrationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IntegrationError::PluginBinaryUntrusted(
            "signing_identity cannot be empty".into(),
        ));
    }
    if let Some(key_b64) = trimmed.strip_prefix("ed25519:") {
        if key_b64.trim().is_empty() {
            return Err(IntegrationError::PluginBinaryUntrusted(
                "ed25519 signing_identity requires base64 public key".into(),
            ));
        }
        return Ok(PluginBinaryPolicy::DetachedEd25519 {
            expected_pubkey_b64: key_b64.trim().to_owned(),
        });
    }
    Ok(PluginBinaryPolicy::PlatformAttested {
        expected_identity: trimmed.to_owned(),
    })
}

pub fn verify_plugin_binary_file(
    file: &mut File,
    path: &Path,
    expected_sha256: &str,
    observed_platform_signer: Option<&str>,
    expected_signing_identity: &str,
) -> Result<String, IntegrationError> {
    let expected_norm = normalize_sha256_hex(expected_sha256)?;
    let mut hasher = Sha256Hasher::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    loop {
        let n = file.read(&mut chunk).map_err(|e| {
            IntegrationError::PluginBinaryUntrusted(format!(
                "failed reading plugin binary {}: {e}",
                path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        let slice = chunk.get(..n).unwrap_or(&[]);
        hasher.update(slice);
    }
    let actual_hex = hasher.finalize_hex();
    if !constant_time_eq(actual_hex.as_bytes(), expected_norm.as_bytes()) {
        return Err(IntegrationError::PluginBinaryUntrusted(format!(
            "SHA-256 digest mismatch for {}: expected {expected_norm}, got {actual_hex}",
            path.display()
        )));
    }

    match parse_binary_policy(expected_signing_identity)? {
        PluginBinaryPolicy::DetachedEd25519 {
            expected_pubkey_b64,
        } => {
            verify_detached_ed25519_sig(path, &actual_hex, &expected_pubkey_b64)?;
        }
        PluginBinaryPolicy::PlatformAttested { expected_identity } => {
            let observed = observed_platform_signer.ok_or_else(|| {
                IntegrationError::PluginBinaryUntrusted(format!(
                    "no verified signing identity found for {}",
                    path.display()
                ))
            })?;
            if !constant_time_eq(observed.as_bytes(), expected_identity.as_bytes()) {
                return Err(IntegrationError::PluginBinaryUntrusted(format!(
                    "signing identity mismatch for {}: expected `{expected_identity}`, got `{observed}`",
                    path.display()
                )));
            }
        }
    }
    Ok(actual_hex)
}

#[must_use]
pub fn detached_sig_path(binary_path: &Path) -> PathBuf {
    let mut os = binary_path.as_os_str().to_os_string();
    os.push(".sig");
    PathBuf::from(os)
}

fn normalize_sha256_hex(raw: &str) -> Result<String, IntegrationError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() != HEX_SHA256_CHARS || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(IntegrationError::PluginBinaryUntrusted(
            "expected_sha256 must be 64 hexadecimal characters".into(),
        ));
    }
    Ok(trimmed)
}

fn verify_detached_ed25519_sig(
    binary_path: &Path,
    actual_sha256_hex: &str,
    expected_pubkey_b64: &str,
) -> Result<(), IntegrationError> {
    let pub_raw = STANDARD.decode(expected_pubkey_b64).map_err(|_| {
        IntegrationError::PluginBinaryUntrusted("invalid base64 ed25519 signing key".into())
    })?;
    let pub_arr: [u8; 32] = pub_raw.as_slice().try_into().map_err(|_| {
        IntegrationError::PluginBinaryUntrusted("ed25519 public key must be 32 bytes".into())
    })?;
    let sig_path = detached_sig_path(binary_path);
    let sig_meta = std::fs::symlink_metadata(&sig_path).map_err(|e| {
        IntegrationError::PluginBinaryUntrusted(format!(
            "missing detached signature {}: {e}",
            sig_path.display()
        ))
    })?;
    if sig_meta.file_type().is_symlink()
        || !sig_meta.is_file()
        || sig_meta.len() > MAX_SIG_FILE_BYTES
    {
        return Err(IntegrationError::PluginBinaryUntrusted(format!(
            "unsafe or invalid signature file {}",
            sig_path.display()
        )));
    }
    let sig_text = std::fs::read_to_string(&sig_path).map_err(|e| {
        IntegrationError::PluginBinaryUntrusted(format!("cannot read {}: {e}", sig_path.display()))
    })?;
    let sig_raw = STANDARD.decode(sig_text.trim()).map_err(|_| {
        IntegrationError::PluginBinaryUntrusted(
            "detached plugin signature is not valid base64".into(),
        )
    })?;
    let sig_arr: [u8; 64] = sig_raw.as_slice().try_into().map_err(|_| {
        IntegrationError::PluginBinaryUntrusted("detached plugin signature must be 64 bytes".into())
    })?;
    let msg = format!("{SIG_DOMAIN_PREFIX}{actual_sha256_hex}");
    grdr_crypto::verify_ed25519_raw(&pub_arr, msg.as_bytes(), &sig_arr).map_err(|_| {
        IntegrationError::PluginBinaryUntrusted(format!(
            "detached Ed25519 signature verification failed for {}",
            binary_path.display()
        ))
    })?;
    Ok(())
}
