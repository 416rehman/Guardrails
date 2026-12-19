// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Pack signing implementation supporting file keys and OS keystore keys (`grdr content sign`).

use std::path::{Path, PathBuf};

use grdr_crypto::SigningKeypair;
use grdr_identity::keystore::OsKeystore;
use grdr_identity::secret_store::SecretStore as _;
use serde::Serialize;
use zeroize::Zeroize as _;

use grdr_core::detect::pack_lint::load_detection_pack_manifest;
use grdr_core::detect::pack_sig::{
    build_signed_pack_document, is_project_release_signer, is_reserved_official_pack_id,
    verify_pack_signature_json, verify_pack_signature_json_with_trust_file,
};
use grdr_schema::limits::load_embedded_limits;

use crate::fs_safe;

const CONTENT_KEYSTORE_NAMESPACE: &str = "grdr-content-signing";
const CONTENT_KEYSTORE_ENTROPY: &[u8] = b"grdr-content-signing-v1";
const CONTENT_KEYSTORE_ENV_DIR: &str = "GRDR_CONTENT_KEYSTORE_DIR";
const SIGNATURE_FILE_NAME: &str = "signature.json";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentSignResult {
    pub pack_id: String,
    pub version: String,
    pub signer_ref: String,
    pub verifier_ed25519_b64: String,
    pub manifest_sha256: String,
    pub files_signed: usize,
    pub signature_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyOrigin {
    File(PathBuf),
    OsKeystore(String),
}

pub fn sign_detection_pack(
    pack_dir: &Path,
    key_ref: &str,
    signer_ref_override: Option<&str>,
    keystore_dir: Option<&Path>,
    trust_roots: Option<&Path>,
    out_override: Option<&Path>,
) -> Result<ContentSignResult, String> {
    let manifest = load_detection_pack_manifest(pack_dir).map_err(|e| e.to_string())?;
    let origin = classify_key_reference(key_ref)?;
    let (keypair, default_signer_ref) = load_signing_key(&origin, keystore_dir)?;

    let signer_ref = signer_ref_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or(default_signer_ref);
    ensure_signer_may_sign(&manifest.id, &signer_ref, &keypair.public_key_b64())?;
    let out_path = resolve_signature_path(pack_dir, out_override)?;

    let sig_doc = build_signed_pack_document(
        pack_dir,
        &manifest.id,
        &manifest.version,
        &signer_ref,
        &keypair,
    )
    .map_err(|e| e.to_string())?;

    let mut json_text = serde_json::to_string_pretty(&sig_doc)
        .map_err(|e| format!("failed serializing signature.json: {e}"))?;
    json_text.push('\n');

    let self_trust_roots = format!(
        "format = \"grdr.trust-roots.v1\"\n\n[[signers]]\nsigner_ref = \"{}\"\nverifier_ed25519_b64 = \"{}\"\nstatus = \"active\"\n",
        sig_doc.signer_ref, sig_doc.verifier_ed25519_b64
    );
    verify_pack_signature_json(&json_text, &self_trust_roots, &manifest.id)
        .map_err(|e| format!("self-verification failed: {e}"))?;
    // The document and the file digests it covers were built from the same read of the pack, so
    // checking the in-memory document leaves any previous signature.json untouched on failure.
    if let Some(tr_path) = trust_roots {
        verify_pack_signature_json_with_trust_file(&json_text, tr_path, &manifest.id)
            .map_err(|e| format!("signed pack failed trust-roots check: {e}"))?;
    }

    fs_safe::atomic_write_bytes(&out_path, json_text.as_bytes(), false)
        .map_err(|e| format!("failed writing signature.json: {e}"))?;

    Ok(ContentSignResult {
        pack_id: sig_doc.pack_id,
        version: sig_doc.version,
        signer_ref: sig_doc.signer_ref,
        verifier_ed25519_b64: sig_doc.verifier_ed25519_b64,
        manifest_sha256: sig_doc.manifest_sha256,
        files_signed: sig_doc.files.len(),
        signature_path: out_path.display().to_string(),
    })
}

/// Reserved official pack ids are signed only by the project release signer.
fn ensure_signer_may_sign(
    pack_id: &str,
    signer_ref: &str,
    verifier_ed25519_b64: &str,
) -> Result<(), String> {
    if is_reserved_official_pack_id(pack_id)
        && !is_project_release_signer(signer_ref, verifier_ed25519_b64)
    {
        return Err(format!(
            "pack id `{pack_id}` is reserved for the signed official packs; give organisation content its own id in pack.toml"
        ));
    }
    Ok(())
}

/// Where the signature is written; a path inside the pack must be `signature.json` itself, or the
/// pack would gain an unsigned extra file that the loader refuses.
fn resolve_signature_path(pack_dir: &Path, out_override: Option<&Path>) -> Result<PathBuf, String> {
    let default_path = pack_dir.join(SIGNATURE_FILE_NAME);
    let Some(out) = out_override else {
        return Ok(default_path);
    };
    let pack_real = std::fs::canonicalize(pack_dir).map_err(|e| {
        format!(
            "cannot resolve pack directory `{}`: {e}",
            pack_dir.display()
        )
    })?;
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_real = std::fs::canonicalize(parent).map_err(|e| {
        format!(
            "cannot resolve `--out` directory `{}`: {e}",
            parent.display()
        )
    })?;
    let file_name = out
        .file_name()
        .ok_or_else(|| format!("`--out` `{}` has no file name", out.display()))?;
    let target = parent_real.join(file_name);
    if target.starts_with(&pack_real) && target != pack_real.join(SIGNATURE_FILE_NAME) {
        return Err(format!(
            "`--out` inside the pack directory must be `{SIGNATURE_FILE_NAME}`, not `{}`",
            out.display()
        ));
    }
    Ok(out.to_path_buf())
}

fn classify_key_reference(key_ref: &str) -> Result<KeyOrigin, String> {
    let trimmed = key_ref.trim();
    if trimmed.is_empty() {
        return Err("`--key` reference cannot be empty".into());
    }
    if let Some(name) = trimmed
        .strip_prefix("keystore:")
        .or_else(|| trimmed.strip_prefix("os-keystore:"))
    {
        let key_name = name.trim();
        if key_name.is_empty() {
            return Err("keystore key name cannot be empty".into());
        }
        return Ok(KeyOrigin::OsKeystore(key_name.to_owned()));
    }
    if let Some(path) = trimmed.strip_prefix("file:") {
        let path = path.trim();
        if path.is_empty() {
            return Err("`file:` key path cannot be empty".into());
        }
        return Ok(KeyOrigin::File(PathBuf::from(path)));
    }
    let path = Path::new(trimmed);
    let looks_like_file = trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.starts_with('.')
        || trimmed.ends_with(".key")
        || trimmed.ends_with(".b64")
        || trimmed.ends_with(".seed")
        || fs_safe::path_exists_nofollow(path).unwrap_or(false);
    if looks_like_file {
        Ok(KeyOrigin::File(path.to_path_buf()))
    } else {
        Ok(KeyOrigin::OsKeystore(trimmed.to_owned()))
    }
}

fn load_signing_key(
    origin: &KeyOrigin,
    keystore_dir: Option<&Path>,
) -> Result<(SigningKeypair, String), String> {
    match origin {
        KeyOrigin::File(path) => {
            let kp = load_keypair_from_file(path)?;
            let default_ref = kp.key_id().to_owned();
            Ok((kp, default_ref))
        }
        KeyOrigin::OsKeystore(name) => {
            let kp = load_keypair_from_keystore(name, keystore_dir)?;
            Ok((kp, name.clone()))
        }
    }
}

fn load_keypair_from_file(path: &Path) -> Result<SigningKeypair, String> {
    fs_safe::verify_regular_non_reparse(path)
        .map_err(|e| format!("signing key `{}` is missing or unsafe: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("cannot inspect `{}`: {e}", path.display()))?;
        if (meta.permissions().mode() & 0o077) != 0 {
            return Err(format!(
                "signing key `{}` must restrict group/other access (0600)",
                path.display()
            ));
        }
    }
    let max_key_bytes = load_embedded_limits()
        .map_err(|e| format!("embedded limits unavailable: {e}"))?
        .cli
        .content_sign_key_max_bytes;
    let mut raw = fs_safe::read_bounded_regular(path, max_key_bytes)
        .map_err(|e| format!("cannot read signing key `{}`: {e}", path.display()))?;
    let res = decode_seed_bytes(&raw);
    raw.zeroize();
    res
}

fn load_keypair_from_keystore(
    key_name: &str,
    keystore_dir: Option<&Path>,
) -> Result<SigningKeypair, String> {
    let dpapi_root = resolve_keystore_root(keystore_dir);
    let store = OsKeystore::open_platform(
        dpapi_root,
        CONTENT_KEYSTORE_ENTROPY.to_vec(),
        CONTENT_KEYSTORE_NAMESPACE,
    )
    .map_err(|e| format!("failed opening OS keystore: {e}"))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed initialising keystore runtime: {e}"))?;
    let loaded = runtime.block_on(store.load_secret(key_name));
    runtime.shutdown_background();

    let secret = loaded
        .map_err(|e| format!("failed loading key `{key_name}` from OS keystore: {e}"))?
        .ok_or_else(|| format!("signing key `{key_name}` was not found in OS keystore"))?;
    decode_seed_bytes(secret.as_slice())
}

fn decode_seed_bytes(raw: &[u8]) -> Result<SigningKeypair, String> {
    if raw.len() == 32 {
        let mut seed = [0_u8; 32];
        seed.copy_from_slice(raw);
        let kp = SigningKeypair::from_seed(seed);
        seed.zeroize();
        return Ok(kp);
    }
    let mut text = std::str::from_utf8(raw)
        .map_err(|_| "signing key must be 32 raw bytes or UTF-8 base64 seed".to_owned())?
        .to_owned();
    let kp = SigningKeypair::from_seed_b64(&text)
        .map_err(|e| format!("invalid Ed25519 signing seed: {e}"));
    text.zeroize();
    kp
}

fn resolve_keystore_root(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        return Some(dir.to_path_buf());
    }
    if let Some(env_dir) = std::env::var_os(CONTENT_KEYSTORE_ENV_DIR).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(env_dir));
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|s| !s.is_empty()) {
        return Some(
            PathBuf::from(local)
                .join("grdr")
                .join(CONTENT_KEYSTORE_NAMESPACE),
        );
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|s| !s.is_empty())
        .map(|home| {
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("grdr")
                .join(CONTENT_KEYSTORE_NAMESPACE)
        })
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn store_signing_key_in_keystore(
    key_name: &str,
    keystore_dir: Option<&Path>,
    seed_b64: &str,
) -> Result<(), String> {
    let store = OsKeystore::open_platform(
        resolve_keystore_root(keystore_dir),
        CONTENT_KEYSTORE_ENTROPY.to_vec(),
        CONTENT_KEYSTORE_NAMESPACE,
    )
    .map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let res = runtime.block_on(store.store_secret(key_name, seed_b64.as_bytes()));
    runtime.shutdown_background();
    res.map_err(|e| e.to_string())
}
