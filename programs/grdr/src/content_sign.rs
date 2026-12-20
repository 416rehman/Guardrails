// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Pack signing implementation supporting file keys and OS keystore keys (`grdr content sign`).

use std::path::{Path, PathBuf};

use grdr_crypto::{KeyFileScope, SigningKeypair, read_verified_key_bytes};
use grdr_identity::keystore::OsKeystore;
use grdr_identity::secret_store::SecretStore as _;
use serde::Serialize;
use zeroize::Zeroize as _;

use grdr_core::detect::pack_lint::{cli_limits, load_detection_pack_manifest};
use grdr_core::detect::pack_sig::{
    build_signed_pack_document, is_project_release_signer, is_reserved_official_pack_id,
    verify_pack_signature_json, verify_pack_signature_json_with_trust_file,
};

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
    validate_signer_ref(&signer_ref)?;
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

    let self_trust_roots =
        serialize_self_trust_roots(&sig_doc.signer_ref, &sig_doc.verifier_ed25519_b64)?;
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

const MAX_SIGNER_REF_CHARS: usize = 128;

fn validate_signer_ref(signer_ref: &str) -> Result<(), String> {
    if signer_ref.is_empty()
        || signer_ref.len() > MAX_SIGNER_REF_CHARS
        || !signer_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("signer_ref must be 1-128 ASCII letters, digits, '.', '_', or '-'".to_owned());
    }
    Ok(())
}

fn serialize_self_trust_roots(
    signer_ref: &str,
    verifier_ed25519_b64: &str,
) -> Result<String, String> {
    #[derive(Serialize)]
    struct SignerEntry<'a> {
        signer_ref: &'a str,
        verifier_ed25519_b64: &'a str,
        status: &'static str,
    }
    #[derive(Serialize)]
    struct SelfRoots<'a> {
        format: &'static str,
        signers: Vec<SignerEntry<'a>>,
    }
    toml::to_string(&SelfRoots {
        format: "grdr.trust-roots.v1",
        signers: vec![SignerEntry {
            signer_ref,
            verifier_ed25519_b64,
            status: "active",
        }],
    })
    .map_err(|e| format!("failed serializing self trust-roots TOML: {e}"))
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
    if target.starts_with(&pack_real) {
        let name_utf8 = file_name
            .to_str()
            .ok_or_else(|| format!("`--out` `{}` filename is not valid UTF-8", out.display()))?;
        let is_exact_sig =
            target == pack_real.join(SIGNATURE_FILE_NAME) && name_utf8 == SIGNATURE_FILE_NAME;
        if !is_exact_sig {
            return Err(format!(
                "`--out` inside the pack directory must be `{SIGNATURE_FILE_NAME}`, not `{}`",
                out.display()
            ));
        }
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
        || trimmed.ends_with(".seed");
    if looks_like_file {
        return Ok(KeyOrigin::File(path.to_path_buf()));
    }
    if fs_safe::path_exists_nofollow(path)
        .map_err(|e| format!("cannot inspect `--key` path `{trimmed}`: {e}"))?
    {
        return Err(format!(
            "ambiguous `--key` reference `{trimmed}` matches an existing local path; pass `file:{trimmed}` or `keystore:{trimmed}`"
        ));
    }
    Ok(KeyOrigin::OsKeystore(trimmed.to_owned()))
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
    let max_key_bytes = usize::try_from(cli_limits()?.content_sign_key_max_bytes)
        .map_err(|_| "content_sign_key_max_bytes exceeds platform usize".to_owned())?;
    let raw = read_verified_key_bytes(path, max_key_bytes, KeyFileScope::User)
        .map_err(|e| format!("signing key `{}` is missing or unsafe: {e}", path.display()))?
        .ok_or_else(|| format!("signing key `{}` does not exist", path.display()))?;
    decode_seed_bytes(&raw)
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

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{
        KeyOrigin, classify_key_reference, load_keypair_from_file, resolve_signature_path,
        serialize_self_trust_roots, validate_signer_ref,
    };

    #[test]
    fn key_reference_rejects_ambiguous_bare_file_and_propagates_symlink_error() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-sign-keyref-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = fs::create_dir_all(&dir);
        let prev = std::env::current_dir().ok();
        let _ = std::env::set_current_dir(&dir);

        assert_eq!(
            classify_key_reference("missing-key-name").ok(),
            Some(KeyOrigin::OsKeystore("missing-key-name".to_owned()))
        );
        assert_eq!(
            classify_key_reference("keystore:bare").ok(),
            Some(KeyOrigin::OsKeystore("bare".to_owned()))
        );
        assert_eq!(
            classify_key_reference("file:bare").ok(),
            Some(KeyOrigin::File("bare".into()))
        );

        let _ = fs::write(dir.join("bare"), b"placeholder");
        let err = classify_key_reference("bare").unwrap_err();
        assert!(err.contains("ambiguous"), "unexpected error: {err}");

        #[cfg(unix)]
        {
            let link_path = dir.join("linkkey");
            let _ = std::os::unix::fs::symlink(dir.join("bare"), &link_path);
            assert!(classify_key_reference("linkkey").is_err());
        }

        if let Some(p) = prev {
            let _ = std::env::set_current_dir(p);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn signer_ref_and_out_path_enforce_safe_identifiers_and_casing() {
        assert!(validate_signer_ref("org-signer_v1.2").is_ok());
        assert!(validate_signer_ref("bad\"quote").is_err());
        assert!(validate_signer_ref("bad\nline").is_err());
        assert!(validate_signer_ref("").is_err());
        let toml_out = serialize_self_trust_roots("org-v1", "AAAA").unwrap_or_default();
        assert!(grdr_core::detect::pack_sig::parse_trust_roots_toml(&toml_out).is_err());

        let dir =
            std::env::temp_dir().join(format!("grdr-sign-out-{}", uuid::Uuid::now_v7().simple()));
        let _ = fs::create_dir_all(&dir);
        let mixed = dir.join("Signature.json");
        assert!(resolve_signature_path(&dir, Some(&mixed)).is_err());
        assert!(resolve_signature_path(&dir, Some(&dir.join("signature.json"))).is_ok());
        assert!(load_keypair_from_file(&dir.join("nope.key")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
