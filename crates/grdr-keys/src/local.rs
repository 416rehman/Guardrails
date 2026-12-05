// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `local` root key back end: versioned root keys in an owner-only key file, or a read-only
//! systemd credential (TPM-sealed with `systemd-creds encrypt --with-key=tpm2`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use grdr_crypto::{
    AeadKey, KeyFileScope, MAX_KEY_FILE_BYTES, domain_sha256_hex, fill_random, open_token,
    read_verified_key_bytes, seal_token, write_private_key_bytes,
    write_private_key_bytes_no_clobber,
};
use grdr_ports::{KeyBackendKind, KeyError, KeyPort, SecretBytes, WrappedRootSecret};

use crate::foreign_key;

const FILE_FORMAT: &str = "grdr.keys.local.v1";
const WRAP_DOMAIN: &str = "grdr.keys.local.root.v1";
const KEY_REF_DOMAIN: &str = "grdr.keys.local.ref.v1";
const KEY_LEN: usize = 32;
const KEY_REF_HEX_LEN: usize = 24;

type RootKey = Zeroizing<[u8; KEY_LEN]>;
type RootKeys = BTreeMap<u32, RootKey>;

/// Where the local root key material lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalRootSource {
    /// Owner-only key file, created on first use; `rotate_root` rewrites it.
    File(PathBuf),
    /// File delivered by systemd `LoadCredentialEncrypted=`; read-only.
    Credential(PathBuf),
}

pub struct LocalRootKeys {
    source: LocalRootSource,
    key_ref: String,
    max_versions: u32,
    keys: RwLock<RootKeys>,
}

#[derive(Serialize, Deserialize)]
struct KeyFile {
    format: String,
    versions: Vec<KeyFileVersion>,
}

#[derive(Serialize, Deserialize)]
struct KeyFileVersion {
    version: u32,
    key: String,
}

impl LocalRootKeys {
    pub fn open(source: LocalRootSource, max_versions: u32) -> Result<Self, KeyError> {
        let keys = match &source {
            LocalRootSource::File(path) => load_or_create(path)?,
            LocalRootSource::Credential(path) => read_keys(path)?.ok_or_else(|| {
                KeyError::invalid(
                    format!("Root key credential {} is missing.", path.display()),
                    "Provide the credential with LoadCredentialEncrypted= in the server unit.",
                )
            })?,
        };
        let key_ref = derive_key_ref(&keys)?;
        Ok(Self {
            source,
            key_ref,
            max_versions,
            keys: RwLock::new(keys),
        })
    }

    fn path(&self) -> &Path {
        match &self.source {
            LocalRootSource::File(p) | LocalRootSource::Credential(p) => p,
        }
    }

    /// Picks up versions another process added to the key file.
    fn reload(&self) -> Result<(), KeyError> {
        let fresh = read_keys(self.path())?.ok_or_else(|| {
            KeyError::denied(
                format!("Root key file {} disappeared.", self.path().display()),
                "Restore the root key file from backup.",
            )
        })?;
        if derive_key_ref(&fresh)? != self.key_ref {
            return Err(KeyError::denied(
                "Root key file now holds a different root key.",
                "Restore the original root key file from backup.",
            ));
        }
        *self.keys.write().map_err(|_| poisoned())? = fresh;
        Ok(())
    }

    fn open_with(
        &self,
        version: u32,
        aad: &[u8],
        token: &str,
    ) -> Option<Result<Vec<u8>, KeyError>> {
        let keys = match self.keys.read() {
            Ok(k) => k,
            Err(_) => return Some(Err(poisoned())),
        };
        let key = AeadKey::from_bytes(**keys.get(&version)?);
        Some(open_token(&key, WRAP_DOMAIN, aad, token).map_err(|_| {
            KeyError::integrity(
                "Wrapped key did not authenticate under the local root key.",
                "Check that the record belongs to this organisation and was not altered.",
            )
        }))
    }
}

impl KeyPort for LocalRootKeys {
    fn backend(&self) -> KeyBackendKind {
        KeyBackendKind::Local
    }

    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn root_wrap(&self, aad: &[u8], secret: &[u8]) -> Result<WrappedRootSecret, KeyError> {
        let keys = self.keys.read().map_err(|_| poisoned())?;
        let (version, key) = keys.last_key_value().ok_or_else(empty_key_file)?;
        let token =
            seal_token(&AeadKey::from_bytes(**key), WRAP_DOMAIN, aad, secret).map_err(|e| {
                KeyError::unavailable(
                    format!("Local root wrap failed: {e}"),
                    "Retry the operation.",
                )
            })?;
        Ok(WrappedRootSecret {
            backend: KeyBackendKind::Local,
            key_ref: self.key_ref.clone(),
            ciphertext: format!("v{version}.{token}"),
        })
    }

    fn root_unwrap(
        &self,
        aad: &[u8],
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        if wrapped.backend != KeyBackendKind::Local || wrapped.key_ref != self.key_ref {
            return Err(foreign_key());
        }
        let (version, token) = parse_envelope(&wrapped.ciphertext)?;
        if let Some(res) = self.open_with(version, aad, token) {
            return res.map(SecretBytes::new);
        }
        self.reload()?;
        match self.open_with(version, aad, token) {
            Some(res) => res.map(SecretBytes::new),
            None => Err(KeyError::denied(
                format!("Local root key version {version} no longer exists."),
                "Restore the root key file that still holds this version.",
            )),
        }
    }

    fn rotate_root(&self) -> Result<u32, KeyError> {
        let LocalRootSource::File(path) = &self.source else {
            return Err(KeyError::invalid(
                "A root key held in a systemd credential is read-only.",
                "Rotate by re-encrypting the credential with systemd-creds, then restart.",
            ));
        };
        let mut keys = self.keys.write().map_err(|_| poisoned())?;
        if u32::try_from(keys.len()).unwrap_or(u32::MAX) >= self.max_versions {
            return Err(KeyError::invalid(
                format!("The root key already has {} versions.", keys.len()),
                "Raise server.keys.max_root_key_versions, or rewrap and retire old versions.",
            ));
        }
        let current = keys.last_key_value().map_or(0, |(v, _)| *v);
        let next = current.checked_add(1).ok_or_else(empty_key_file)?;
        let mut updated = keys.clone();
        updated.insert(next, generate_key()?);
        write_keys(path, &updated, true)?;
        *keys = updated;
        Ok(next)
    }
}

fn load_or_create(path: &Path) -> Result<RootKeys, KeyError> {
    if let Some(keys) = read_keys(path)? {
        return Ok(keys);
    }
    let mut keys = RootKeys::new();
    keys.insert(1, generate_key()?);
    if write_keys(path, &keys, false)? {
        return Ok(keys);
    }
    read_keys(path)?.ok_or_else(empty_key_file)
}

fn read_keys(path: &Path) -> Result<Option<RootKeys>, KeyError> {
    let Some(raw) = read_verified_key_bytes(path, MAX_KEY_FILE_BYTES, KeyFileScope::User)
        .map_err(|e| file_error(path, &e.to_string()))?
    else {
        return Ok(None);
    };
    let file: KeyFile = serde_json::from_slice(&raw)
        .map_err(|e| file_error(path, &format!("not a root key file: {e}")))?;
    if file.format != FILE_FORMAT {
        return Err(file_error(
            path,
            &format!("unsupported format `{}`", file.format),
        ));
    }
    let mut keys = RootKeys::new();
    for entry in file.versions {
        let bytes = Zeroizing::new(
            B64.decode(entry.key.as_bytes())
                .map_err(|_| file_error(path, "key is not base64url"))?,
        );
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        if bytes.len() != KEY_LEN {
            return Err(file_error(path, "key is not 32 bytes"));
        }
        key.copy_from_slice(&bytes);
        if entry.version == 0 || keys.insert(entry.version, key).is_some() {
            return Err(file_error(path, "duplicate or zero key version"));
        }
    }
    if keys.is_empty() {
        return Err(empty_key_file());
    }
    Ok(Some(keys))
}

/// Returns `false` when `overwrite` is off and another process created the file first.
fn write_keys(path: &Path, keys: &RootKeys, overwrite: bool) -> Result<bool, KeyError> {
    let versions = keys
        .iter()
        .map(|(version, key)| KeyFileVersion {
            version: *version,
            key: B64.encode(key.as_slice()),
        })
        .collect();
    let doc = Zeroizing::new(
        serde_json::to_vec(&KeyFile {
            format: FILE_FORMAT.into(),
            versions,
        })
        .map_err(|e| file_error(path, &e.to_string()))?,
    );
    if overwrite {
        write_private_key_bytes(path, &doc, KeyFileScope::User, true)
            .map_err(|e| file_error(path, &e.to_string()))?;
        return Ok(true);
    }
    write_private_key_bytes_no_clobber(path, &doc, KeyFileScope::User)
        .map_err(|e| file_error(path, &e.to_string()))
}

fn generate_key() -> Result<RootKey, KeyError> {
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    fill_random(bytes.as_mut_slice()).map_err(|e| {
        KeyError::unavailable(
            format!("No entropy for a root key: {e}"),
            "Retry the operation.",
        )
    })?;
    Ok(bytes)
}

/// Identity of the root key: a digest of its first version, so a moved or restored file
/// keeps its identity and a different file is recognised as foreign.
fn derive_key_ref(keys: &RootKeys) -> Result<String, KeyError> {
    let (_, first) = keys.first_key_value().ok_or_else(empty_key_file)?;
    let digest = domain_sha256_hex(KEY_REF_DOMAIN, first.as_slice());
    let short = digest.get(..KEY_REF_HEX_LEN).unwrap_or(&digest);
    Ok(format!("local:{short}"))
}

fn parse_envelope(ciphertext: &str) -> Result<(u32, &str), KeyError> {
    let malformed = || {
        KeyError::integrity(
            "Wrapped key envelope is malformed.",
            "Check that the record was not altered.",
        )
    };
    let rest = ciphertext.strip_prefix('v').ok_or_else(malformed)?;
    let (version, token) = rest.split_once('.').ok_or_else(malformed)?;
    let version: u32 = version.parse().map_err(|_| malformed())?;
    Ok((version, token))
}

fn file_error(path: &Path, detail: &str) -> KeyError {
    KeyError::invalid(
        format!("Root key file {} is unusable: {detail}", path.display()),
        "Restore the root key file from backup or fix its owner-only permissions.",
    )
}

fn empty_key_file() -> KeyError {
    KeyError::invalid(
        "Root key file holds no key versions.",
        "Restore the root key file from backup.",
    )
}

fn poisoned() -> KeyError {
    KeyError::unavailable("Root key state lock was poisoned.", "Restart the server.")
}
