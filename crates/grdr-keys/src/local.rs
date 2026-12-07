// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `local` root key back end: versioned AES-256 root keys in an owner-only key file, or a
//! read-only systemd credential (TPM-sealed with `systemd-creds encrypt --with-key=tpm2`).
//! Several processes may share one key file: rotation holds an exclusive lock on a sibling
//! `.lock` file and re-reads the file under it, so no rotation overwrites another.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use grdr_crypto::{
    KeyFileScope, PrivateFileCreate, check_private_file_path, domain_sha256_hex,
    open_private_rw_file, read_verified_key_bytes, write_private_key_bytes,
    write_private_key_bytes_no_clobber,
};
use grdr_ports::{KeyBackendKind, KeyError, KeyPort, RootBinding, SecretBytes, WrappedRootSecret};

use crate::cipher::{AesKey, KEY_LEN, bound_aad};
use crate::foreign_key;

const FILE_FORMAT: &str = "grdr.keys.local.v1";
const WRAP_DOMAIN: &[u8] = b"grdr.keys.local.root.v1";
const KEY_REF_DOMAIN: &str = "grdr.keys.local.ref.v1";
const KEY_REF_HEX_LEN: usize = 24;
const LOCK_SUFFIX: &str = "lock";
/// Upper bounds of the JSON layout: the document frame, and one version entry
/// (`{"version":4294967295,"key":"<43 base64url chars>"},` is 75 bytes).
const FILE_FRAME_BYTES: usize = 128;
const VERSION_ENTRY_BYTES: usize = 80;

type RootKeys = BTreeMap<u32, AesKey>;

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
    max_file_bytes: usize,
    keys: RwLock<RootKeys>,
    /// Modification time and length of the file as last read, so unknown versions only
    /// trigger a re-read once the file has actually changed.
    seen: Mutex<Option<FileStamp>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    modified: SystemTime,
    len: u64,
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

#[derive(Clone, Copy)]
enum LockAccess {
    Exclusive,
    Shared,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LockCreate {
    CreateIfMissing,
    ExistingOnly,
}

#[derive(Clone, Copy)]
enum OpenMode {
    CreateIfMissing,
    ExistingOnly,
}

impl LocalRootKeys {
    pub fn open(source: LocalRootSource, max_versions: u32) -> Result<Self, KeyError> {
        Self::open_with_mode(source, max_versions, OpenMode::CreateIfMissing)
    }

    /// Opens an existing local root key without creating missing files or directories.
    pub fn open_existing(source: LocalRootSource, max_versions: u32) -> Result<Self, KeyError> {
        Self::open_with_mode(source, max_versions, OpenMode::ExistingOnly)
    }

    fn open_with_mode(
        source: LocalRootSource,
        max_versions: u32,
        mode: OpenMode,
    ) -> Result<Self, KeyError> {
        let max_file_bytes = max_root_key_file_bytes(max_versions);
        let (keys, stamp) = match &source {
            LocalRootSource::File(path) => match mode {
                OpenMode::CreateIfMissing => load_or_create_stamped(path, max_file_bytes)?,
                OpenMode::ExistingOnly => load_existing_stamped(path, max_file_bytes)?,
            },
            LocalRootSource::Credential(path) => {
                let stamp = file_stamp(path);
                let keys = read_keys(path, max_file_bytes)?.ok_or_else(|| {
                    KeyError::invalid(
                        format!("Root key credential {} is missing.", path.display()),
                        "Provide the credential with LoadCredentialEncrypted= in the server unit.",
                    )
                })?;
                (keys, stamp)
            }
        };
        let key_ref = derive_key_ref(&keys)?;
        Ok(Self {
            source,
            key_ref,
            max_versions,
            max_file_bytes,
            keys: RwLock::new(keys),
            seen: Mutex::new(stamp),
        })
    }

    fn path(&self) -> &Path {
        match &self.source {
            LocalRootSource::File(p) | LocalRootSource::Credential(p) => p,
        }
    }

    /// Picks up versions another process added. Returns `false` without reading when the
    /// file is unchanged since the last read.
    fn reload_if_changed(&self) -> Result<bool, KeyError> {
        let _lock = match &self.source {
            LocalRootSource::File(path) => Some(open_and_lock_required(path, LockAccess::Shared)?),
            LocalRootSource::Credential(_) => None,
        };
        let mut seen = self.seen.lock().map_err(|_| poisoned())?;
        let pre_stamp = file_stamp(self.path());
        if pre_stamp.is_some() && *seen == pre_stamp {
            return Ok(false);
        }
        let fresh = read_keys(self.path(), self.max_file_bytes)?.ok_or_else(|| {
            KeyError::invalid(
                format!("Root key file {} disappeared.", self.path().display()),
                "Restore the root key file from backup.",
            )
        })?;
        if derive_key_ref(&fresh)? != self.key_ref {
            return Err(KeyError::invalid(
                "Root key file now holds a different root key.",
                "Restore the original root key file from backup.",
            ));
        }
        *self.keys.write().map_err(|_| poisoned())? = fresh;
        *seen = pre_stamp;
        Ok(true)
    }

    fn open_with(
        &self,
        version: u32,
        binding: &RootBinding<'_>,
        token: &str,
    ) -> Option<Result<Zeroizing<Vec<u8>>, KeyError>> {
        let keys = match self.keys.read() {
            Ok(k) => k,
            Err(_) => return Some(Err(poisoned())),
        };
        let key = keys.get(&version)?;
        Some(key.open(&wrap_aad(binding), token).map_err(|_| {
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

    fn root_wrap(
        &self,
        binding: &RootBinding<'_>,
        secret: &[u8],
    ) -> Result<WrappedRootSecret, KeyError> {
        let _ = self.reload_if_changed()?;
        let keys = self.keys.read().map_err(|_| poisoned())?;
        let (version, key) = keys.last_key_value().ok_or_else(empty_key_file)?;
        let token = key.seal(&wrap_aad(binding), secret).map_err(|_| {
            KeyError::unavailable("Local root wrap failed.", "Retry the operation.")
        })?;
        Ok(WrappedRootSecret {
            backend: KeyBackendKind::Local,
            key_ref: self.key_ref.clone(),
            ciphertext: format!("v{version}.{token}"),
        })
    }

    fn root_unwrap(
        &self,
        binding: &RootBinding<'_>,
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        if wrapped.backend != KeyBackendKind::Local || wrapped.key_ref != self.key_ref {
            return Err(foreign_key());
        }
        let (version, token) = parse_envelope(&wrapped.ciphertext)?;
        if let Some(res) = self.open_with(version, binding, token) {
            return res.map(|s| SecretBytes::new(s.to_vec()));
        }
        if self.reload_if_changed()?
            && let Some(res) = self.open_with(version, binding, token)
        {
            return res.map(|s| SecretBytes::new(s.to_vec()));
        }
        Err(KeyError::invalid(
            format!("Local root key version {version} does not exist."),
            "Restore the root key file that still holds this version.",
        ))
    }

    fn rotate_root(&self) -> Result<u32, KeyError> {
        let LocalRootSource::File(path) = &self.source else {
            return Err(KeyError::invalid(
                "A root key held in a systemd credential is read-only.",
                "Rotate by re-encrypting the credential with systemd-creds, then restart.",
            ));
        };
        let _lock = open_and_lock_required(path, LockAccess::Exclusive)?;
        let mut disk = read_keys(path, self.max_file_bytes)?.ok_or_else(|| {
            KeyError::invalid(
                format!("Root key file {} disappeared.", path.display()),
                "Restore the root key file from backup.",
            )
        })?;
        if derive_key_ref(&disk)? != self.key_ref {
            return Err(KeyError::invalid(
                "Root key file now holds a different root key.",
                "Restore the original root key file from backup.",
            ));
        }
        if u32::try_from(disk.len()).unwrap_or(u32::MAX) >= self.max_versions {
            return Err(KeyError::invalid(
                format!("The root key already has {} versions.", disk.len()),
                "Raise server.keys.max_root_key_versions, or rewrap and retire old versions.",
            ));
        }
        let current = disk.last_key_value().map_or(0, |(v, _)| *v);
        let next = current.checked_add(1).ok_or_else(empty_key_file)?;
        disk.insert(next, generate_key()?);
        write_keys(path, &disk, true, self.max_file_bytes)?;
        let mut seen = self.seen.lock().map_err(|_| poisoned())?;
        *self.keys.write().map_err(|_| poisoned())? = disk;
        *seen = file_stamp(path);
        Ok(next)
    }
}

/// Largest key file `max_versions` versions can produce; reads and writes share it.
#[must_use]
pub fn max_root_key_file_bytes(max_versions: u32) -> usize {
    usize::try_from(max_versions)
        .unwrap_or(usize::MAX)
        .saturating_mul(VERSION_ENTRY_BYTES)
        .saturating_add(FILE_FRAME_BYTES)
}

fn wrap_aad(binding: &RootBinding<'_>) -> Vec<u8> {
    bound_aad(&[WRAP_DOMAIN, &binding.aad()])
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !is_regular_non_link(&meta) {
        return None;
    }
    Some(FileStamp {
        modified: meta.modified().ok()?,
        len: meta.len(),
    })
}

fn lock_file_path(path: &Path) -> PathBuf {
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".");
    lock_path.push(LOCK_SUFFIX);
    PathBuf::from(lock_path)
}

fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn is_regular_non_link(meta: &std::fs::Metadata) -> bool {
    !meta.file_type().is_symlink() && !is_reparse_point(meta) && meta.is_file()
}

fn check_optional_regular_file(path: &Path, kind: &str) -> Result<bool, KeyError> {
    check_private_file_path(path).map_err(|e| file_error(path, &e.to_string()))?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if is_regular_non_link(&meta) => Ok(true),
        Ok(_) => Err(file_error(
            path,
            &format!("{kind} is a symlink or not a regular file"),
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(file_error(path, &err.to_string())),
    }
}

fn open_and_lock_required(path: &Path, access: LockAccess) -> Result<File, KeyError> {
    open_and_lock(path, access, LockCreate::CreateIfMissing)?.ok_or_else(|| {
        let lock_path = lock_file_path(path);
        file_error(&lock_path, "lock file handle unavailable")
    })
}

/// Advisory lock on `<key file>.lock`, released when the handle drops.
fn open_and_lock(
    path: &Path,
    access: LockAccess,
    create: LockCreate,
) -> Result<Option<File>, KeyError> {
    check_private_file_path(path).map_err(|e| file_error(path, &e.to_string()))?;
    let lock_path = lock_file_path(path);
    let mode = match create {
        LockCreate::CreateIfMissing => PrivateFileCreate::CreateIfMissing,
        LockCreate::ExistingOnly => PrivateFileCreate::ExistingOnly,
    };
    let Some(file) = open_private_rw_file(&lock_path, KeyFileScope::User, mode)
        .map_err(|e| file_error(&lock_path, &e.to_string()))?
    else {
        return Ok(None);
    };
    match access {
        LockAccess::Exclusive => file.lock(),
        LockAccess::Shared => file.lock_shared(),
    }
    .map_err(|e| file_error(&lock_path, &format!("cannot lock: {e}")))?;
    Ok(Some(file))
}

fn missing_root_key_error(path: &Path) -> KeyError {
    KeyError::invalid(
        format!("Root key file {} does not exist.", path.display()),
        "Create the deployment keys first or pass --keys-config for the configured back end.",
    )
}

fn load_existing_stamped(
    path: &Path,
    max_bytes: usize,
) -> Result<(RootKeys, Option<FileStamp>), KeyError> {
    let _lock = match open_and_lock(path, LockAccess::Shared, LockCreate::ExistingOnly)? {
        Some(lock) => lock,
        None => {
            if !check_optional_regular_file(path, "key file")? {
                return Err(missing_root_key_error(path));
            }
            open_and_lock_required(path, LockAccess::Shared)?
        }
    };
    let stamp = file_stamp(path);
    let keys = read_keys(path, max_bytes)?.ok_or_else(|| missing_root_key_error(path))?;
    Ok((keys, stamp))
}

fn load_or_create_stamped(
    path: &Path,
    max_bytes: usize,
) -> Result<(RootKeys, Option<FileStamp>), KeyError> {
    let _ = check_optional_regular_file(path, "key file")?;
    let _lock = open_and_lock_required(path, LockAccess::Shared)?;
    let pre_stamp = file_stamp(path);
    if let Some(keys) = read_keys(path, max_bytes)? {
        return Ok((keys, pre_stamp));
    }
    let mut keys = RootKeys::new();
    keys.insert(1, generate_key()?);
    let _ = write_keys(path, &keys, false, max_bytes)?;
    let stamp = file_stamp(path);
    let keys = read_keys(path, max_bytes)?.ok_or_else(empty_key_file)?;
    Ok((keys, stamp))
}

fn read_keys(path: &Path, max_bytes: usize) -> Result<Option<RootKeys>, KeyError> {
    let Some(raw) = read_verified_key_bytes(path, max_bytes, KeyFileScope::User)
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
        let key: &[u8; KEY_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| file_error(path, "key is not 32 bytes"))?;
        if entry.version == 0
            || keys
                .insert(entry.version, AesKey::from_bytes(key))
                .is_some()
        {
            return Err(file_error(path, "duplicate or zero key version"));
        }
    }
    if keys.is_empty() {
        return Err(empty_key_file());
    }
    Ok(Some(keys))
}

/// Returns `false` when `overwrite` is off and another process created the file first.
/// Refuses a document larger than `read_keys` accepts, so a written file always reopens.
fn write_keys(
    path: &Path,
    keys: &RootKeys,
    overwrite: bool,
    max_bytes: usize,
) -> Result<bool, KeyError> {
    let versions = keys
        .iter()
        .map(|(version, key)| KeyFileVersion {
            version: *version,
            key: B64.encode(key.expose()),
        })
        .collect();
    let doc = Zeroizing::new(
        serde_json::to_vec(&KeyFile {
            format: FILE_FORMAT.into(),
            versions,
        })
        .map_err(|e| file_error(path, &e.to_string()))?,
    );
    if doc.len() > max_bytes {
        return Err(KeyError::invalid(
            format!("Root key file would exceed {max_bytes} bytes."),
            "Raise server.keys.max_root_key_versions, or rewrap and retire old versions.",
        ));
    }
    if overwrite {
        write_private_key_bytes(path, &doc, KeyFileScope::User, true)
            .map_err(|e| file_error(path, &e.to_string()))?;
        return Ok(true);
    }
    write_private_key_bytes_no_clobber(path, &doc, KeyFileScope::User)
        .map_err(|e| file_error(path, &e.to_string()))
}

fn generate_key() -> Result<AesKey, KeyError> {
    AesKey::generate()
        .map_err(|_| KeyError::unavailable("No entropy for a root key.", "Retry the operation."))
}

/// Identity of the root key: a digest of its first version, so a moved or restored file
/// keeps its identity and a different file is recognised as foreign.
fn derive_key_ref(keys: &RootKeys) -> Result<String, KeyError> {
    let (_, first) = keys.first_key_value().ok_or_else(empty_key_file)?;
    let digest = domain_sha256_hex(KEY_REF_DOMAIN, first.expose());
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

#[cfg(test)]
#[path = "local_tests.rs"]
mod tests;
