// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The root key inside the HSM. Each root key version is a token AES-256 key labelled with
//! the configured key label, its version in `CKA_ID` as four big-endian bytes, created
//! sensitive and never extractable. Wraps use AES-GCM inside the HSM, with a 96-bit IV from
//! the HSM's generator and the caller's binding as associated data.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::{AuthPin, Ulong};
use zeroize::Zeroizing;

use grdr_keys::pkcs11_wire::wrap_aad;
use grdr_keys::{root_envelope, split_root_envelope};
use grdr_ports::{KeyError, KeyFailure};

use crate::rv::{hsm_error, is_ambiguous};

const KEY_BYTES: usize = 32;
const IV_BYTES: usize = 12;
const TAG_BITS: usize = 128;
/// Attributes `check_key` reads.
const CHECKED_ATTRIBUTES: &[AttributeType] = &[
    AttributeType::KeyType,
    AttributeType::ValueLen,
    AttributeType::Sensitive,
    AttributeType::Extractable,
    AttributeType::Encrypt,
    AttributeType::Decrypt,
];
const PROBE_SECRET: &[u8] = b"grdr.keys.pkcs11.probe.v1";
const PROBE_AAD: &[u8] = b"grdr.keys.pkcs11.probe.v1\0a";
const PROBE_OTHER_AAD: &[u8] = b"grdr.keys.pkcs11.probe.v1\0b";

/// How to reach the token and which key on it is the root.
pub struct HsmSettings {
    pub module: PathBuf,
    pub token_label: String,
    pub pin: AuthPin,
    pub key_label: String,
    pub max_versions: u32,
}

pub struct HsmRoot {
    ctx: Pkcs11,
    slot: Slot,
    pin: AuthPin,
    key_label: String,
    key_ref: String,
    max_versions: u32,
    /// One logged-in session, reopened after the device or session is lost.
    session: Mutex<Option<Session>>,
    rotation: Mutex<()>,
}

impl HsmRoot {
    /// Loads the module, finds the token, logs in and checks the root key, creating version 1
    /// when the token holds none. A probe proves the token enforces associated data.
    pub fn open(settings: HsmSettings) -> Result<Self, KeyError> {
        let ctx = Pkcs11::new(&settings.module).map_err(|e| hsm_error("load", e))?;
        ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(|e| hsm_error("initialise", e))?;
        let slot = find_slot(&ctx, &settings.token_label)?;
        let root = Self {
            key_ref: key_ref(&settings.token_label, &settings.key_label),
            ctx,
            slot,
            pin: settings.pin,
            key_label: settings.key_label,
            max_versions: settings.max_versions,
            session: Mutex::new(None),
            rotation: Mutex::new(()),
        };
        root.with_session(|s| {
            let versions = root.versions(s)?;
            if versions.is_empty() {
                root.create_unique_version(s, 1)?;
            }
            for handle in versions.values() {
                check_key(s, *handle)?;
            }
            Ok(())
        })?;
        root.probe()?;
        Ok(root)
    }

    pub fn key_ref(&self) -> &str {
        &self.key_ref
    }

    pub fn wrap(&self, aad: &[u8], secret: &[u8]) -> Result<String, KeyError> {
        self.with_session(|s| {
            let (version, handle) = self
                .versions(s)?
                .pop_last()
                .ok_or_else(|| missing_version(1))?;
            check_key(s, handle)?;
            let sealed = seal(s, handle, &wrap_aad(aad), secret)?;
            Ok(root_envelope(version, &B64.encode(&sealed)))
        })
    }

    pub fn unwrap(&self, aad: &[u8], ciphertext: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let (version, token) = split_root_envelope(ciphertext)?;
        let sealed = B64.decode(token.as_bytes()).map_err(|_| malformed())?;
        let bound = wrap_aad(aad);
        self.with_session(|s| {
            let handle = self.version(s, version)?;
            match open(s, handle, &bound, &sealed)? {
                Ok(secret) => Ok(secret),
                Err(e) if is_ambiguous(&e) && round_trips(s, handle) => Err(KeyError::integrity(
                    "Wrapped key did not authenticate under the HSM root key.",
                    "Check that the record belongs to this organisation and was not altered.",
                )),
                Err(e) => Err(hsm_error("decrypt", e)),
            }
        })
    }

    /// Adds the next version; earlier versions keep unwrapping.
    pub fn rotate(&self) -> Result<u32, KeyError> {
        let _one_rotation = self.rotation.lock().map_err(|_| poisoned())?;
        self.with_session(|s| {
            let versions = self.versions(s)?;
            if u32::try_from(versions.len()).unwrap_or(u32::MAX) >= self.max_versions {
                return Err(KeyError::invalid(
                    format!("The HSM root key already has {} versions.", versions.len()),
                    "Raise server.keys.max_root_key_versions, or rewrap and retire old versions.",
                ));
            }
            let current = versions.last_key_value().map_or(0, |(v, _)| *v);
            let next = current.checked_add(1).ok_or_else(|| missing_version(0))?;
            self.create_unique_version(s, next)?;
            Ok(next)
        })
    }

    fn probe(&self) -> Result<(), KeyError> {
        let wrapped = self.wrap(PROBE_AAD, PROBE_SECRET)?;
        if self.unwrap(PROBE_AAD, &wrapped)?.as_slice() != PROBE_SECRET {
            return Err(unsafe_token("did not return the probe it encrypted"));
        }
        match self.unwrap(PROBE_OTHER_AAD, &wrapped) {
            Err(e) if e.failure == KeyFailure::Integrity => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(unsafe_token("ignores associated data")),
        }
    }

    /// Runs `op` on the logged-in session, opening one first if needed. A failure that means
    /// the session or device is gone drops the session so the next call starts afresh.
    fn with_session<T>(
        &self,
        op: impl FnOnce(&Session) -> Result<T, KeyError>,
    ) -> Result<T, KeyError> {
        let mut guard = self.session.lock().map_err(|_| poisoned())?;
        let session = match guard.take() {
            Some(session) => session,
            None => self.login()?,
        };
        let result = op(&session);
        if !matches!(&result, Err(e) if e.failure == KeyFailure::Unavailable) {
            *guard = Some(session);
        }
        result
    }

    fn login(&self) -> Result<Session, KeyError> {
        let session = self
            .ctx
            .open_rw_session(self.slot)
            .map_err(|e| hsm_error("open a session", e))?;
        match session.login(UserType::User, Some(&self.pin)) {
            Ok(()) | Err(Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => Ok(session),
            Err(e) => Err(hsm_error("log in", e)),
        }
    }

    fn template(&self, version: Option<u32>) -> Vec<Attribute> {
        let mut template = vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::Token(true),
            Attribute::Label(self.key_label.as_bytes().to_vec()),
        ];
        if let Some(v) = version {
            template.push(Attribute::Id(v.to_be_bytes().to_vec()));
        }
        template
    }

    fn find(&self, s: &Session, version: Option<u32>) -> Result<Vec<ObjectHandle>, KeyError> {
        s.find_objects(&self.template(version))
            .map_err(|e| hsm_error("search for the root key", e))
    }

    fn versions(&self, s: &Session) -> Result<BTreeMap<u32, ObjectHandle>, KeyError> {
        let handles = self.find(s, None)?;
        if u32::try_from(handles.len()).unwrap_or(u32::MAX) > self.max_versions {
            return Err(KeyError::invalid(
                format!(
                    "The token holds {} keys labelled `{}`, more than server.keys.max_root_key_versions.",
                    handles.len(),
                    self.key_label
                ),
                "Remove keys that are not root key versions, or raise the limit.",
            ));
        }
        let mut versions = BTreeMap::new();
        for handle in handles {
            let attrs = s
                .get_attributes(handle, &[AttributeType::Id])
                .map_err(|e| hsm_error("read a key ID", e))?;
            let version = attrs
                .iter()
                .find_map(|a| match a {
                    Attribute::Id(id) => <[u8; 4]>::try_from(id.as_slice()).ok(),
                    _ => None,
                })
                .map(u32::from_be_bytes)
                .filter(|v| *v > 0)
                .ok_or_else(|| {
                    unsafe_token(&format!(
                        "holds a key labelled `{}` whose CKA_ID is not a version number",
                        self.key_label
                    ))
                })?;
            if versions.insert(version, handle).is_some() {
                return Err(unsafe_token(&format!(
                    "holds two keys for root key version {version}"
                )));
            }
        }
        Ok(versions)
    }

    fn version(&self, s: &Session, version: u32) -> Result<ObjectHandle, KeyError> {
        match self.find(s, Some(version))?.as_slice() {
            [handle] => Ok(*handle),
            [] => Err(missing_version(version)),
            _ => Err(unsafe_token(&format!(
                "holds two keys for root key version {version}"
            ))),
        }
    }

    /// Creates `version`. When another helper on the token created it at the same moment, this
    /// one's key is destroyed unused and the caller is asked to retry.
    fn create_unique_version(&self, s: &Session, version: u32) -> Result<(), KeyError> {
        let created = self.create_version(s, version)?;
        if self.find(s, Some(version))?.len() <= 1 {
            return Ok(());
        }
        s.destroy_object(created)
            .map_err(|e| hsm_error("remove a duplicate key version", e))?;
        Err(KeyError::unavailable(
            format!("Another helper created root key version {version} at the same time."),
            "Retry; the helper uses the version the other one created.",
        ))
    }

    fn create_version(&self, s: &Session, version: u32) -> Result<ObjectHandle, KeyError> {
        let len = Ulong::try_from(KEY_BYTES).map_err(|e| hsm_error("size a key", e))?;
        let mut template = self.template(Some(version));
        template.extend([
            Attribute::KeyType(KeyType::AES),
            Attribute::ValueLen(len),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Encrypt(true),
            Attribute::Decrypt(true),
            Attribute::Wrap(false),
            Attribute::Unwrap(false),
            Attribute::Sign(false),
            Attribute::Verify(false),
            Attribute::Derive(false),
        ]);
        s.generate_key(&Mechanism::AesKeyGen, &template)
            .map_err(|e| hsm_error("create a root key version", e))
    }
}

/// The token's identity as an RFC 7512 PKCS#11 URI.
fn key_ref(token_label: &str, key_label: &str) -> String {
    format!(
        "pkcs11:token={};object={}",
        pct_encode(token_label),
        pct_encode(key_label)
    )
}

fn pct_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn find_slot(ctx: &Pkcs11, token_label: &str) -> Result<Slot, KeyError> {
    let slots = ctx
        .get_slots_with_token()
        .map_err(|e| hsm_error("list slots", e))?;
    let mut found = Vec::new();
    for slot in slots {
        let info = ctx
            .get_token_info(slot)
            .map_err(|e| hsm_error("read token information", e))?;
        if info.label().trim_end() == token_label {
            found.push(slot);
        }
    }
    match found.as_slice() {
        [slot] => Ok(*slot),
        [] => Err(KeyError::invalid(
            format!("No HSM token is labelled `{token_label}`."),
            "Check --token-label against the token's label in the HSM.",
        )),
        _ => Err(KeyError::invalid(
            format!("More than one HSM token is labelled `{token_label}`."),
            "Give the root key's token a unique label.",
        )),
    }
}

/// The key must be an AES-256 key that can encrypt and decrypt and can never leave the HSM.
fn check_key(s: &Session, handle: ObjectHandle) -> Result<(), KeyError> {
    let attrs = s
        .get_attributes(handle, CHECKED_ATTRIBUTES)
        .map_err(|e| hsm_error("read root key attributes", e))?;
    let satisfied = attrs
        .iter()
        .filter(|attr| match attr {
            Attribute::KeyType(t) => *t == KeyType::AES,
            Attribute::ValueLen(len) => usize::from(*len) == KEY_BYTES,
            Attribute::Sensitive(v) | Attribute::Encrypt(v) | Attribute::Decrypt(v) => *v,
            Attribute::Extractable(v) => !*v,
            _ => false,
        })
        .count();
    if satisfied == CHECKED_ATTRIBUTES.len() {
        Ok(())
    } else {
        Err(unsafe_token(
            "holds a root key version that is not a sensitive, non-extractable AES-256 key \
             allowed to encrypt and decrypt",
        ))
    }
}

/// Encrypts under `handle` with a fresh IV from the HSM; returns IV then ciphertext and tag.
fn seal(s: &Session, handle: ObjectHandle, aad: &[u8], secret: &[u8]) -> Result<Vec<u8>, KeyError> {
    let mut iv = [0u8; IV_BYTES];
    s.generate_random_slice(&mut iv)
        .map_err(|e| hsm_error("generate an IV", e))?;
    let mut sealed = iv.to_vec();
    let params = gcm(&mut iv, aad)?;
    let ciphertext = s
        .encrypt(&Mechanism::AesGcm(params), handle, secret)
        .map_err(|e| hsm_error("encrypt", e))?;
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

/// Decrypts IV, ciphertext and tag. The outer error is a malformed envelope; the inner one is
/// the HSM's answer, left raw so the caller can tell a bad tag from a failing device.
fn open(
    s: &Session,
    handle: ObjectHandle,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Result<Zeroizing<Vec<u8>>, Error>, KeyError> {
    let (iv, body) = sealed.split_at_checked(IV_BYTES).ok_or_else(malformed)?;
    let mut iv: [u8; IV_BYTES] = iv.try_into().map_err(|_| malformed())?;
    let params = gcm(&mut iv, aad)?;
    Ok(s.decrypt(&Mechanism::AesGcm(params), handle, body)
        .map(Zeroizing::new))
}

/// Whether the key still encrypts and decrypts a probe. Tokens that report a failed tag check
/// as a general error are told apart from a failing device this way.
fn round_trips(s: &Session, handle: ObjectHandle) -> bool {
    seal(s, handle, PROBE_AAD, PROBE_SECRET)
        .and_then(|sealed| open(s, handle, PROBE_AAD, &sealed))
        .is_ok_and(|opened| opened.is_ok_and(|secret| secret.as_slice() == PROBE_SECRET))
}

fn gcm<'a>(iv: &'a mut [u8; IV_BYTES], aad: &'a [u8]) -> Result<GcmParams<'a>, KeyError> {
    let tag_bits = Ulong::try_from(TAG_BITS).map_err(|e| hsm_error("size the tag", e))?;
    GcmParams::new(iv, aad, tag_bits).map_err(|e| hsm_error("prepare AES-GCM", e))
}

fn malformed() -> KeyError {
    KeyError::integrity(
        "Wrapped key envelope is malformed.",
        "Check that the record was not altered.",
    )
}

fn missing_version(version: u32) -> KeyError {
    KeyError::invalid(
        format!("HSM root key version {version} does not exist."),
        "Restore the HSM key that holds this version, or point the helper at its token.",
    )
}

fn unsafe_token(detail: &str) -> KeyError {
    KeyError::invalid(
        format!("The HSM token {detail}."),
        "Use a token whose root key versions are sensitive, non-extractable AES-256 keys \
         with AES-GCM support.",
    )
}

fn poisoned() -> KeyError {
    KeyError::unavailable(
        "The PKCS#11 helper's session lock was poisoned.",
        "Restart the grdr-keys-pkcs11 helper.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_refs_are_pkcs11_uris() {
        assert_eq!(
            key_ref("Root Token", "grdr-root"),
            "pkcs11:token=Root%20Token;object=grdr-root"
        );
        assert_ne!(key_ref("a;object=b", "c"), key_ref("a", "b;object=c"));
    }
}
