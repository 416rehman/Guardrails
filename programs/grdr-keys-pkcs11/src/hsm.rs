// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The root key inside the HSM. Wraps use AES-GCM inside the HSM, with a 96-bit IV from the
//! HSM's generator and the caller's binding as associated data; the envelope names the exact
//! key version and ID that sealed it. The helper holds one connection to the token (module,
//! slot, logged-in session and the table of root keys). Any failure that means the module,
//! token, session or a handle is gone drops the whole connection, finalising the module, so
//! the next call loads it, finds the token and logs in again.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use zeroize::Zeroizing;

use grdr_keys::pkcs11_wire::{is_valid_key_ref, wrap_aad};
use grdr_keys::{malformed_envelope_error, root_envelope, split_root_envelope};
use grdr_ports::{KeyError, KeyFailure};

use crate::gcm::{IV_BYTES, open, round_trips, seal, split_iv_and_body};
use crate::pin::PinFile;
use crate::rv::{hsm_error, is_ambiguous, is_pin_refused};
use crate::table::{KeyId, KeyTable, NONCE_BYTES, create_version, unsafe_token};

const PROBE_SECRET: &[u8] = b"grdr.keys.pkcs11.probe.v1";
const PROBE_AAD: &[u8] = b"grdr.keys.pkcs11.probe.v1\0a";
const PROBE_OTHER_AAD: &[u8] = b"grdr.keys.pkcs11.probe.v1\0b";

/// How to reach the token and which keys on it are the root.
pub struct HsmSettings {
    pub module: PathBuf,
    pub token_label: String,
    pub pin_file: PathBuf,
    pub key_label: String,
    pub max_versions: u32,
    pub max_pin_bytes: usize,
}

pub struct HsmRoot {
    module: PathBuf,
    token_label: String,
    key_label: String,
    max_versions: u32,
    key_ref: String,
    state: Mutex<State>,
}

struct State {
    link: Option<Link>,
    pin: PinFile,
}

/// A loaded module with a logged-in session on the root key's token.
struct Link {
    session: Session,
    ctx: Pkcs11,
    /// The root keys as this session last read them; dropped after a rotation.
    table: Option<KeyTable>,
}

impl HsmRoot {
    /// Creates root key version 1 on a token that holds no root key, and returns the root
    /// key's identity. Refuses a token that already holds one.
    pub fn init(settings: HsmSettings) -> Result<String, KeyError> {
        let root = Self::new(settings);
        root.with_link(|link| {
            if !link.table(&root.key_label, root.max_versions)?.is_empty() {
                return Err(KeyError::invalid(
                    format!(
                        "The token already holds a root key labelled `{}`.",
                        root.key_label
                    ),
                    "Serve it with `grdr-keys-pkcs11 serve`; init runs once per root key.",
                ));
            }
            create_version(&link.session, &root.key_label, 1)?;
            link.table = None;
            root.identity(link)
        })
    }

    /// Logs in, checks every root key version and proves the token enforces associated data.
    /// Never creates a key: a token without the root key is refused.
    pub fn open(settings: HsmSettings) -> Result<Self, KeyError> {
        let mut root = Self::new(settings);
        let key_ref = root.with_link(|link| root.identity(link))?;
        root.key_ref = key_ref;
        root.probe()?;
        Ok(root)
    }

    pub fn key_ref(&self) -> &str {
        &self.key_ref
    }

    pub fn wrap(&self, aad: &[u8], secret: &[u8]) -> Result<String, KeyError> {
        self.with_link(|link| {
            let (id, handle) = link
                .fresh_table(&self.key_label, self.max_versions)?
                .current()
                .ok_or_else(|| missing_version(1))?;
            let sealed = seal(&link.session, handle, &wrap_aad(aad), secret)?;
            let mut body = Vec::with_capacity(NONCE_BYTES.saturating_add(sealed.len()));
            body.extend_from_slice(&id.nonce);
            body.extend_from_slice(&sealed);
            Ok(root_envelope(id.version, &B64.encode(&body)))
        })
    }

    pub fn unwrap(&self, aad: &[u8], ciphertext: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let (version, token) = split_root_envelope(ciphertext)?;
        let body = B64
            .decode(token.as_bytes())
            .map_err(|_| malformed_envelope_error())?;
        let (id, iv, gcm_body) = parse_envelope_body(version, &body)?;
        let bound = wrap_aad(aad);
        self.with_link(|link| {
            let handle = match link.table(&self.key_label, self.max_versions)?.get(&id) {
                Some(handle) => handle,
                None => link
                    .fresh_table(&self.key_label, self.max_versions)?
                    .get(&id)
                    .ok_or_else(|| missing_version(version))?,
            };
            match open(&link.session, handle, &bound, iv, gcm_body)? {
                Ok(secret) => Ok(secret),
                Err(e)
                    if is_ambiguous(&e)
                        && round_trips(&link.session, handle, PROBE_AAD, PROBE_SECRET) =>
                {
                    Err(KeyError::integrity(
                        "Wrapped key did not authenticate under the HSM root key.",
                        "Check that the record belongs to this organisation and was not altered.",
                    ))
                }
                Err(e) => Err(hsm_error("decrypt", e)),
            }
        })
    }

    /// Adds the next version; earlier versions keep unwrapping. Two helpers rotating at once
    /// both add the same version under different IDs, and both keys stay usable.
    pub fn rotate(&self) -> Result<u32, KeyError> {
        self.with_link(|link| {
            let table = link.fresh_table(&self.key_label, self.max_versions)?;
            let versions = table.versions();
            if u32::try_from(versions).unwrap_or(u32::MAX) >= self.max_versions {
                return Err(KeyError::invalid(
                    format!("The HSM root key already has {versions} versions."),
                    "Raise server.keys.max_root_key_versions, or rewrap and retire old versions.",
                ));
            }
            let next = table
                .current()
                .map_or(0, |(id, _)| id.version)
                .checked_add(1)
                .ok_or_else(|| unsafe_token("holds a root key version that cannot be followed"))?;
            create_version(&link.session, &self.key_label, next)?;
            link.table = None;
            Ok(next)
        })
    }

    fn new(settings: HsmSettings) -> Self {
        Self {
            module: settings.module,
            token_label: settings.token_label,
            key_label: settings.key_label,
            max_versions: settings.max_versions,
            key_ref: String::new(),
            state: Mutex::new(State {
                link: None,
                pin: PinFile::new(settings.pin_file, settings.max_pin_bytes),
            }),
        }
    }

    /// The root key's lasting identity: token, key label and the ID of version 1, so a token
    /// that only shares the labels (another partition, a fresh token) names a different key.
    fn identity(&self, link: &mut Link) -> Result<String, KeyError> {
        let table = link.table(&self.key_label, self.max_versions)?;
        let first = table.first().ok_or_else(|| {
            if table.is_empty() {
                KeyError::invalid(
                    format!(
                        "The token `{}` holds no root key labelled `{}`.",
                        self.token_label, self.key_label
                    ),
                    "Check --token-label and --key-label; for a new root key, run \
                     `grdr-keys-pkcs11 init` once.",
                )
            } else {
                missing_version(1)
            }
        })?;
        let key_ref = key_ref(&self.token_label, &self.key_label, first);
        if is_valid_key_ref(&key_ref) {
            Ok(key_ref)
        } else {
            Err(KeyError::invalid(
                "The token and key labels are too long for the root key's identity.",
                "Use shorter --token-label and --key-label values.",
            ))
        }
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

    /// Runs `op` on the connection, making one first if needed. A failure that means the
    /// module, token, session or a handle is gone closes the connection.
    fn with_link<T>(
        &self,
        op: impl FnOnce(&mut Link) -> Result<T, KeyError>,
    ) -> Result<T, KeyError> {
        let mut state = self.state.lock().map_err(|_| poisoned())?;
        let mut link = match state.link.take() {
            Some(link) => link,
            None => self.connect(&mut state.pin)?,
        };
        let result = op(&mut link);
        if matches!(&result, Err(e) if e.failure == KeyFailure::Unavailable) {
            link.close();
        } else {
            state.link = Some(link);
        }
        result
    }

    /// Loads the module, finds the token and logs in with the PIN file's current PIN.
    fn connect(&self, pins: &mut PinFile) -> Result<Link, KeyError> {
        let pin = pins.read()?;
        let ctx = Pkcs11::new(&self.module).map_err(|e| hsm_error("load", e))?;
        ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(|e| hsm_error("initialise", e))?;
        let session = find_slot(&ctx, &self.token_label).and_then(|slot| {
            ctx.open_rw_session(slot)
                .map_err(|e| hsm_error("open a session", e))
        });
        let session = match session {
            Ok(session) => session,
            Err(e) => {
                let _ = ctx.finalize();
                return Err(e);
            }
        };
        match session.login(UserType::User, Some(&pin.auth())) {
            Ok(()) | Err(Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {
                pins.accept();
                Ok(Link {
                    session,
                    ctx,
                    table: None,
                })
            }
            Err(e) => {
                if is_pin_refused(&e) {
                    pins.refuse(pin);
                }
                drop(session);
                let _ = ctx.finalize();
                Err(hsm_error("log in", e))
            }
        }
    }
}

impl Link {
    /// The root keys, read once per session.
    fn table(&mut self, label: &str, max_versions: u32) -> Result<&KeyTable, KeyError> {
        let table = match self.table.take() {
            Some(table) => table,
            None => KeyTable::load(&self.session, label, max_versions)?,
        };
        Ok(self.table.insert(table))
    }

    /// The root keys, read again when another helper on the token added one.
    fn fresh_table(&mut self, label: &str, max_versions: u32) -> Result<&KeyTable, KeyError> {
        let table = match self.table.take() {
            Some(table) if table.is_current(&self.session, label)? => table,
            _ => KeyTable::load(&self.session, label, max_versions)?,
        };
        Ok(self.table.insert(table))
    }

    /// Closes the session, then finalises the module so the next connection starts clean.
    fn close(self) {
        let Self { session, ctx, .. } = self;
        drop(session);
        let _ = ctx.finalize();
    }
}

/// The root key's identity as an RFC 7512 PKCS#11 URI.
fn key_ref(token_label: &str, key_label: &str, first: KeyId) -> String {
    let mut uri = format!(
        "pkcs11:token={};object={};id=",
        pct_encode(token_label),
        pct_encode(key_label)
    );
    for b in first.to_bytes() {
        let _ = write!(uri, "%{b:02X}");
    }
    uri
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

/// The slot holding the token. A token that is missing may be restarting, so it is
/// `Unavailable`; two tokens with one label are a setup error.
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
        [] => Err(KeyError::unavailable(
            format!("No HSM token labelled `{token_label}` is present."),
            "Check --token-label against the token's label and that the HSM is reachable.",
        )),
        _ => Err(KeyError::invalid(
            format!("More than one HSM token is labelled `{token_label}`."),
            "Give the root key's token a unique label.",
        )),
    }
}

fn parse_envelope_body(
    version: u32,
    body: &[u8],
) -> Result<(KeyId, [u8; IV_BYTES], &[u8]), KeyError> {
    let (nonce, sealed) = body
        .split_at_checked(NONCE_BYTES)
        .ok_or_else(malformed_envelope_error)?;
    let id = KeyId {
        version,
        nonce: nonce.try_into().map_err(|_| malformed_envelope_error())?,
    };
    let (iv, gcm_body) = split_iv_and_body(sealed)?;
    Ok((id, iv, gcm_body))
}

fn missing_version(version: u32) -> KeyError {
    KeyError::invalid(
        format!("HSM root key version {version} does not exist."),
        "Restore the HSM key that holds this version, or point the helper at its token.",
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
    fn key_refs_are_pkcs11_uris_naming_version_1() {
        let first = KeyId {
            version: 1,
            nonce: [0xAB; NONCE_BYTES],
        };
        let uri = key_ref("Root Token", "grdr-root", first);
        assert_eq!(
            uri,
            format!(
                "pkcs11:token=Root%20Token;object=grdr-root;id=%00%00%00%01{}",
                "%AB".repeat(NONCE_BYTES)
            )
        );
        assert!(is_valid_key_ref(&uri));
        assert_ne!(
            key_ref("a;object=b", "c", first),
            key_ref("a", "b;object=c", first)
        );
        let other = KeyId {
            nonce: [0xCD; NONCE_BYTES],
            ..first
        };
        assert_ne!(key_ref("t", "k", first), key_ref("t", "k", other));
    }

    #[test]
    fn short_envelope_bodies_fail_with_integrity_before_key_lookup() {
        use crate::gcm::TAG_BYTES;

        let min_body_len = NONCE_BYTES
            .saturating_add(IV_BYTES)
            .saturating_add(TAG_BYTES);
        for len in [0usize, 12, NONCE_BYTES, 27, min_body_len.saturating_sub(1)] {
            let body = vec![0x5Au8; len];
            assert_eq!(
                parse_envelope_body(1, &body).err().map(|e| e.failure),
                Some(KeyFailure::Integrity),
                "len={len}"
            );
        }

        let min_valid = vec![0x5Au8; min_body_len];
        let parsed = parse_envelope_body(1, &min_valid);
        assert!(parsed.is_ok(), "minimum valid envelope body should parse");
        if let Ok((id, iv, gcm_body)) = parsed {
            assert_eq!(id.version, 1);
            assert_eq!(id.nonce, [0x5Au8; NONCE_BYTES]);
            assert_eq!(iv, [0x5Au8; IV_BYTES]);
            assert_eq!(gcm_body.len(), TAG_BYTES);
        }
    }
}
