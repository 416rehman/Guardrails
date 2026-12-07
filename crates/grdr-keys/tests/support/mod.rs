// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

pub mod aws;
pub mod cloud;
pub mod gcp;
pub mod wire;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use grdr_crypto::{AeadKey, open_token, seal_token};
use grdr_keys::{TransitMethod, TransitReply, TransitTransport};
use grdr_ports::{
    Clock, KeyBackendKind, KeyError, KeyPort, RootBinding, SecretBytes, WrappedRootSecret,
};

/// The binding the tests wrap under.
pub const BINDING: RootBinding<'static> = RootBinding {
    organisation: "org-test",
    kek_version: 1,
};

/// Writes an owner-only file, as an OpenBao agent writes its token sink.
pub fn write_owner_only(path: &Path, content: &[u8]) {
    grdr_crypto::write_private_key_bytes(path, content, grdr_crypto::KeyFileScope::User, true)
        .unwrap();
}

pub fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("grdr-keys-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub struct TestClock(Mutex<Timestamp>);

impl TestClock {
    pub fn new() -> Self {
        Self(Mutex::new(Timestamp::from_second(1_800_000_000).unwrap()))
    }

    pub fn advance_secs(&self, secs: i64) {
        let mut now = self.0.lock().unwrap();
        *now = now.checked_add(SignedDuration::from_secs(secs)).unwrap();
    }
}

impl Clock for TestClock {
    fn now_timestamp(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

pub const UP: u8 = 0;
pub const DOWN: u8 = 1;
pub const REVOKED: u8 = 2;

/// Puts a real back end behind a switch that models an unreachable back end or a revoked key.
pub struct Switchable<P: KeyPort> {
    pub inner: P,
    pub mode: AtomicU8,
    pub unwraps: AtomicUsize,
}

impl<P: KeyPort> Switchable<P> {
    pub fn new(inner: P) -> Self {
        Self {
            inner,
            mode: AtomicU8::new(UP),
            unwraps: AtomicUsize::new(0),
        }
    }

    pub fn set(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }

    pub fn unwraps(&self) -> usize {
        self.unwraps.load(Ordering::SeqCst)
    }

    fn gate(&self) -> Result<(), KeyError> {
        match self.mode.load(Ordering::SeqCst) {
            DOWN => Err(KeyError::unavailable("back end unreachable", "restore it")),
            REVOKED => Err(KeyError::denied("key revoked", "restore it")),
            _ => Ok(()),
        }
    }
}

impl<P: KeyPort> KeyPort for Switchable<P> {
    fn backend(&self) -> KeyBackendKind {
        self.inner.backend()
    }

    fn key_ref(&self) -> &str {
        self.inner.key_ref()
    }

    fn root_wrap(
        &self,
        aad: &RootBinding<'_>,
        secret: &[u8],
    ) -> Result<WrappedRootSecret, KeyError> {
        self.gate()?;
        self.inner.root_wrap(aad, secret)
    }

    fn root_unwrap(
        &self,
        aad: &RootBinding<'_>,
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        self.unwraps.fetch_add(1, Ordering::SeqCst);
        self.gate()?;
        self.inner.root_unwrap(aad, wrapped)
    }

    fn rotate_root(&self) -> Result<u32, KeyError> {
        self.gate()?;
        self.inner.rotate_root()
    }
}

/// A back end whose unwraps hang until released, like a customer KMS that stopped answering.
pub struct Stalled<P: KeyPort> {
    pub inner: P,
    pub entered: AtomicBool,
    open: Mutex<bool>,
    wake: Condvar,
}

impl<P: KeyPort> Stalled<P> {
    pub fn new(inner: P) -> Self {
        Self {
            inner,
            entered: AtomicBool::new(false),
            open: Mutex::new(true),
            wake: Condvar::new(),
        }
    }

    pub fn close(&self) {
        *self.open.lock().unwrap() = false;
    }

    pub fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.wake.notify_all();
    }
}

impl<P: KeyPort> KeyPort for Stalled<P> {
    fn backend(&self) -> KeyBackendKind {
        self.inner.backend()
    }

    fn key_ref(&self) -> &str {
        self.inner.key_ref()
    }

    fn root_wrap(
        &self,
        aad: &RootBinding<'_>,
        secret: &[u8],
    ) -> Result<WrappedRootSecret, KeyError> {
        self.inner.root_wrap(aad, secret)
    }

    fn root_unwrap(
        &self,
        aad: &RootBinding<'_>,
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        self.entered.store(true, Ordering::SeqCst);
        let mut open = self.open.lock().unwrap();
        while !*open {
            open = self.wake.wait(open).unwrap();
        }
        drop(open);
        self.inner.root_unwrap(aad, wrapped)
    }

    fn rotate_root(&self) -> Result<u32, KeyError> {
        self.inner.rotate_root()
    }
}

/// In-process stand-in for the OpenBao Transit HTTP API, answering as OpenBao does
/// (`vault:vN:` envelopes, `errors` arrays, 400 on authentication failure).
pub struct TransitServer {
    keys: Mutex<Vec<AeadKey>>,
    /// Answer for `GET transit/keys/grdr-root` besides `latest_version`.
    pub key_info: Mutex<Value>,
    /// Models a server or key type that drops `associated_data`.
    pub ignore_aad: bool,
}

impl TransitServer {
    pub fn new() -> Self {
        Self {
            keys: Mutex::new(vec![AeadKey::generate().unwrap()]),
            key_info: Mutex::new(json!({
                "type": "aes256-gcm96",
                "exportable": false,
                "allow_plaintext_backup": false,
                "deletion_allowed": false,
            })),
            ignore_aad: false,
        }
    }

    pub fn ignoring_aad() -> Self {
        Self {
            ignore_aad: true,
            ..Self::new()
        }
    }
}

fn err(status: u16, msg: &str) -> TransitReply {
    TransitReply {
        status,
        body: json!({ "errors": [msg] }),
    }
}

fn ok(data: Value) -> TransitReply {
    TransitReply {
        status: 200,
        body: json!({ "data": data }),
    }
}

impl TransitTransport for TransitServer {
    fn call(
        &self,
        method: TransitMethod,
        path: &str,
        body: Option<&Value>,
    ) -> Result<TransitReply, KeyError> {
        let mut keys = self.keys.lock().unwrap();
        let field = |name: &str| {
            body.and_then(|b| b.get(name))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let aad = if self.ignore_aad {
            Vec::new()
        } else {
            B64.decode(field("associated_data")).unwrap_or_default()
        };
        Ok(match (method, path) {
            (TransitMethod::Post, "transit/encrypt/grdr-root") => {
                let plain = B64.decode(field("plaintext")).unwrap();
                let version = keys.len();
                let token = seal_token(keys.last().unwrap(), "t", &aad, &plain).unwrap();
                ok(json!({ "ciphertext": format!("vault:v{version}:{token}") }))
            }
            (TransitMethod::Post, "transit/decrypt/grdr-root") => {
                let ct = field("ciphertext");
                let Some((version, token)) = ct
                    .strip_prefix("vault:v")
                    .and_then(|r| r.split_once(':'))
                    .and_then(|(v, t)| v.parse::<usize>().ok().map(|v| (v, t.to_owned())))
                else {
                    return Ok(err(400, "invalid ciphertext: no prefix"));
                };
                let Some(key) = version.checked_sub(1).and_then(|i| keys.get(i)) else {
                    return Ok(err(400, "invalid version"));
                };
                match open_token(key, "t", &aad, &token) {
                    Ok(plain) => ok(json!({ "plaintext": B64.encode(plain) })),
                    Err(_) => err(400, "cipher: message authentication failed"),
                }
            }
            (TransitMethod::Post, "transit/keys/grdr-root/rotate") => {
                keys.push(AeadKey::generate().unwrap());
                TransitReply {
                    status: 204,
                    body: Value::Null,
                }
            }
            (TransitMethod::Get, "transit/keys/grdr-root") => {
                let mut info = self.key_info.lock().unwrap().clone();
                info.as_object_mut()
                    .unwrap()
                    .insert("latest_version".into(), json!(keys.len()));
                ok(info)
            }
            _ => err(404, "no handler for route"),
        })
    }
}
