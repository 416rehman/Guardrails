// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use grdr_crypto::{AeadKey, open_token, seal_token};
use grdr_keys::{TransitMethod, TransitReply, TransitTransport};
use grdr_ports::{Clock, KeyBackendKind, KeyError, KeyPort, SecretBytes, WrappedRootSecret};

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

/// Puts a real back end behind a switch that models a stopped helper or a revoked key.
pub struct Switchable<P: KeyPort> {
    pub inner: P,
    pub mode: AtomicU8,
}

impl<P: KeyPort> Switchable<P> {
    pub fn new(inner: P) -> Self {
        Self {
            inner,
            mode: AtomicU8::new(UP),
        }
    }

    pub fn set(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }

    fn gate(&self) -> Result<(), KeyError> {
        match self.mode.load(Ordering::SeqCst) {
            DOWN => Err(KeyError::unavailable("helper stopped", "restart it")),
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

    fn root_wrap(&self, aad: &[u8], secret: &[u8]) -> Result<WrappedRootSecret, KeyError> {
        self.gate()?;
        self.inner.root_wrap(aad, secret)
    }

    fn root_unwrap(
        &self,
        aad: &[u8],
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        self.gate()?;
        self.inner.root_unwrap(aad, wrapped)
    }

    fn rotate_root(&self) -> Result<u32, KeyError> {
        self.gate()?;
        self.inner.rotate_root()
    }
}

/// In-process stand-in for the OpenBao Transit HTTP API, answering as OpenBao does
/// (`vault:vN:` envelopes, `errors` arrays, 400 on authentication failure).
pub struct TransitServer {
    keys: Mutex<Vec<AeadKey>>,
}

impl TransitServer {
    pub fn new() -> Self {
        Self {
            keys: Mutex::new(vec![AeadKey::generate().unwrap()]),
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
        let aad = B64.decode(field("associated_data")).unwrap_or_default();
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
                ok(json!({ "latest_version": keys.len() }))
            }
            _ => err(404, "no handler for route"),
        })
    }
}
