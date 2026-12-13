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

use jiff::{SignedDuration, Timestamp};

#[allow(unused_imports)]
pub use grdr_keys::testkit::TransitServer;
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
