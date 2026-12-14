// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test setup and assertions"
)]

use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Barrier;
use std::time::{Duration, Instant};

use grdr_crypto::{
    CODE_CRYPTO_IO, KeyFileScope, MAX_KEY_FILE_BYTES, read_verified_key_bytes,
    write_private_key_bytes, write_private_key_bytes_no_clobber,
};

const FILE_SHARE_READ_ONLY: u32 = 1;
const RELEASE_HOLD_DELAY: Duration = Duration::from_millis(80);
const TMP_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nonce = grdr_crypto::random_bytes_16().unwrap_or([3u8; 16]);
        let hex = grdr_crypto::encode_lower_hex(&nonce);
        let dir = std::env::temp_dir().join(format!("grdr-win-replace-{label}-{hex}"));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[allow(clippy::permissions_set_readonly_false)]
fn set_readonly(path: &Path, readonly: bool) {
    let mut perms = fs::symlink_metadata(path).unwrap().permissions();
    perms.set_readonly(readonly);
    fs::set_permissions(path, perms).unwrap();
}

fn wait_for_temp_staging_file(dir: &Path, target_name: &str) {
    let prefix = format!(".{target_name}.tmp.");
    let deadline = Instant::now() + TMP_WAIT_TIMEOUT;
    while Instant::now() < deadline {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(&prefix) {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn assert_no_temp_files(dir: &Path, target_name: &str) {
    let prefix = format!(".{target_name}.tmp.");
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(&prefix),
            "leftover staging file found: {name}"
        );
    }
}

#[test]
fn transient_access_denied_retries_and_replaces_key_file() {
    let dir = TempDirGuard::new("transient-5");
    let key_path = dir.path().join("deployment-keys.json");
    write_private_key_bytes(&key_path, b"initial-key-v1", KeyFileScope::User, true).unwrap();
    set_readonly(&key_path, true);

    let barrier = Barrier::new(2);
    let release_res = std::thread::scope(|s| {
        let releaser = s.spawn(|| {
            barrier.wait();
            wait_for_temp_staging_file(dir.path(), "deployment-keys.json");
            std::thread::sleep(RELEASE_HOLD_DELAY);
            set_readonly(&key_path, false);
        });

        barrier.wait();
        let write_res =
            write_private_key_bytes(&key_path, b"rotated-key-v2", KeyFileScope::User, true);
        releaser.join().unwrap();
        write_res
    });

    release_res.expect("replacement should succeed after transient win32 error 5 clears");
    let stored = read_verified_key_bytes(&key_path, MAX_KEY_FILE_BYTES, KeyFileScope::User)
        .unwrap()
        .unwrap();
    assert_eq!(stored.as_slice(), b"rotated-key-v2");
    assert_no_temp_files(dir.path(), "deployment-keys.json");
}

#[test]
fn transient_open_read_handle_retries_and_replaces_key_file() {
    let dir = TempDirGuard::new("transient-read-handle");
    let key_path = dir.path().join("deployment-keys.json");
    write_private_key_bytes(&key_path, b"initial-key-v1", KeyFileScope::User, true).unwrap();

    let held_handle = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ_ONLY)
        .open(&key_path)
        .unwrap();

    let barrier = Barrier::new(2);
    let barrier_ref = &barrier;
    let dir_path = dir.path();
    let write_res = std::thread::scope(|s| {
        let releaser = s.spawn(move || {
            let _guard = held_handle;
            barrier_ref.wait();
            wait_for_temp_staging_file(dir_path, "deployment-keys.json");
            std::thread::sleep(RELEASE_HOLD_DELAY);
        });

        barrier.wait();
        let res = write_private_key_bytes(&key_path, b"rotated-key-v2", KeyFileScope::User, true);
        releaser.join().unwrap();
        res
    });

    write_res.expect("replacement should succeed after transient read handle closes");
    let stored = read_verified_key_bytes(&key_path, MAX_KEY_FILE_BYTES, KeyFileScope::User)
        .unwrap()
        .unwrap();
    assert_eq!(stored.as_slice(), b"rotated-key-v2");
    assert_no_temp_files(dir.path(), "deployment-keys.json");
}

#[test]
fn persistent_access_denied_fails_closed_after_retry_exhaustion() {
    let dir = TempDirGuard::new("persistent-fail");
    let key_path = dir.path().join("deployment-keys.json");
    write_private_key_bytes(&key_path, b"initial-key-v1", KeyFileScope::User, true).unwrap();

    set_readonly(&key_path, true);
    let err_readonly =
        write_private_key_bytes(&key_path, b"rotated-key-v2", KeyFileScope::User, true)
            .unwrap_err();
    set_readonly(&key_path, false);
    assert_eq!(err_readonly.code(), CODE_CRYPTO_IO);
    assert!(
        err_readonly.to_string().contains("win32 error 5"),
        "expected win32 error 5, got: {err_readonly}"
    );
    let after_readonly = read_verified_key_bytes(&key_path, MAX_KEY_FILE_BYTES, KeyFileScope::User)
        .unwrap()
        .unwrap();
    assert_eq!(after_readonly.as_slice(), b"initial-key-v1");
    assert_no_temp_files(dir.path(), "deployment-keys.json");

    let held_handle = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ_ONLY)
        .open(&key_path)
        .unwrap();
    let err_handle =
        write_private_key_bytes(&key_path, b"rotated-key-v3", KeyFileScope::User, true)
            .unwrap_err();
    drop(held_handle);
    assert_eq!(err_handle.code(), CODE_CRYPTO_IO);
    let msg = err_handle.to_string();
    assert!(
        msg.contains("win32 error 5") || msg.contains("win32 error 32"),
        "expected win32 error 5 or 32, got: {msg}"
    );
    let after_handle = read_verified_key_bytes(&key_path, MAX_KEY_FILE_BYTES, KeyFileScope::User)
        .unwrap()
        .unwrap();
    assert_eq!(after_handle.as_slice(), b"initial-key-v1");
    assert_no_temp_files(dir.path(), "deployment-keys.json");
}

#[test]
fn no_clobber_does_not_overwrite_or_retry_existing_key_file() {
    let dir = TempDirGuard::new("no-clobber");
    let key_path = dir.path().join("deployment-keys.json");
    write_private_key_bytes(&key_path, b"initial-key-v1", KeyFileScope::User, true).unwrap();

    let created =
        write_private_key_bytes_no_clobber(&key_path, b"other-key", KeyFileScope::User).unwrap();
    assert!(!created);
    let stored = read_verified_key_bytes(&key_path, MAX_KEY_FILE_BYTES, KeyFileScope::User)
        .unwrap()
        .unwrap();
    assert_eq!(stored.as_slice(), b"initial-key-v1");
}
