// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A browser starts `grdr-hook` as a native host with the identity of the extension that asked.
//! These tests start the real binary the way a browser would and prove that a caller outside the
//! signed allow-list is refused with a code before the host opens any connection. The handshake
//! against a live daemon is `programs/grdr-daemon/tests/browser_native/mod.rs`.

use std::error::Error;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use grdr_crypto::SigningKeypair;
use grdr_peer_os::fs_open::create_private_dir_all;
use grdr_wire::browser_allowlist::{BROWSER_ALLOWLIST_FILENAME, ExtensionAllowlist};
use grdr_wire::browser_native::{
    NATIVE_PROTOCOL_VERSION, NativeBrowserTarget, NativeClientMessage, NativeHelloRequest,
    encode_native_frame,
};

const LISTED_CHROMIUM_ID: &str = "abcdefghijklmnopabcdefghijklmnop";
const LISTED_FIREFOX_ID: &str = "host@example.test";
const REFUSAL_CODE: &str = "GRDR-HOOK-0010";

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct StateDir {
    path: PathBuf,
}

impl StateDir {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = ["XDG_RUNTIME_DIR", "HOME"]
            .into_iter()
            .find_map(|key| std::env::var_os(key).map(PathBuf::from))
            .filter(|dir| dir.is_absolute())
            .unwrap_or_else(std::env::temp_dir);
        let path = base.join(format!(".grdr-nm-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        create_private_dir_all(&path)?;
        Ok(Self { path })
    }

    fn write_signed_allowlist(&self) -> Result<SigningKeypair, Box<dyn Error>> {
        let signer = SigningKeypair::generate()?;
        fs::write(
            self.path.join("floor.pub"),
            format!("{}:{}", signer.key_id(), signer.public_key_b64()),
        )?;
        let list = ExtensionAllowlist {
            chrome: vec![LISTED_CHROMIUM_ID.to_owned()],
            edge: vec![LISTED_CHROMIUM_ID.to_owned()],
            firefox: vec![LISTED_FIREFOX_ID.to_owned()],
        };
        fs::write(
            self.path.join(BROWSER_ALLOWLIST_FILENAME),
            list.render_signed(&signer),
        )?;
        Ok(signer)
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn unreachable_endpoint(state: &Path, name: &str) -> String {
    if cfg!(windows) {
        format!(r"\\.\pipe\grdr-nm-{name}-{}", std::process::id())
    } else {
        state
            .join(format!("{name}.sock"))
            .to_string_lossy()
            .into_owned()
    }
}

fn host_command(state: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_grdr-hook"));
    command
        .args([
            "--socket",
            &unreachable_endpoint(state, "absent"),
            "--state-dir",
        ])
        .arg(state);
    command
}

fn launch(state: &Path, launch_args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(host_command(state)
        .args(launch_args)
        .stdin(Stdio::null())
        .output()?)
}

fn assert_refused(label: &str, out: &Output) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{label}: {stderr}");
    assert!(stderr.contains(REFUSAL_CODE), "{label}: {stderr}");
    assert!(
        out.stdout.is_empty(),
        "{label}: nothing may reach the browser"
    );
}

#[test]
fn an_unlisted_extension_is_refused_with_a_code_before_any_daemon_call() {
    let state = StateDir::new("unlisted").expect("state dir");
    state
        .write_signed_allowlist()
        .expect("write the signed allow-list");
    let cases: [(&str, &[&str]); 5] = [
        (
            "unlisted Chromium origin with a parent window",
            &[
                "chrome-extension://zzcdefghijklmnopabcdefghijklmnop/",
                "--parent-window=12345",
            ],
        ),
        (
            "unlisted Firefox ID",
            &["/native/grdr.browser.json", "evil@example.test"],
        ),
        (
            "unlisted origin given with --extension-origin",
            &[
                "--native-messaging",
                "--extension-origin",
                "chrome-extension://zzcdefghijklmnopabcdefghijklmnop/",
            ],
        ),
        ("origin that is not an origin", &["https://example.test/"]),
        (
            "parent window without an origin",
            &["--parent-window=12345"],
        ),
    ];
    for (label, args) in cases {
        assert_refused(label, &launch(&state.path, args).expect("start the host"));
    }
}

#[test]
fn a_listed_extension_is_refused_when_the_allowlist_is_tampered_with_or_missing() {
    let origin = format!("chrome-extension://{LISTED_CHROMIUM_ID}/");

    let tampered = StateDir::new("tampered").expect("state dir");
    tampered
        .write_signed_allowlist()
        .expect("write the signed allow-list");
    let allowlist_path = tampered.path.join(BROWSER_ALLOWLIST_FILENAME);
    let widened = fs::read_to_string(&allowlist_path)
        .expect("read the allow-list")
        .replace(
            &format!("chrome\t{LISTED_CHROMIUM_ID}"),
            "chrome\tzzcdefghijklmnopabcdefghijklmnop",
        );
    fs::write(&allowlist_path, widened).expect("rewrite the allow-list");
    assert_refused(
        "a list edited after signing",
        &launch(&tampered.path, &[&origin]).expect("start the host"),
    );

    let foreign_signer = StateDir::new("foreign-signer").expect("state dir");
    foreign_signer
        .write_signed_allowlist()
        .expect("write the signed allow-list");
    let other_key = SigningKeypair::generate().expect("generate another key");
    fs::write(
        foreign_signer.path.join("floor.pub"),
        format!("{}:{}", other_key.key_id(), other_key.public_key_b64()),
    )
    .expect("replace floor.pub");
    assert_refused(
        "a list signed by a key the floor does not trust",
        &launch(&foreign_signer.path, &[&origin]).expect("start the host"),
    );

    let missing = StateDir::new("missing").expect("state dir");
    assert_refused(
        "no list at all",
        &launch(&missing.path, &[&origin]).expect("start the host"),
    );
}

fn run_hello_session(state: &StateDir, protocol_version: u32) -> Result<Output, Box<dyn Error>> {
    let origin = format!("chrome-extension://{LISTED_CHROMIUM_ID}/");
    let mut child = host_command(&state.path)
        .arg(&origin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let hello = encode_native_frame(&NativeClientMessage::Hello(NativeHelloRequest {
        protocol_version,
        extension_version: "0.1.0".into(),
        browser: NativeBrowserTarget::Chrome,
        organization_id: String::new(),
    }))?;
    child
        .stdin
        .take()
        .ok_or("stdin was piped")?
        .write_all(&hello)?;
    Ok(child.wait_with_output()?)
}

#[test]
fn a_listed_extension_with_no_daemon_ends_the_session_with_a_code() {
    let state = StateDir::new("no-daemon").expect("state dir");
    state
        .write_signed_allowlist()
        .expect("write the signed allow-list");
    let out = run_hello_session(&state, NATIVE_PROTOCOL_VERSION).expect("hello session");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("GRDR-HOOK-0011"), "{stderr}");
    assert!(stderr.contains("daemon hello failed"), "{stderr}");
    assert!(
        out.stdout.is_empty(),
        "no reply is invented without the daemon"
    );
}

#[test]
fn a_hello_for_another_protocol_version_is_refused_before_the_daemon_is_asked() {
    let state = StateDir::new("version").expect("state dir");
    state
        .write_signed_allowlist()
        .expect("write the signed allow-list");
    let out = run_hello_session(&state, NATIVE_PROTOCOL_VERSION + 1).expect("hello session");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("GRDR-HOOK-0011"), "{stderr}");
    assert!(stderr.contains("speaks protocol"), "{stderr}");
    assert!(!stderr.contains("daemon hello failed"), "{stderr}");
    assert!(out.stdout.is_empty());
}
