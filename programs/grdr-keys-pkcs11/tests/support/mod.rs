// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! A fresh SoftHSM2 token per test and the helper process serving it.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use jiff::{SignedDuration, Timestamp};

use grdr_crypto::{KeyFileScope, write_private_key_bytes};
use grdr_keys::pkcs11_wire::{HelperReply, HelperRequest, read_frame, write_frame};
use grdr_keys::{Pkcs11Endpoint, Pkcs11Helper};
use grdr_ports::Clock;

pub const TOKEN_LABEL: &str = "grdr-test";
const USER_PIN: &str = "123456";
const SO_PIN: &str = "654321";
const MAX_FRAME: usize = 65_536;
const START_WAIT: Duration = Duration::from_secs(20);

pub struct Token {
    dir: PathBuf,
    conf: PathBuf,
    module: PathBuf,
}

pub struct RunningHelper {
    child: Option<Child>,
    socket: PathBuf,
}

pub struct TestClock(Mutex<Timestamp>);

impl Token {
    /// Initialises a token in a private SoftHSM2 store. Panics with `why` when the module
    /// is not configured, so an ignored test run without SoftHSM2 fails loudly.
    pub fn init(why: &str) -> Self {
        let module = PathBuf::from(std::env::var_os("GRDR_TEST_PKCS11_MODULE").expect(why));
        let dir = std::env::temp_dir().join(format!("grdr-pkcs11-{}", uuid::Uuid::now_v7()));
        let tokens = dir.join("tokens");
        std::fs::create_dir_all(&tokens).unwrap();
        let conf = dir.join("softhsm2.conf");
        std::fs::write(
            &conf,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                tokens.display()
            ),
        )
        .unwrap();
        let status = Command::new("softhsm2-util")
            .env("SOFTHSM2_CONF", &conf)
            .args(["--init-token", "--free", "--label", TOKEN_LABEL])
            .args(["--pin", USER_PIN, "--so-pin", SO_PIN])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "softhsm2-util --init-token failed");
        write_private_key_bytes(
            &dir.join("pin"),
            USER_PIN.as_bytes(),
            KeyFileScope::User,
            true,
        )
        .unwrap();
        Self { dir, conf, module }
    }

    pub fn socket(&self) -> PathBuf {
        self.dir.join("pkcs11.sock")
    }

    pub fn start(&self) -> RunningHelper {
        let mut child = self.command(TOKEN_LABEL, None).spawn().unwrap();
        let socket = self.socket();
        let deadline = Instant::now() + START_WAIT;
        while UnixStream::connect(&socket).is_err() {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("helper exited before serving: {status}");
            }
            assert!(Instant::now() < deadline, "helper did not start in time");
            std::thread::sleep(Duration::from_millis(20));
        }
        RunningHelper {
            child: Some(child),
            socket,
        }
    }

    pub fn start_expecting_failure(&self) -> String {
        self.start_with_expecting_failure(TOKEN_LABEL, None)
    }

    /// Runs the helper to its exit and returns what it printed; it must fail.
    pub fn start_with_expecting_failure(&self, token_label: &str, pin: Option<&[u8]>) -> String {
        let out = self.command(token_label, pin).output().unwrap();
        assert!(!out.status.success(), "helper started");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// Imports an AES-128 key as root key version 1, as a careless ceremony might.
    pub fn import_short_root_key(&self) {
        let key = self.dir.join("imported.key");
        std::fs::write(&key, [7u8; 16]).unwrap();
        let status = Command::new("softhsm2-util")
            .env("SOFTHSM2_CONF", &self.conf)
            .arg("--import")
            .arg(&key)
            .args(["--aes", "--token", TOKEN_LABEL, "--pin", USER_PIN])
            .args(["--label", "grdr-root", "--id", "00000001"])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "softhsm2-util --import failed");
    }

    fn command(&self, token_label: &str, pin: Option<&[u8]>) -> Command {
        let pin_file = match pin {
            Some(pin) => {
                let path = self.dir.join("other-pin");
                write_private_key_bytes(&path, pin, KeyFileScope::User, true).unwrap();
                path
            }
            None => self.dir.join("pin"),
        };
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_grdr-keys-pkcs11"));
        cmd.env("SOFTHSM2_CONF", &self.conf)
            .arg("--socket")
            .arg(self.socket())
            .arg("--module")
            .arg(&self.module)
            .args(["--token-label", token_label])
            .arg("--pin-file")
            .arg(pin_file)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        cmd
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl RunningHelper {
    pub fn port(&self) -> Pkcs11Helper {
        Pkcs11Helper::connect(endpoint(&self.socket)).unwrap()
    }

    pub fn raw(&self, request: &HelperRequest) -> HelperReply {
        let mut stream = UnixStream::connect(&self.socket).unwrap();
        write_frame(&mut stream, request, MAX_FRAME).unwrap();
        read_frame(&mut stream, MAX_FRAME).unwrap()
    }

    pub fn kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for RunningHelper {
    fn drop(&mut self) {
        self.kill();
    }
}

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

pub fn endpoint(socket: &Path) -> Pkcs11Endpoint {
    Pkcs11Endpoint {
        socket: socket.to_path_buf(),
        request_timeout_ms: 5_000,
        max_frame_bytes: MAX_FRAME,
    }
}
