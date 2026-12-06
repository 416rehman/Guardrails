// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! A fresh SoftHSM2 token per test and the helper process serving it.

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use jiff::{SignedDuration, Timestamp};

use grdr_crypto::{KeyFileScope, write_private_key_bytes};
use grdr_keys::pkcs11_wire::{HelperReply, HelperRequest, read_frame, write_frame};
use grdr_keys::{Pkcs11Endpoint, Pkcs11Helper};
use grdr_ports::Clock;

pub const TOKEN_LABEL: &str = "grdr-test";
pub const KEY_LABEL: &str = "grdr-root";
const USER_PIN: &str = "123456";
const SO_PIN: &str = "654321";
const MAX_FRAME: usize = 65_536;
const START_WAIT: Duration = Duration::from_secs(20);
/// Version 1 followed by a 16-byte random part, in hex.
const VERSION_1_ID: &str = "000000015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn short_private_base_dir() -> PathBuf {
    for key in ["XDG_RUNTIME_DIR", "HOME"] {
        if let Some(val) = std::env::var_os(key) {
            let candidate = PathBuf::from(val);
            if !candidate.as_os_str().is_empty()
                && candidate.is_absolute()
                && candidate.is_dir()
                && candidate.to_string_lossy().len() <= 70
            {
                return candidate;
            }
        }
    }
    std::env::temp_dir()
}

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
    /// A token whose root key the helper created with `init`.
    pub fn init(why: &str) -> Self {
        let token = Self::empty(why);
        let out = token.helper("init", TOKEN_LABEL, None).output().unwrap();
        assert!(
            out.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        token
    }

    /// Initialises a token in a private SoftHSM2 store, with no root key. Panics with `why`
    /// when the module is not configured, so an ignored test run without SoftHSM2 fails loudly.
    pub fn empty(why: &str) -> Self {
        let module = PathBuf::from(std::env::var_os("GRDR_TEST_PKCS11_MODULE").expect(why));
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = short_private_base_dir().join(format!("gp-{}-{seq}", std::process::id()));
        let tokens = dir.join("tokens");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&tokens)
            .unwrap();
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
        self.socket_named("k.sock")
    }

    pub fn socket_named(&self, name: &str) -> PathBuf {
        let path = self.dir.join(name);
        assert!(
            path.to_string_lossy().len() < 100,
            "test socket path exceeds 100 bytes: {}",
            path.display()
        );
        path
    }

    pub fn run_setup(&self, mode: &str) {
        let exe = std::env::current_exe().unwrap();
        let out = Command::new(exe)
            .args(["--ignored", "--exact", "softhsm_token_setup_child"])
            .env("SOFTHSM2_CONF", &self.conf)
            .env("GRDR_TEST_PKCS11_MODULE", &self.module)
            .env("GRDR_TEST_SOFTHSM_SETUP", mode)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "setup `{mode}` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pub fn start(&self) -> RunningHelper {
        self.start_at(&self.socket())
    }

    /// Starts a helper on its own socket, as a second replica beside the first.
    pub fn start_at(&self, socket: &Path) -> RunningHelper {
        let mut child = self
            .serve(socket, TOKEN_LABEL, None)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let socket = socket.to_path_buf();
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
        let out = self
            .serve(&self.socket(), token_label, pin)
            .output()
            .unwrap();
        assert!(!out.status.success(), "helper started");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// Runs `init` again and returns what it printed; it must fail.
    pub fn init_expecting_failure(&self) -> String {
        let out = self.helper("init", TOKEN_LABEL, None).output().unwrap();
        assert!(!out.status.success(), "init ran twice");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// Imports a known AES key of `len` bytes as root key version 1, as a careless ceremony
    /// might. Its value is known outside the HSM, so the helper must refuse it.
    pub fn import_root_key(&self, len: usize) {
        let key = self.dir.join("imported.key");
        std::fs::write(&key, vec![7u8; len]).unwrap();
        let status = Command::new("softhsm2-util")
            .env("SOFTHSM2_CONF", &self.conf)
            .arg("--import")
            .arg(&key)
            .args(["--aes", "--token", TOKEN_LABEL, "--pin", USER_PIN])
            .args(["--label", KEY_LABEL, "--id", VERSION_1_ID])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "softhsm2-util --import failed");
    }

    fn serve(&self, socket: &Path, token_label: &str, pin: Option<&[u8]>) -> Command {
        let mut cmd = self.helper("serve", token_label, pin);
        cmd.arg("--socket").arg(socket);
        cmd
    }

    fn helper(&self, subcommand: &str, token_label: &str, pin: Option<&[u8]>) -> Command {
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
            .arg(subcommand)
            .arg("--module")
            .arg(&self.module)
            .args(["--token-label", token_label])
            .arg("--pin-file")
            .arg(pin_file)
            .stdout(Stdio::piped())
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
