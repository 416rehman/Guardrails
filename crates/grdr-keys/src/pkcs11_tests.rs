// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

//! The client's failure mapping against a stub helper on a real Unix socket.

use std::fs::DirBuilder;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use grdr_ports::{KeyFailure, RootBinding};

use super::*;
use crate::pkcs11_wire::{WireError, is_macos_disconnected_invalid_input, read_frame, write_frame};

const MAX: usize = 65_536;
const KEY_REF: &str = "pkcs11:token=t;object=grdr-root;id=%00%00%00%01";
const BINDING: RootBinding<'static> = RootBinding {
    organisation: "org-a",
    kek_version: 1,
};

type Handler = Box<dyn FnOnce(UnixStream) + Send>;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn short_socket_dir() -> PathBuf {
    let tmp = std::path::Path::new("/tmp");
    let base = if tmp.is_dir() {
        tmp.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    for _ in 0..16 {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("gk-{}-{seq}", std::process::id()));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return dir,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("failed to create test socket dir {}: {e}", dir.display()),
        }
    }
    panic!("exhausted test socket dir attempts");
}

struct TempSocketDir(PathBuf);

impl TempSocketDir {
    fn new() -> Self {
        Self(short_socket_dir())
    }

    fn socket(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        assert!(
            path.to_string_lossy().len() < 100,
            "test socket path exceeds 100 bytes: {}",
            path.display()
        );
        path
    }
}

impl Drop for TempSocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A helper that answers each connection with the next handler, then reports how many it saw.
struct Stub {
    _dir: TempSocketDir,
    socket: PathBuf,
    served: Option<JoinHandle<usize>>,
}

impl Stub {
    fn new(handlers: Vec<Handler>) -> Self {
        let dir = TempSocketDir::new();
        let socket = dir.socket("h.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let served = std::thread::spawn(move || {
            let mut count = 0;
            let mut handlers = handlers.into_iter();
            let idle_until = Instant::now() + Duration::from_secs(2);
            while Instant::now() < idle_until {
                match listener.accept() {
                    Ok((stream, _)) => {
                        match stream.set_nonblocking(false) {
                            Ok(()) => {}
                            Err(err) if is_macos_disconnected_invalid_input(&err) => {}
                            Err(err) => {
                                panic!("failed to restore blocking mode on stub socket: {err}");
                            }
                        }
                        count += 1;
                        match handlers.next() {
                            Some(handler) => handler(stream),
                            None => return count,
                        }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
            count
        });
        Self {
            _dir: dir,
            socket,
            served: Some(served),
        }
    }

    fn endpoint(&self, request_timeout_ms: u64) -> Pkcs11Endpoint {
        Pkcs11Endpoint {
            socket: self.socket.clone(),
            request_timeout_ms,
            max_frame_bytes: MAX,
        }
    }

    fn connections(mut self) -> usize {
        self.served.take().unwrap().join().unwrap()
    }
}

fn reply(message: HelperReply) -> Handler {
    Box::new(move |mut stream| {
        let _: HelperRequest = read_frame(&mut stream, MAX).unwrap();
        write_frame(&mut stream, &message, MAX).unwrap();
    })
}

fn raw(bytes: Vec<u8>) -> Handler {
    Box::new(move |mut stream| {
        let _: HelperRequest = read_frame(&mut stream, MAX).unwrap();
        let _ = stream.write_all(&bytes);
    })
}

fn described() -> Handler {
    reply(HelperReply::Described {
        protocol: PROTOCOL_VERSION,
        key_ref: KEY_REF.into(),
    })
}

fn failed(failure: WireFailure) -> Handler {
    reply(HelperReply::Failed(WireError { failure }))
}

fn connect_failure(handlers: Vec<Handler>) -> KeyError {
    let stub = Stub::new(handlers);
    match Pkcs11Helper::connect(stub.endpoint(1_000)) {
        Ok(_) => panic!("connected"),
        Err(e) => e,
    }
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out
}

#[test]
fn a_stopped_helper_is_unavailable() {
    let dir = TempSocketDir::new();
    let endpoint = Pkcs11Endpoint {
        socket: dir.socket("absent.sock"),
        request_timeout_ms: 1_000,
        max_frame_bytes: MAX,
    };
    let err = Pkcs11Helper::connect(endpoint).err().unwrap();
    assert_eq!(err.failure, KeyFailure::Unavailable);
}

#[test]
fn oversized_requests_are_invalid_before_any_call() {
    let stub = Stub::new(vec![described(), failed(WireFailure::Unavailable)]);
    let mut endpoint = stub.endpoint(1_000);
    endpoint.max_frame_bytes = 256;
    let helper = Pkcs11Helper::connect(endpoint).unwrap();
    let err = helper.root_wrap(&BINDING, &[0xAB; 512]).unwrap_err();
    assert_eq!(err.failure, KeyFailure::Invalid);
    drop(helper);
    assert_eq!(
        stub.connections(),
        1,
        "oversized request should not reach the helper"
    );
}

#[test]
fn broken_replies_are_unavailable() {
    let mut truncated = 100u32.to_be_bytes().to_vec();
    truncated.extend_from_slice(b"{\"result\"");
    let oversized = u32::MAX.to_be_bytes().to_vec();
    let garbled = frame(b"{\"result\":\"described\",");
    let wrong_kind = reply(HelperReply::Rotated { version: 1 });
    for handler in [raw(truncated), raw(oversized), raw(garbled), wrong_kind] {
        assert_eq!(
            connect_failure(vec![handler]).failure,
            KeyFailure::Unavailable
        );
    }
}

#[test]
fn a_helper_from_another_release_is_invalid() {
    let err = connect_failure(vec![reply(HelperReply::Described {
        protocol: PROTOCOL_VERSION + 1,
        key_ref: KEY_REF.into(),
    })]);
    assert_eq!(err.failure, KeyFailure::Invalid);
}

#[test]
fn a_key_ref_that_is_not_a_pkcs11_uri_is_refused() {
    for key_ref in [
        String::new(),
        "local:abc".into(),
        format!("pkcs11:{}", "x".repeat(600)),
    ] {
        let err = connect_failure(vec![reply(HelperReply::Described {
            protocol: PROTOCOL_VERSION,
            key_ref,
        })]);
        assert_eq!(err.failure, KeyFailure::Invalid);
    }
}

#[test]
fn failures_keep_their_class_and_take_the_servers_wording() {
    for (failure, class) in [
        (WireFailure::Unavailable, KeyFailure::Unavailable),
        (WireFailure::Denied, KeyFailure::Denied),
        (WireFailure::Integrity, KeyFailure::Integrity),
        (WireFailure::Invalid, KeyFailure::Invalid),
    ] {
        let stub = Stub::new(vec![described(), failed(failure)]);
        let helper = Pkcs11Helper::connect(stub.endpoint(1_000)).unwrap();
        let err = helper.root_wrap(&BINDING, b"secret").unwrap_err();
        assert_eq!(err.failure, class);
        assert_eq!(err.error, helper_failure(failure).error);
    }
}

#[test]
fn a_foreign_record_is_refused_before_any_call() {
    let stub = Stub::new(vec![described(), failed(WireFailure::Unavailable)]);
    let helper = Pkcs11Helper::connect(stub.endpoint(1_000)).unwrap();
    for wrapped in [
        WrappedRootSecret {
            backend: KeyBackendKind::Pkcs11,
            key_ref: "pkcs11:token=other;object=grdr-root".into(),
            ciphertext: "v1.abc".into(),
        },
        WrappedRootSecret {
            backend: KeyBackendKind::Local,
            key_ref: KEY_REF.into(),
            ciphertext: "v1.abc".into(),
        },
    ] {
        let err = helper.root_unwrap(&BINDING, &wrapped).unwrap_err();
        assert_eq!(err.failure, KeyFailure::Invalid);
    }
    drop(helper);
    assert_eq!(
        stub.connections(),
        1,
        "the foreign records reached the helper"
    );
}

#[test]
fn a_trickling_helper_cannot_stretch_a_call_past_its_deadline() {
    let trickle: Handler = Box::new(|mut stream| {
        let _: HelperRequest = read_frame(&mut stream, MAX).unwrap();
        for byte in 64u32.to_be_bytes() {
            if stream.write_all(&[byte]).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    });
    let stub = Stub::new(vec![trickle]);
    let started = Instant::now();
    let err = Pkcs11Helper::connect(stub.endpoint(300)).err().unwrap();
    assert_eq!(err.failure, KeyFailure::Unavailable);
    assert!(
        started.elapsed() < Duration::from_millis(550),
        "{:?}",
        started.elapsed()
    );
}
