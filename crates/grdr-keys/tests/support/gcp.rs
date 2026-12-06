// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cloud KMS on the wire (REST v1, proto3 JSON), answering as the service documents:
//! `{"error": {"code", "message", "status"}}` errors, CRC32C fields checked on requests and
//! set on replies, versions that may start `PENDING_GENERATION`, and `FAILED_PRECONDITION`
//! for a version that is not enabled.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use google_cloud_auth::credentials::{Credentials, anonymous};
use serde_json::{Value, json};
use url::Url;

use grdr_crypto::{AeadKey, open_token, seal_token};
use grdr_keys::{GcpKms, GcpRestKms};

use super::cloud::{Fault, fast_rotation, wire_limits};
use super::wire::{Reply, Request, WireServer, crc32c};

pub const GCP_KEY_NAME: &str = "projects/grdr-test/locations/global/keyRings/grdr/cryptoKeys/root";
const VERSIONS: &str = "/cryptoKeyVersions";

pub struct GcpVersion {
    key: AeadKey,
    pub state: String,
    polls_until_enabled: u32,
}

pub struct GcpKeyState {
    pub versions: Vec<GcpVersion>,
    /// Index into `versions` of the primary version.
    pub primary: usize,
    pub purpose: String,
    pub algorithm: String,
    /// New versions stay `PENDING_GENERATION` for this many reads, as HSM and external
    /// versions do.
    pub generation_polls: u32,
    pub answer_all: Option<Fault>,
    /// Only encrypt, decrypt and the rotation calls answer this; reads still report the
    /// key's real state.
    pub answer_crypto: Option<Fault>,
    pub ignore_aad: bool,
    /// Replies carry a ciphertext or plaintext checksum that does not match.
    pub corrupt_reply_crc: bool,
    /// Encrypt replies name a version of another key.
    pub foreign_version_name: bool,
}

/// Cloud KMS with one symmetric crypto key behind a loopback endpoint. Cloning shares it.
#[derive(Clone)]
pub struct CloudKmsService {
    pub state: Arc<Mutex<GcpKeyState>>,
    url: Url,
}

impl CloudKmsService {
    pub fn new() -> Self {
        let state = Arc::new(Mutex::new(GcpKeyState {
            versions: vec![version("ENABLED", 0)],
            primary: 0,
            purpose: "ENCRYPT_DECRYPT".into(),
            algorithm: "GOOGLE_SYMMETRIC_ENCRYPTION".into(),
            generation_polls: 0,
            answer_all: None,
            answer_crypto: None,
            ignore_aad: false,
            corrupt_reply_crc: false,
            foreign_version_name: false,
        }));
        let shared = state.clone();
        let server = WireServer::start(Arc::new(move |req| handle(&shared, req)));
        Self {
            state,
            url: server.url,
        }
    }

    pub fn with(&self, change: impl FnOnce(&mut GcpKeyState)) {
        change(&mut self.state.lock().unwrap());
    }

    /// Sets the state of every version, as disabling or destroying the key's versions does.
    pub fn set_state(&self, state: &str) {
        self.with(|s| {
            for version in &mut s.versions {
                version.state = state.into();
            }
        });
    }

    /// The shipped back end over the REST API, pointed at this service.
    pub fn port(&self) -> GcpKms<GcpRestKms> {
        self.port_with(anonymous::Builder::new().build())
    }

    pub fn port_with(&self, credentials: Credentials) -> GcpKms<GcpRestKms> {
        self.port_for(GCP_KEY_NAME, credentials)
    }

    pub fn port_for(&self, key_name: &str, credentials: Credentials) -> GcpKms<GcpRestKms> {
        let api =
            GcpRestKms::with_credentials(Some(&self.url), &wire_limits(), credentials).unwrap();
        GcpKms::new(api, key_name, fast_rotation()).unwrap()
    }
}

fn version(state: &str, polls_until_enabled: u32) -> GcpVersion {
    GcpVersion {
        key: AeadKey::generate().unwrap(),
        state: state.into(),
        polls_until_enabled,
    }
}

fn version_name(index: usize) -> String {
    format!("{GCP_KEY_NAME}{VERSIONS}/{}", index + 1)
}

fn handle(state: &Mutex<GcpKeyState>, req: &Request) -> Reply {
    let mut s = state.lock().unwrap();
    if let Some(fault) = s.answer_all {
        return fault_reply(fault);
    }
    let Some(path) = req.path.strip_prefix("/v1/") else {
        return error("NOT_FOUND");
    };
    let Some(rest) = path.strip_prefix(GCP_KEY_NAME) else {
        return error("NOT_FOUND");
    };
    let crypto = rest.starts_with(':') || (rest == VERSIONS && req.method == "POST");
    if crypto && let Some(fault) = s.answer_crypto {
        return fault_reply(fault);
    }
    let body = req.json();
    match (req.method.as_str(), rest) {
        ("GET", "") => ok(key_json(&s)),
        ("POST", ":encrypt") => encrypt(&s, &body),
        ("POST", ":decrypt") => decrypt(&s, &body),
        ("POST", VERSIONS) => {
            let polls = s.generation_polls;
            let state = if polls == 0 {
                "ENABLED"
            } else {
                "PENDING_GENERATION"
            };
            s.versions.push(version(state, polls));
            let index = s.versions.len() - 1;
            ok(json!({ "name": version_name(index), "state": state }))
        }
        ("POST", ":updatePrimaryVersion") => {
            let Some(index) = body["cryptoKeyVersionId"]
                .as_str()
                .and_then(|id| id.parse::<usize>().ok())
                .and_then(|id| id.checked_sub(1))
                .filter(|i| *i < s.versions.len())
            else {
                return error("NOT_FOUND");
            };
            if s.versions[index].state != "ENABLED" {
                return error("FAILED_PRECONDITION");
            }
            s.primary = index;
            ok(key_json(&s))
        }
        ("GET", version_path) => {
            let Some(index) = version_path
                .strip_prefix(VERSIONS)
                .and_then(|p| p.strip_prefix('/'))
                .and_then(|id| id.parse::<usize>().ok())
                .and_then(|id| id.checked_sub(1))
                .filter(|i| *i < s.versions.len())
            else {
                return error("NOT_FOUND");
            };
            let v = &mut s.versions[index];
            if v.state == "PENDING_GENERATION" {
                if v.polls_until_enabled == 0 {
                    v.state = "ENABLED".into();
                } else {
                    v.polls_until_enabled -= 1;
                }
            }
            ok(json!({ "name": version_name(index), "state": v.state }))
        }
        _ => error("NOT_FOUND"),
    }
}

fn key_json(s: &GcpKeyState) -> Value {
    json!({
        "name": GCP_KEY_NAME,
        "purpose": s.purpose,
        "primary": {
            "name": version_name(s.primary),
            "state": s.versions[s.primary].state,
            "algorithm": s.algorithm,
            "protectionLevel": "SOFTWARE",
        },
    })
}

fn encrypt(s: &GcpKeyState, body: &Value) -> Reply {
    let (Some(plaintext), Some(aad)) = (
        bytes(body, "plaintext"),
        bytes(body, "additionalAuthenticatedData"),
    ) else {
        return error("INVALID_ARGUMENT");
    };
    let verified_plaintext = checksum(body, "plaintextCrc32c", &plaintext);
    let verified_aad = checksum(body, "additionalAuthenticatedDataCrc32c", &aad);
    if verified_plaintext == Some(false) || verified_aad == Some(false) {
        return error("INVALID_ARGUMENT");
    }
    let version = &s.versions[s.primary];
    if version.state != "ENABLED" {
        return error("FAILED_PRECONDITION");
    }
    let aad = if s.ignore_aad { Vec::new() } else { aad };
    let token = seal_token(&version.key, "gcp", &aad, &plaintext).unwrap();
    let ciphertext = format!("{}:{token}", s.primary).into_bytes();
    let name = if s.foreign_version_name {
        "projects/other/locations/global/keyRings/grdr/cryptoKeys/root/cryptoKeyVersions/1".into()
    } else {
        version_name(s.primary)
    };
    ok(json!({
        "name": name,
        "ciphertext": B64.encode(&ciphertext),
        "ciphertextCrc32c": reply_crc(s, &ciphertext),
        "verifiedPlaintextCrc32c": verified_plaintext == Some(true),
        "verifiedAdditionalAuthenticatedDataCrc32c": verified_aad == Some(true),
        "protectionLevel": "SOFTWARE",
    }))
}

fn decrypt(s: &GcpKeyState, body: &Value) -> Reply {
    let (Some(ciphertext), Some(aad)) = (
        bytes(body, "ciphertext"),
        bytes(body, "additionalAuthenticatedData"),
    ) else {
        return error("INVALID_ARGUMENT");
    };
    if checksum(body, "ciphertextCrc32c", &ciphertext) == Some(false)
        || checksum(body, "additionalAuthenticatedDataCrc32c", &aad) == Some(false)
    {
        return error("INVALID_ARGUMENT");
    }
    let Some((index, token)) = std::str::from_utf8(&ciphertext)
        .ok()
        .and_then(|c| c.split_once(':'))
    else {
        return error("INVALID_ARGUMENT");
    };
    let Some((index, version)) = index
        .parse::<usize>()
        .ok()
        .and_then(|i| s.versions.get(i).map(|v| (i, v)))
    else {
        return error("INVALID_ARGUMENT");
    };
    if version.state != "ENABLED" {
        return error("FAILED_PRECONDITION");
    }
    let aad = if s.ignore_aad { Vec::new() } else { aad };
    match open_token(&version.key, "gcp", &aad, token) {
        Ok(plain) => ok(json!({
            "plaintext": B64.encode(&*plain),
            "plaintextCrc32c": reply_crc(s, &plain),
            "usedPrimary": index == s.primary,
        })),
        Err(_) => error("INVALID_ARGUMENT"),
    }
}

/// A missing base64 field is empty, as proto3 JSON omits empty bytes.
fn bytes(body: &Value, field: &str) -> Option<Vec<u8>> {
    match body.get(field) {
        None => Some(Vec::new()),
        Some(v) => B64.decode(v.as_str()?).ok(),
    }
}

/// `Some(matches)` when the request carries the checksum, `None` when it does not.
fn checksum(body: &Value, field: &str, data: &[u8]) -> Option<bool> {
    let sent = body.get(field)?.as_str()?.parse::<u32>().ok()?;
    Some(sent == crc32c(data))
}

fn reply_crc(s: &GcpKeyState, data: &[u8]) -> String {
    let crc = crc32c(data);
    let crc = if s.corrupt_reply_crc { crc ^ 1 } else { crc };
    crc.to_string()
}

fn ok(body: Value) -> Reply {
    Reply::Json {
        status: 200,
        content_type: "application/json",
        body,
    }
}

pub fn error(status: &str) -> Reply {
    let code = match status {
        "NOT_FOUND" => 404,
        "PERMISSION_DENIED" => 403,
        "UNAUTHENTICATED" => 401,
        "RESOURCE_EXHAUSTED" => 429,
        "UNAVAILABLE" => 503,
        _ => 400,
    };
    Reply::Json {
        status: code,
        content_type: "application/json",
        body: json!({ "error": {
            "code": code,
            "message": "untrusted service text",
            "status": status,
        }}),
    }
}

fn fault_reply(fault: Fault) -> Reply {
    match fault {
        Fault::Error(status) => error(status),
        Fault::Drop => Reply::Drop,
        Fault::Hang => Reply::Hang(Duration::from_secs(5)),
    }
}
