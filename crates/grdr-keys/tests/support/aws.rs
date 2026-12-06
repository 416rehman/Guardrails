// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AWS KMS on the wire (`awsJson1_1`, `X-Amz-Target: TrentService.<Operation>`), answering
//! as the service documents: `__type` exception names, epoch-second timestamps, paginated
//! `ListKeyRotations`, and on-demand rotations that finish some time after
//! `RotateKeyOnDemand` returns and refuse a second one with `ConflictException` meanwhile.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use url::Url;

use aws_sdk_kms::config::{Credentials, SharedCredentialsProvider};
use grdr_crypto::{AeadKey, open_token, seal_token};
use grdr_keys::{AwsKeyInfo, AwsKms, AwsSdkKms};

use super::cloud::{Fault, fast_rotation, wire_limits};
use super::wire::{Reply, Request, WireServer};

pub const AWS_KEY_ARN: &str =
    "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const KEY_ID: &str = "1234abcd-12ab-34cd-56ef-1234567890ab";
const JSON_1_1: &str = "application/x-amz-json-1.1";
/// Requests a started rotation stays in progress before it completes.
const ROTATION_POLLS: u32 = 2;
const EPOCH_SECONDS: f64 = 1.8e9;

pub struct AwsKeyState {
    materials: Vec<AeadKey>,
    pub info: AwsKeyInfo,
    /// Requests left before the started rotation completes.
    pending: Option<u32>,
    pub stall_rotation: bool,
    /// Every call answers this, as when credentials expire or the network drops.
    pub answer_all: Option<Fault>,
    /// Only `Encrypt`, `Decrypt` and `RotateKeyOnDemand` answer this; `DescribeKey` still
    /// reports the key's real state.
    pub answer_crypto: Option<Fault>,
    pub ignore_context: bool,
    /// Every encryption context the key saw, as CloudTrail records it.
    pub contexts: Vec<BTreeMap<String, String>>,
}

/// AWS KMS with one symmetric key behind a loopback endpoint. Cloning shares the key, so a
/// test can disable it under a running back end.
#[derive(Clone)]
pub struct AwsKmsService {
    pub state: Arc<Mutex<AwsKeyState>>,
    url: Url,
}

impl AwsKmsService {
    pub fn new() -> Self {
        let state = Arc::new(Mutex::new(AwsKeyState {
            materials: vec![AeadKey::generate().unwrap()],
            info: AwsKeyInfo {
                arn: AWS_KEY_ARN.into(),
                key_spec: "SYMMETRIC_DEFAULT".into(),
                key_usage: "ENCRYPT_DECRYPT".into(),
                key_state: "Enabled".into(),
            },
            pending: None,
            stall_rotation: false,
            answer_all: None,
            answer_crypto: None,
            ignore_context: false,
            contexts: Vec::new(),
        }));
        let shared = state.clone();
        let server = WireServer::start(Arc::new(move |req| handle(&shared, req)));
        Self {
            state,
            url: server.url,
        }
    }

    pub fn with(&self, change: impl FnOnce(&mut AwsKeyState)) {
        change(&mut self.state.lock().unwrap());
    }

    pub fn set_state(&self, state: &str) {
        self.with(|s| s.info.key_state = state.into());
    }

    /// The shipped back end over the AWS SDK, pointed at this service.
    pub fn port(&self) -> AwsKms<AwsSdkKms> {
        self.port_for(AWS_KEY_ARN)
    }

    pub fn port_for(&self, key_arn: &str) -> AwsKms<AwsSdkKms> {
        let credentials = Credentials::new("test-access-key", "test-secret", None, None, "test");
        self.port_with_for(key_arn, SharedCredentialsProvider::new(credentials))
    }

    pub fn port_with(&self, credentials: SharedCredentialsProvider) -> AwsKms<AwsSdkKms> {
        self.port_with_for(AWS_KEY_ARN, credentials)
    }

    fn port_with_for(
        &self,
        key_arn: &str,
        credentials: SharedCredentialsProvider,
    ) -> AwsKms<AwsSdkKms> {
        let api =
            AwsSdkKms::with_credentials(key_arn, Some(&self.url), &wire_limits(), credentials)
                .unwrap();
        AwsKms::new(api, key_arn, fast_rotation()).unwrap()
    }
}

impl AwsKeyState {
    fn usable(&self) -> Result<(), &'static str> {
        match self.info.key_state.as_str() {
            "Enabled" => Ok(()),
            "Disabled" => Err("DisabledException"),
            _ => Err("KMSInvalidStateException"),
        }
    }

    fn aad(&self, context: &BTreeMap<String, String>) -> Vec<u8> {
        if self.ignore_context {
            return Vec::new();
        }
        format!("{context:?}").into_bytes()
    }

    /// Time passes with every request: a started rotation completes after
    /// `ROTATION_POLLS` further requests, unless it is stalled.
    fn tick(&mut self) {
        match self.pending {
            Some(0) if !self.stall_rotation => {
                self.materials.push(AeadKey::generate().unwrap());
                self.pending = None;
            }
            Some(left) => self.pending = Some(left.saturating_sub(1)),
            None => {}
        }
    }
}

fn handle(state: &Mutex<AwsKeyState>, req: &Request) -> Reply {
    let op = req
        .header("x-amz-target")
        .and_then(|t| t.strip_prefix("TrentService."))
        .unwrap_or_default()
        .to_owned();
    let body = req.json();
    let mut s = state.lock().unwrap();
    s.tick();
    if let Some(fault) = s.answer_all {
        return fault_reply(fault);
    }
    if body["KeyId"] != AWS_KEY_ARN {
        return error("NotFoundException");
    }
    if matches!(op.as_str(), "Encrypt" | "Decrypt" | "RotateKeyOnDemand") {
        if let Some(fault) = s.answer_crypto {
            return fault_reply(fault);
        }
        if let Err(code) = s.usable() {
            return error(code);
        }
    }
    match op.as_str() {
        "DescribeKey" => ok(json!({ "KeyMetadata": {
            "KeyId": KEY_ID,
            "Arn": s.info.arn,
            "KeySpec": s.info.key_spec,
            "KeyUsage": s.info.key_usage,
            "KeyState": s.info.key_state,
            "Enabled": s.info.key_state == "Enabled",
        }})),
        "Encrypt" => {
            let context = context(&body);
            let aad = s.aad(&context);
            s.contexts.push(context);
            let plaintext = B64.decode(body["Plaintext"].as_str().unwrap()).unwrap();
            let token = seal_token(s.materials.last().unwrap(), "aws", &aad, &plaintext).unwrap();
            let blob = format!("{}:{token}", s.materials.len());
            ok(json!({
                "CiphertextBlob": B64.encode(blob),
                "KeyId": AWS_KEY_ARN,
                "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
            }))
        }
        "Decrypt" => decrypt(&s, &body),
        "RotateKeyOnDemand" => {
            if s.pending.is_some() {
                return error("ConflictException");
            }
            s.pending = Some(ROTATION_POLLS);
            ok(json!({ "KeyId": AWS_KEY_ARN }))
        }
        "GetKeyRotationStatus" => {
            let mut status = json!({ "KeyId": AWS_KEY_ARN, "KeyRotationEnabled": false });
            if s.pending.is_some() {
                status["OnDemandRotationStartDate"] = json!(EPOCH_SECONDS);
            }
            ok(status)
        }
        "ListKeyRotations" => list_rotations(&s, &body),
        _ => error("UnsupportedOperationException"),
    }
}

fn decrypt(s: &AwsKeyState, body: &Value) -> Reply {
    let invalid = || error("InvalidCiphertextException");
    let Some(blob) = body["CiphertextBlob"]
        .as_str()
        .and_then(|b| B64.decode(b).ok())
        .and_then(|b| String::from_utf8(b).ok())
    else {
        return invalid();
    };
    let Some((version, token)) = blob.split_once(':') else {
        return invalid();
    };
    let Some(key) = version
        .parse::<usize>()
        .ok()
        .and_then(|v| v.checked_sub(1))
        .and_then(|i| s.materials.get(i))
    else {
        return invalid();
    };
    match open_token(key, "aws", &s.aad(&context(body)), token) {
        Ok(plain) => ok(json!({
            "Plaintext": B64.encode(&*plain),
            "KeyId": AWS_KEY_ARN,
            "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
        })),
        Err(_) => invalid(),
    }
}

/// One rotation per page, so the SDK paginator follows `NextMarker`.
fn list_rotations(s: &AwsKeyState, body: &Value) -> Reply {
    let completed = s.materials.len().saturating_sub(1);
    let at = body["Marker"]
        .as_str()
        .and_then(|m| m.parse::<usize>().ok())
        .unwrap_or(0);
    if at >= completed {
        return ok(json!({ "Rotations": [], "Truncated": false }));
    }
    let mut page = json!({
        "Rotations": [{
            "KeyId": AWS_KEY_ARN,
            "RotationDate": EPOCH_SECONDS,
            "RotationType": "ON_DEMAND",
        }],
        "Truncated": at + 1 < completed,
    });
    if at + 1 < completed {
        page["NextMarker"] = json!((at + 1).to_string());
    }
    ok(page)
}

fn context(body: &Value) -> BTreeMap<String, String> {
    body["EncryptionContext"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

fn ok(body: Value) -> Reply {
    Reply::Json {
        status: 200,
        content_type: JSON_1_1,
        body,
    }
}

pub fn error(code: &str) -> Reply {
    Reply::Json {
        status: 400,
        content_type: JSON_1_1,
        body: json!({
            "__type": format!("com.amazonaws.kms#{code}"),
            "message": "untrusted service text",
        }),
    }
}

fn fault_reply(fault: Fault) -> Reply {
    match fault {
        Fault::Error(code) => error(code),
        Fault::Drop => Reply::Drop,
        Fault::Hang => Reply::Hang(Duration::from_secs(5)),
    }
}
