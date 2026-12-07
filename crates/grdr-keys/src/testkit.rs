// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! An in-process OpenBao Transit API for tests (feature `testkit`), so every caller of the
//! `openbao_transit` back end can run it without an OpenBao server.

use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

use grdr_crypto::{AeadKey, open_token, seal_token};
use grdr_ports::KeyError;

use crate::openbao::{TransitMethod, TransitReply, TransitTransport};

const TOKEN_DOMAIN: &str = "t";

/// Answers the Transit calls the back end makes as OpenBao does (`vault:vN:` envelopes,
/// `errors` arrays, 400 on authentication failure) for one key named `grdr-root`.
pub struct TransitServer {
    keys: Mutex<Vec<AeadKey>>,
    /// Answer for `GET transit/keys/grdr-root` besides `latest_version`.
    pub key_info: Mutex<Value>,
    /// Models a server or key type that drops `associated_data`.
    pub ignore_aad: bool,
}

impl TransitServer {
    pub fn new() -> Result<Self, KeyError> {
        Ok(Self {
            keys: Mutex::new(vec![new_key()?]),
            key_info: Mutex::new(json!({
                "type": "aes256-gcm96",
                "exportable": false,
                "allow_plaintext_backup": false,
                "deletion_allowed": false,
            })),
            ignore_aad: false,
        })
    }

    pub fn ignoring_aad() -> Result<Self, KeyError> {
        Ok(Self {
            ignore_aad: true,
            ..Self::new()?
        })
    }
}

impl TransitTransport for TransitServer {
    fn call(
        &self,
        method: TransitMethod,
        path: &str,
        body: Option<&Value>,
    ) -> Result<TransitReply, KeyError> {
        let mut keys = self.keys.lock().map_err(|_| poisoned())?;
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
                let Ok(plain) = B64.decode(field("plaintext")) else {
                    return Ok(err(400, "plaintext is not base64"));
                };
                let Some(key) = keys.last() else {
                    return Ok(err(500, "no key versions"));
                };
                let token =
                    seal_token(key, TOKEN_DOMAIN, &aad, &plain).map_err(|_| sealing_failed())?;
                ok(json!({ "ciphertext": format!("vault:v{}:{token}", keys.len()) }))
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
                match open_token(key, TOKEN_DOMAIN, &aad, &token) {
                    Ok(plain) => ok(json!({ "plaintext": B64.encode(plain) })),
                    Err(_) => err(400, "cipher: message authentication failed"),
                }
            }
            (TransitMethod::Post, "transit/keys/grdr-root/rotate") => {
                keys.push(new_key()?);
                TransitReply {
                    status: 204,
                    body: Value::Null,
                }
            }
            (TransitMethod::Get, "transit/keys/grdr-root") => {
                let mut info = self.key_info.lock().map_err(|_| poisoned())?.clone();
                if let Some(map) = info.as_object_mut() {
                    map.insert("latest_version".into(), json!(keys.len()));
                }
                ok(info)
            }
            _ => err(404, "no handler for route"),
        })
    }
}

fn new_key() -> Result<AeadKey, KeyError> {
    AeadKey::generate().map_err(|_| sealing_failed())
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

fn poisoned() -> KeyError {
    KeyError::unavailable("Test Transit state was poisoned.", "Rerun the test.")
}

fn sealing_failed() -> KeyError {
    KeyError::unavailable("Test Transit could not seal.", "Rerun the test.")
}
