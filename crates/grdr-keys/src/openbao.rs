// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `kms`/OpenBao Transit root key back end (also speaks to HashiCorp Vault Transit).
//! Encrypt, decrypt and rotate run against a Transit key; the key never leaves OpenBao.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

use grdr_ports::{KeyBackendKind, KeyError, KeyFailure, KeyPort, SecretBytes, WrappedRootSecret};

use crate::foreign_key;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitMethod {
    Get,
    Post,
}

/// One Transit API answer: HTTP status and parsed JSON body (`Value::Null` when empty).
#[derive(Debug, Clone, PartialEq)]
pub struct TransitReply {
    pub status: u16,
    pub body: Value,
}

/// Carries Transit API calls. `path` is relative to `/v1/`. A transport error (no route,
/// timeout, TLS failure) is reported as `KeyFailure::Unavailable`.
pub trait TransitTransport: Send + Sync {
    fn call(
        &self,
        method: TransitMethod,
        path: &str,
        body: Option<&Value>,
    ) -> Result<TransitReply, KeyError>;
}

pub struct OpenBaoTransit<T: TransitTransport> {
    transport: T,
    mount: String,
    key_name: String,
    key_ref: String,
}

impl<T: TransitTransport> OpenBaoTransit<T> {
    pub fn new(
        transport: T,
        namespace: Option<&str>,
        mount: &str,
        key_name: &str,
    ) -> Result<Self, KeyError> {
        for (field, value) in [("mount", mount), ("key_name", key_name)] {
            if !is_path_segment(value) {
                return Err(KeyError::invalid(
                    format!("OpenBao Transit {field} `{value}` is not a plain path segment."),
                    "Use letters, digits, `-`, `_` or `.` only.",
                ));
            }
        }
        let ns = namespace.unwrap_or("root").trim_matches('/');
        Ok(Self {
            transport,
            mount: mount.into(),
            key_name: key_name.into(),
            key_ref: format!("openbao:{ns}/{mount}/{key_name}"),
        })
    }

    fn post(&self, op: &str, body: &Value) -> Result<Value, KeyError> {
        let path = format!("{}/{op}/{}", self.mount, self.key_name);
        let reply = self
            .transport
            .call(TransitMethod::Post, &path, Some(body))?;
        check(reply)
    }
}

impl<T: TransitTransport> KeyPort for OpenBaoTransit<T> {
    fn backend(&self) -> KeyBackendKind {
        KeyBackendKind::OpenbaoTransit
    }

    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn root_wrap(&self, aad: &[u8], secret: &[u8]) -> Result<WrappedRootSecret, KeyError> {
        let body = json!({
            "plaintext": B64.encode(secret),
            "associated_data": B64.encode(aad),
        });
        let data = self.post("encrypt", &body)?;
        let ciphertext = str_field(&data, "ciphertext")?;
        Ok(WrappedRootSecret {
            backend: KeyBackendKind::OpenbaoTransit,
            key_ref: self.key_ref.clone(),
            ciphertext: ciphertext.into(),
        })
    }

    fn root_unwrap(
        &self,
        aad: &[u8],
        wrapped: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        if wrapped.backend != KeyBackendKind::OpenbaoTransit || wrapped.key_ref != self.key_ref {
            return Err(foreign_key());
        }
        let body = json!({
            "ciphertext": wrapped.ciphertext,
            "associated_data": B64.encode(aad),
        });
        let data = self.post("decrypt", &body)?;
        let plaintext = str_field(&data, "plaintext")?;
        B64.decode(plaintext.as_bytes())
            .map(SecretBytes::new)
            .map_err(|_| malformed_reply("plaintext is not base64"))
    }

    fn rotate_root(&self) -> Result<u32, KeyError> {
        let key_path = format!("{}/keys/{}", self.mount, self.key_name);
        let rotate = self.transport.call(
            TransitMethod::Post,
            &format!("{key_path}/rotate"),
            Some(&json!({})),
        )?;
        check(rotate)?;
        let data = check(self.transport.call(TransitMethod::Get, &key_path, None)?)?;
        data.get("latest_version")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| malformed_reply("missing latest_version"))
    }
}

/// Maps a Transit answer to its `data` member or to a classified failure.
pub(crate) fn check(reply: TransitReply) -> Result<Value, KeyError> {
    if (200..300).contains(&reply.status) {
        return Ok(reply.body.get("data").cloned().unwrap_or(Value::Null));
    }
    let detail = reply
        .body
        .get("errors")
        .and_then(Value::as_array)
        .map(|errs| {
            errs.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("; ")
        })
        .unwrap_or_default();
    let failure = classify(reply.status, &detail.to_ascii_lowercase());
    let message = format!("OpenBao Transit answered HTTP {}.", reply.status);
    Err(match failure {
        KeyFailure::Unavailable => KeyError::unavailable(
            message,
            "Check that OpenBao is reachable and unsealed; the server retries.",
        ),
        KeyFailure::Denied => KeyError::denied(
            message,
            "The Transit key or token was revoked, deleted or lacks permission; restore access.",
        ),
        KeyFailure::Integrity => KeyError::integrity(
            message,
            "Check that the record belongs to this organisation and was not altered.",
        ),
        KeyFailure::Invalid => KeyError::invalid(
            format!("{message} {detail}"),
            "Check the OpenBao Transit mount, key name and key type (aes256-gcm96).",
        ),
    })
}

fn classify(status: u16, detail: &str) -> KeyFailure {
    const INTEGRITY: &[&str] = &[
        "message authentication failed",
        "invalid ciphertext",
        "invalid version",
        "unable to decode",
    ];
    const DENIED: &[&str] = &["disallowed", "not found", "deleted", "disabled"];
    match status {
        401 | 403 | 404 => KeyFailure::Denied,
        429 | 500..=599 => KeyFailure::Unavailable,
        400 if INTEGRITY.iter().any(|m| detail.contains(m)) => KeyFailure::Integrity,
        400 if DENIED.iter().any(|m| detail.contains(m)) => KeyFailure::Denied,
        _ => KeyFailure::Invalid,
    }
}

fn str_field<'a>(data: &'a Value, field: &str) -> Result<&'a str, KeyError> {
    data.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| malformed_reply(&format!("missing {field}")))
}

fn malformed_reply(detail: &str) -> KeyError {
    KeyError::unavailable(
        format!("OpenBao Transit reply was malformed: {detail}."),
        "Check that the address points at OpenBao or Vault Transit.",
    )
}

fn is_path_segment(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_transit_failures() {
        assert_eq!(classify(503, "vault is sealed"), KeyFailure::Unavailable);
        assert_eq!(classify(429, ""), KeyFailure::Unavailable);
        assert_eq!(classify(403, "permission denied"), KeyFailure::Denied);
        assert_eq!(
            classify(400, "cipher: message authentication failed"),
            KeyFailure::Integrity
        );
        assert_eq!(
            classify(
                400,
                "ciphertext or signature version is disallowed by policy"
            ),
            KeyFailure::Denied
        );
        assert_eq!(classify(400, "unsupported key type"), KeyFailure::Invalid);
    }

    #[test]
    fn rejects_mounts_that_escape_the_path() {
        assert!(!is_path_segment("../sys"));
        assert!(!is_path_segment("transit/keys"));
        assert!(!is_path_segment(""));
        assert!(is_path_segment("transit"));
    }
}
