// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `kms`/OpenBao Transit root key back end (also speaks to HashiCorp Vault Transit).
//! Encrypt, decrypt and rotate run against a Transit key; the key never leaves OpenBao.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

use grdr_ports::{KeyBackendKind, KeyError, KeyFailure, KeyPort, SecretBytes, WrappedRootSecret};

use crate::cipher::AesKey;
use crate::foreign_key_error;

/// Transit key types that authenticate `associated_data`; any other type would silently drop
/// the organisation and version binding.
const AEAD_KEY_TYPES: &[&str] = &["aes256-gcm96", "chacha20-poly1305"];
/// Key settings that must be off so the root key cannot leave OpenBao or be deleted by a
/// token that can only encrypt and decrypt.
const MUST_BE_FALSE: &[&str] = &["exportable", "allow_plaintext_backup", "deletion_allowed"];
const PROBE_AAD: &[u8] = b"grdr.keys.openbao.probe.v1\0a";
const PROBE_OTHER_AAD: &[u8] = b"grdr.keys.openbao.probe.v1\0b";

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

    /// Checks the Transit key before first use: an AEAD key type, no export, no plaintext
    /// backup, no deletion; then proves with a probe that a wrap under one associated data
    /// does not open under another.
    pub fn verify(&self) -> Result<(), KeyError> {
        let key_path = format!("{}/keys/{}", self.mount, self.key_name);
        let data = check(self.transport.call(TransitMethod::Get, &key_path, None)?)?;
        let key_type = data.get("type").and_then(Value::as_str).unwrap_or_default();
        if !AEAD_KEY_TYPES.contains(&key_type) {
            return Err(unsafe_key(
                "is not an AEAD key type, so associated data would be ignored",
            ));
        }
        for flag in MUST_BE_FALSE {
            if data.get(*flag).and_then(Value::as_bool) != Some(false) {
                return Err(unsafe_key(&format!("does not have {flag} turned off")));
            }
        }
        let probe = AesKey::generate()
            .map_err(|_| KeyError::unavailable("No entropy for a probe.", "Retry."))?;
        let wrapped = self.root_wrap(PROBE_AAD, probe.expose())?;
        if self.root_unwrap(PROBE_AAD, &wrapped)?.expose() != probe.expose() {
            return Err(unsafe_key("did not return the probe it encrypted"));
        }
        match self.root_unwrap(PROBE_OTHER_AAD, &wrapped) {
            Err(e) if e.failure == KeyFailure::Integrity => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(unsafe_key("ignores associated data")),
        }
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
            return Err(foreign_key_error());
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

/// Maps a Transit answer to its `data` member or to a classified failure. The server's
/// `errors` text only drives classification; it is untrusted and never enters a message.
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
            "Check that OpenBao is reachable and unsealed and that the server's token is valid \
             and allowed to use the Transit key; the server retries.",
        ),
        KeyFailure::Denied => KeyError::denied(
            message,
            "The Transit key was deleted or disabled for decryption; restore it.",
        ),
        KeyFailure::Integrity => KeyError::integrity(
            message,
            "Check that the record belongs to this organisation and was not altered.",
        ),
        KeyFailure::Invalid => KeyError::invalid(
            message,
            "Check the OpenBao Transit mount, key name and key type (aes256-gcm96).",
        ),
    })
}

/// `Denied` is kept for answers about the key itself (deleted, or decryption disabled for the
/// version), the only failures that can come from a key owner revoking it. Token and
/// permission failures (401, 403) are the server's own credentials, renewed by an agent, so
/// they are transient; 404 is a wrong address, mount or key name.
fn classify(status: u16, detail: &str) -> KeyFailure {
    const INTEGRITY: &[&str] = &[
        "message authentication failed",
        "invalid ciphertext",
        "invalid version",
        "unable to decode",
    ];
    const DENIED: &[&str] = &["disallowed", "not found", "deleted", "disabled"];
    match status {
        401 | 403 | 429 | 500..=599 => KeyFailure::Unavailable,
        404 => KeyFailure::Invalid,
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

fn unsafe_key(detail: &str) -> KeyError {
    KeyError::invalid(
        format!("The OpenBao Transit key {detail}."),
        "Use an aes256-gcm96 key with exportable, allow_plaintext_backup and \
         deletion_allowed all false.",
    )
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
        assert_eq!(classify(403, "permission denied"), KeyFailure::Unavailable);
        assert_eq!(classify(401, ""), KeyFailure::Unavailable);
        assert_eq!(classify(404, ""), KeyFailure::Invalid);
        assert_eq!(
            classify(400, "encryption key not found"),
            KeyFailure::Denied
        );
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
