// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The device listener changes the key behind its certificate only once the devices that pin it
//! accept the new key. Check-in replies publish the serving key and the waiting one; the gate
//! opens on confirmations, an Operator's approval, or the expiry of the certificate being served.

use std::sync::Mutex;

use x509_parser::{certificate::X509Certificate, prelude::FromDer as _};

/// The public key of a server certificate, as devices pin it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CertificateKey {
    pub(crate) pin: String,
    pub(crate) not_after_unix_s: i64,
}

/// What the listener does with a certificate read from disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    Serve,
    Wait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SwitchGate {
    Waiting,
    Open,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NextKey {
    pin: String,
    gate: SwitchGate,
}

#[derive(Debug, Default)]
struct RotationState {
    serving: Option<CertificateKey>,
    next: Option<NextKey>,
}

/// Shared between the device listener and the application state.
#[derive(Debug, Default)]
pub struct TlsRotation {
    state: Mutex<RotationState>,
}

impl CertificateKey {
    /// The SHA-256 hash of the leaf's `SubjectPublicKeyInfo` and its expiry.
    pub(crate) fn of_leaf(der: &[u8]) -> Result<Self, String> {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|err| format!("server certificate is not valid X.509: {err}"))?;
        Ok(Self {
            pin: grdr_crypto::sha256_hex(cert.tbs_certificate.subject_pki.raw),
            not_after_unix_s: cert.validity().not_after.timestamp(),
        })
    }
}

impl TlsRotation {
    /// The pins a check-in reply publishes: the serving key, then the waiting one.
    pub fn published_pins(&self) -> Vec<String> {
        let Ok(state) = self.state.lock() else {
            return Vec::new();
        };
        state
            .serving
            .iter()
            .map(|key| key.pin.clone())
            .chain(state.next.iter().map(|next| next.pin.clone()))
            .collect()
    }

    pub(crate) fn serving_pin(&self) -> Option<String> {
        self.state
            .lock()
            .ok()
            .and_then(|state| state.serving.as_ref().map(|key| key.pin.clone()))
    }

    pub(crate) fn next_pin(&self) -> Option<String> {
        self.state
            .lock()
            .ok()
            .and_then(|state| state.next.as_ref().map(|next| next.pin.clone()))
    }

    /// Records the key the listener serves now; nothing waits any more.
    pub(crate) fn serve(&self, key: CertificateKey) {
        if let Ok(mut state) = self.state.lock() {
            state.serving = Some(key);
            state.next = None;
        }
    }

    /// Decides whether the listener may serve `candidate`. A new key waits, and is published,
    /// until the gate opens or the certificate being served has expired, since an expired
    /// certificate reaches no device anyway.
    pub(crate) fn admit(&self, candidate: &CertificateKey, now_unix_s: i64) -> Admission {
        let Ok(mut state) = self.state.lock() else {
            return Admission::Wait;
        };
        let Some(serving) = state.serving.as_ref() else {
            return Admission::Serve;
        };
        if serving.pin == candidate.pin || serving.not_after_unix_s <= now_unix_s {
            return Admission::Serve;
        }
        match state.next.as_ref() {
            Some(next) if next.pin == candidate.pin => match next.gate {
                SwitchGate::Open => Admission::Serve,
                SwitchGate::Waiting => Admission::Wait,
            },
            _ => {
                state.next = Some(NextKey {
                    pin: candidate.pin.clone(),
                    gate: SwitchGate::Waiting,
                });
                Admission::Wait
            }
        }
    }

    /// Opens the gate for `pin` if it is still the key that waits.
    pub(crate) fn open(&self, pin: &str) {
        if let Ok(mut state) = self.state.lock()
            && let Some(next) = state.next.as_mut()
            && next.pin == pin
        {
            next.gate = SwitchGate::Open;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(pin: char, not_after_unix_s: i64) -> CertificateKey {
        CertificateKey {
            pin: pin.to_string().repeat(64),
            not_after_unix_s,
        }
    }

    #[test]
    fn a_new_key_waits_and_is_published_until_its_gate_opens() {
        let rotation = TlsRotation::default();
        assert_eq!(rotation.admit(&key('a', 2_000), 1_000), Admission::Serve);
        rotation.serve(key('a', 2_000));
        assert_eq!(rotation.published_pins(), vec!["a".repeat(64)]);

        assert_eq!(rotation.admit(&key('b', 3_000), 1_000), Admission::Wait);
        assert_eq!(
            rotation.published_pins(),
            vec!["a".repeat(64), "b".repeat(64)]
        );
        rotation.open(&"c".repeat(64));
        assert_eq!(rotation.admit(&key('b', 3_000), 1_000), Admission::Wait);

        rotation.open(&"b".repeat(64));
        assert_eq!(rotation.admit(&key('b', 3_000), 1_000), Admission::Serve);
        rotation.serve(key('b', 3_000));
        assert_eq!(rotation.published_pins(), vec!["b".repeat(64)]);
        assert_eq!(rotation.next_pin(), None);
    }

    #[test]
    fn a_renewal_with_the_same_key_or_an_expired_serving_certificate_switches_at_once() {
        let rotation = TlsRotation::default();
        rotation.serve(key('a', 2_000));
        assert_eq!(rotation.admit(&key('a', 9_000), 1_000), Admission::Serve);
        assert_eq!(rotation.admit(&key('b', 9_000), 2_000), Admission::Serve);
    }

    #[test]
    fn a_different_waiting_key_restarts_the_wait() {
        let rotation = TlsRotation::default();
        rotation.serve(key('a', 2_000));
        assert_eq!(rotation.admit(&key('b', 3_000), 1_000), Admission::Wait);
        rotation.open(&"b".repeat(64));
        assert_eq!(rotation.admit(&key('c', 3_000), 1_000), Admission::Wait);
        assert_eq!(rotation.next_pin(), Some("c".repeat(64)));
    }
}
