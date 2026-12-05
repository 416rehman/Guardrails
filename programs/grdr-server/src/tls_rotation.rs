// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The device listener serves `tls.cert_file` until the devices that pin it accept the key of the
//! certificate staged in `tls.next_cert_file`. Both stay on disk, so a restarted or added replica
//! serves the same key; the decision to switch lives in the shared store and reaches every
//! replica. Check-in replies publish the serving key and, while it waits, the staged one.

use std::sync::Mutex;
use std::time::Instant;

use x509_parser::{certificate::X509Certificate, prelude::FromDer as _};

use crate::store::tls_pins::RotationProgress;

/// The public key of a server certificate, as devices pin it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CertificateKey {
    pub(crate) pin: String,
    pub(crate) not_after_unix_s: i64,
}

/// A decided switch from the serving key to the staged one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenSwitch {
    pub(crate) from: String,
    pub(crate) to: String,
}

/// The keys in the listener's certificate files and which one it serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ServedKeys {
    /// One key; nothing is staged.
    Single(CertificateKey),
    /// The current key is served while the staged key waits for the devices.
    Staged {
        serving: CertificateKey,
        next: CertificateKey,
    },
    /// The staged key is served; the current files are kept only until they are replaced.
    Switched {
        from: CertificateKey,
        serving: CertificateKey,
    },
}

/// Which certificate files the listener serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Choice {
    Current,
    Next,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedProgress {
    pub(crate) at: Instant,
    pub(crate) progress: RotationProgress,
}

#[derive(Debug, Default)]
struct RotationState {
    keys: Option<ServedKeys>,
    open: Option<OpenSwitch>,
    /// A switch whose staged key left the files, to be dropped from the shared store.
    withdrawn: Option<OpenSwitch>,
    progress: Option<CachedProgress>,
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

impl ServedKeys {
    pub(crate) fn serving(&self) -> &CertificateKey {
        match self {
            Self::Single(serving)
            | Self::Staged { serving, .. }
            | Self::Switched { serving, .. } => serving,
        }
    }

    /// The pins a check-in reply publishes: the serving key, then the staged one.
    fn published(&self) -> Vec<String> {
        match self {
            Self::Single(serving) | Self::Switched { serving, .. } => vec![serving.pin.clone()],
            Self::Staged { serving, next } => vec![serving.pin.clone(), next.pin.clone()],
        }
    }
}

impl TlsRotation {
    /// Decides which certificate files the listener serves and records the outcome. The staged
    /// key is served once its switch is open, or at once when the current certificate has
    /// expired, since an expired certificate reaches no device anyway.
    pub(crate) fn choose(
        &self,
        current: &CertificateKey,
        next: Option<&CertificateKey>,
        now_unix_s: i64,
    ) -> Choice {
        let Ok(mut state) = self.state.lock() else {
            return Choice::Current;
        };
        let (keys, choice) = match next.filter(|next| next.pin != current.pin) {
            None => {
                if state
                    .open
                    .as_ref()
                    .is_some_and(|open| open.from == current.pin)
                {
                    state.withdrawn = state.open.take();
                }
                (ServedKeys::Single(current.clone()), Choice::Current)
            }
            Some(next) => {
                let open = state
                    .open
                    .as_ref()
                    .is_some_and(|open| open.from == current.pin && open.to == next.pin);
                if open || current.not_after_unix_s <= now_unix_s {
                    (
                        ServedKeys::Switched {
                            from: current.clone(),
                            serving: next.clone(),
                        },
                        Choice::Next,
                    )
                } else {
                    (
                        ServedKeys::Staged {
                            serving: current.clone(),
                            next: next.clone(),
                        },
                        Choice::Current,
                    )
                }
            }
        };
        if state.keys.as_ref() != Some(&keys) {
            state.progress = None;
        }
        state.keys = Some(keys);
        choice
    }

    /// Forgets the keys, for a certificate whose key could not be read.
    pub(crate) fn clear(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.keys = None;
            state.progress = None;
        }
    }

    /// Takes the switch decided in the shared store.
    pub(crate) fn set_open(&self, open: Option<OpenSwitch>) {
        if let Ok(mut state) = self.state.lock() {
            state.open = open;
        }
    }

    pub(crate) fn take_withdrawn(&self) -> Option<OpenSwitch> {
        self.state
            .lock()
            .ok()
            .and_then(|mut state| state.withdrawn.take())
    }

    pub(crate) fn keys(&self) -> Option<ServedKeys> {
        self.state.lock().ok().and_then(|state| state.keys.clone())
    }

    /// The pins a check-in reply publishes: the serving key, then the staged one.
    pub fn published_pins(&self) -> Vec<String> {
        self.keys().map(|keys| keys.published()).unwrap_or_default()
    }

    /// The serving and the staged pin while a key waits.
    pub(crate) fn staged(&self) -> Option<(String, String)> {
        match self.keys()? {
            ServedKeys::Staged { serving, next } => Some((serving.pin, next.pin)),
            ServedKeys::Single(_) | ServedKeys::Switched { .. } => None,
        }
    }

    pub(crate) fn cached_progress(&self, max_age_ms: u64) -> Option<RotationProgress> {
        let state = self.state.lock().ok()?;
        let cached = state.progress.as_ref()?;
        let age_ms = u64::try_from(cached.at.elapsed().as_millis()).unwrap_or(u64::MAX);
        (age_ms < max_age_ms).then(|| cached.progress.clone())
    }

    pub(crate) fn cache_progress(&self, progress: &RotationProgress) {
        if let Ok(mut state) = self.state.lock() {
            state.progress = Some(CachedProgress {
                at: Instant::now(),
                progress: progress.clone(),
            });
        }
    }

    pub(crate) fn forget_progress(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.progress = None;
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

    fn open(from: char, to: char) -> Option<OpenSwitch> {
        Some(OpenSwitch {
            from: from.to_string().repeat(64),
            to: to.to_string().repeat(64),
        })
    }

    #[test]
    fn a_staged_key_waits_and_is_published_until_its_switch_opens() {
        let rotation = TlsRotation::default();
        let (a, b) = (key('a', 2_000), key('b', 3_000));
        assert_eq!(rotation.choose(&a, None, 1_000), Choice::Current);
        assert_eq!(rotation.published_pins(), vec!["a".repeat(64)]);

        assert_eq!(rotation.choose(&a, Some(&b), 1_000), Choice::Current);
        assert_eq!(
            rotation.published_pins(),
            vec!["a".repeat(64), "b".repeat(64)]
        );
        rotation.set_open(open('a', 'c'));
        assert_eq!(rotation.choose(&a, Some(&b), 1_000), Choice::Current);
        rotation.set_open(open('b', 'a'));
        assert_eq!(
            rotation.choose(&a, Some(&b), 1_000),
            Choice::Current,
            "a switch in the other direction does not open this one"
        );

        rotation.set_open(open('a', 'b'));
        assert_eq!(rotation.choose(&a, Some(&b), 1_000), Choice::Next);
        assert_eq!(rotation.published_pins(), vec!["b".repeat(64)]);
        assert_eq!(rotation.staged(), None);
    }

    #[test]
    fn the_same_key_staged_or_an_expired_current_certificate_needs_no_wait() {
        let rotation = TlsRotation::default();
        let a = key('a', 2_000);
        assert_eq!(
            rotation.choose(&a, Some(&key('a', 9_000)), 1_000),
            Choice::Current
        );
        assert_eq!(rotation.published_pins(), vec!["a".repeat(64)]);
        assert_eq!(
            rotation.choose(&a, Some(&key('b', 9_000)), 2_000),
            Choice::Next
        );
    }
}
