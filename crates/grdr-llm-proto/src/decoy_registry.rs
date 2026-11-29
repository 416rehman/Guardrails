// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The one decoy credential registry shared by the proxy and the MCP broker.
//!
//! Decoys are held only as keyed digests plus a keyed rolling fingerprint. The caller supplies the
//! keyed digest (it owns the key and the randomness; this crate draws none), and a fingerprint hit
//! counts only when the digest confirms it.

use std::sync::Arc;

use serde_json::Value;

use crate::decoy_scan::{
    DecoyFingerprints, MIN_DECOY_BYTES, collect_strings, json_unescaped_strings, percent_decode,
};

pub const MAX_DECOYS: usize = 1_024;

pub type DecoyDigest = Arc<dyn Fn(&[u8]) -> [u8; 32] + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyRegistryError {
    Full,
    TooShort,
}

#[derive(Clone)]
pub struct DecoyRegistry {
    fingerprints: DecoyFingerprints,
    entries: Vec<DecoyEntry>,
    digest: DecoyDigest,
}

#[derive(Clone)]
struct DecoyEntry {
    id: String,
    digest: [u8; 32],
}

impl std::fmt::Debug for DecoyRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecoyRegistry")
            .field("decoys", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for DecoyRegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full => write!(f, "decoy registry is full ({MAX_DECOYS})"),
            Self::TooShort => write!(f, "decoy is shorter than {MIN_DECOY_BYTES} bytes"),
        }
    }
}

impl DecoyRegistry {
    /// `base_seed` must come from a CSPRNG and `digest` must be a keyed hash.
    #[must_use]
    pub fn new(base_seed: u64, digest: DecoyDigest) -> Self {
        Self {
            fingerprints: DecoyFingerprints::new(base_seed),
            entries: Vec::new(),
            digest,
        }
    }

    pub fn register(&mut self, id: &str, value: &str) -> Result<(), DecoyRegistryError> {
        if self.entries.len() >= MAX_DECOYS {
            return Err(DecoyRegistryError::Full);
        }
        if !self.fingerprints.insert(value.as_bytes()) {
            return Err(DecoyRegistryError::TooShort);
        }
        self.entries.push(DecoyEntry {
            id: id.to_owned(),
            digest: (self.digest)(value.as_bytes()),
        });
        Ok(())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Finds a registered decoy anywhere in `text`, whatever characters surround it.
    #[must_use]
    pub fn find_in_text(&self, text: &str) -> Option<&str> {
        self.scan(text.as_bytes())
    }

    /// Finds a decoy in a request or tool payload: in the raw bytes, and in every JSON string
    /// with its escapes resolved when the payload is JSON of at most `max_json_bytes`.
    #[must_use]
    pub fn find_in_payload(&self, payload: &[u8], max_json_bytes: usize) -> Option<&str> {
        if self.is_empty() {
            return None;
        }
        self.scan(payload).or_else(|| {
            json_unescaped_strings(payload, max_json_bytes)?
                .iter()
                .find_map(|text| self.find_in_uri(text))
        })
    }

    /// Finds a decoy in a URL-like text: as written, percent-decoded, and decoded with `+` as a
    /// space, so a query value or a presigned parameter cannot carry one out.
    #[must_use]
    pub fn find_in_uri(&self, target: &str) -> Option<&str> {
        if self.is_empty() {
            return None;
        }
        self.scan(target.as_bytes())
            .or_else(|| self.scan(&percent_decode(target, false)))
            .or_else(|| self.scan(&percent_decode(target, true)))
    }

    /// Finds a decoy in already parsed tool arguments: in every string and key, and in the
    /// serialised form.
    #[must_use]
    pub fn find_in_value(&self, value: &Value) -> Option<&str> {
        if self.is_empty() {
            return None;
        }
        let mut strings = Vec::new();
        collect_strings(value, 0, &mut strings);
        strings
            .iter()
            .find_map(|text| self.find_in_uri(text))
            .or_else(|| self.scan(value.to_string().as_bytes()))
    }

    fn scan(&self, text: &[u8]) -> Option<&str> {
        self.fingerprints.scan(text, |window| {
            let probe = (self.digest)(window);
            self.entries
                .iter()
                .find(|entry| digests_equal(&probe, &entry.digest))
                .map(|entry| entry.id.as_str())
        })
    }
}

fn digests_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const DECOY: &str = "AIzaSy-decoy/Zm9v+YmFy==";

    fn registry() -> DecoyRegistry {
        let digest: DecoyDigest = Arc::new(|value: &[u8]| {
            let mut out = [0u8; 32];
            for (slot, byte) in out.iter_mut().zip(value.iter().cycle()) {
                *slot = byte.wrapping_mul(31).wrapping_add(7);
            }
            out[31] = u8::try_from(value.len() % 251).unwrap_or(0);
            out
        });
        let mut reg = DecoyRegistry::new(0x1234_5678_9abc_def1, digest);
        reg.register("decoy-1", DECOY).unwrap();
        reg
    }

    #[test]
    fn registration_bounds_are_enforced() {
        let mut reg = registry();
        assert_eq!(
            reg.register("x", "short"),
            Err(DecoyRegistryError::TooShort)
        );
        for n in 1..MAX_DECOYS {
            reg.register(&format!("d{n}"), &format!("decoy-value-{n:08}"))
                .unwrap();
        }
        assert_eq!(
            reg.register("overflow", "decoy-value-overflow"),
            Err(DecoyRegistryError::Full)
        );
    }

    #[test]
    fn finds_decoys_in_text_targets_payloads_and_values() {
        let reg = registry();
        let encoded = DECOY.replace('/', "%2F").replace('+', "%2B");
        assert_eq!(reg.find_in_text(&format!("x {DECOY}.")), Some("decoy-1"));
        assert_eq!(
            reg.find_in_uri(&format!("/p?key={encoded}")),
            Some("decoy-1")
        );
        let body = format!(r#"{{"a":"{}"}}"#, DECOY.replace('/', "\\/"));
        assert_eq!(
            reg.find_in_payload(body.as_bytes(), 1 << 20),
            Some("decoy-1")
        );
        let value = serde_json::json!({ "k": [format!("see {DECOY}")] });
        assert_eq!(reg.find_in_value(&value), Some("decoy-1"));
        assert_eq!(reg.find_in_uri("/p?key=other"), None);
    }
}
