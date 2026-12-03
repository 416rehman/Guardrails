// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Decoy credential detection primitives shared by the proxy and the MCP broker.
//!
//! A decoy is matched as a substring of the inspected text, not as a delimited token, so adjacent
//! characters (JSON escapes, quotes, punctuation, base64 symbols) cannot hide it. A keyed rolling
//! fingerprint selects candidate windows in one pass per registered length. The caller confirms
//! every candidate with its own keyed digest, so the fingerprint never decides a match alone.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserializer;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::strict_json::MAX_JSON_DEPTH;

pub const MIN_DECOY_BYTES: usize = 8;

#[derive(Debug, Clone)]
pub struct DecoyFingerprints {
    base: u64,
    by_len: BTreeMap<usize, BTreeSet<u64>>,
}

impl DecoyFingerprints {
    /// `base_seed` must come from a CSPRNG; this crate does no I/O and draws no entropy.
    #[must_use]
    pub fn new(base_seed: u64) -> Self {
        Self {
            base: base_seed | 1,
            by_len: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_len.is_empty()
    }

    /// Returns `false` and records nothing when `plaintext` is shorter than [`MIN_DECOY_BYTES`].
    pub fn insert(&mut self, plaintext: &[u8]) -> bool {
        if plaintext.len() < MIN_DECOY_BYTES {
            return false;
        }
        let fingerprint = self.fingerprint(plaintext);
        self.by_len
            .entry(plaintext.len())
            .or_default()
            .insert(fingerprint);
        true
    }

    /// Calls `confirm` on every window of a registered length whose fingerprint matches and
    /// returns the first `Some` it yields.
    pub fn scan<T>(&self, text: &[u8], mut confirm: impl FnMut(&[u8]) -> Option<T>) -> Option<T> {
        for (&len, wanted) in &self.by_len {
            if let Some(found) = self.scan_len(text, len, wanted, &mut confirm) {
                return Some(found);
            }
        }
        None
    }

    fn fingerprint(&self, window: &[u8]) -> u64 {
        window.iter().fold(0u64, |acc, &b| {
            acc.wrapping_mul(self.base).wrapping_add(u64::from(b))
        })
    }

    fn scan_len<T>(
        &self,
        text: &[u8],
        len: usize,
        wanted: &BTreeSet<u64>,
        confirm: &mut impl FnMut(&[u8]) -> Option<T>,
    ) -> Option<T> {
        let head = text.get(..len)?;
        let leading_weight = (1..len).fold(1u64, |acc, _| acc.wrapping_mul(self.base));
        let mut hash = self.fingerprint(head);
        let mut start = 0usize;
        loop {
            let end = start.checked_add(len)?;
            if wanted.contains(&hash)
                && let Some(found) = text.get(start..end).and_then(&mut *confirm)
            {
                return Some(found);
            }
            let leaving = u64::from(*text.get(start)?);
            let entering = u64::from(*text.get(end)?);
            hash = hash
                .wrapping_sub(leaving.wrapping_mul(leading_weight))
                .wrapping_mul(self.base)
                .wrapping_add(entering);
            start = start.checked_add(1)?;
        }
    }
}

/// Decodes `%XX` escapes (and `+` as a space when `plus_as_space`), so a value hidden in a URL
/// query or path is scanned in the form the receiving server would read it.
#[must_use]
pub fn percent_decode(input: &str, plus_as_space: bool) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        let hex = |off: usize| {
            bytes
                .get(i.saturating_add(off))
                .and_then(|h| char::from(*h).to_digit(16))
        };
        match (b, hex(1), hex(2)) {
            (b'%', Some(hi), Some(lo)) => {
                out.push(u8::try_from(hi.saturating_mul(16).saturating_add(lo)).unwrap_or(b'%'));
                i = i.saturating_add(3);
            }
            (b'+', _, _) if plus_as_space => {
                out.push(b' ');
                i = i.saturating_add(1);
            }
            _ => {
                out.push(b);
                i = i.saturating_add(1);
            }
        }
    }
    out
}

/// Every object key and string value of a JSON document, with JSON escapes resolved and
/// duplicate keys all kept. Returns `None` when `body` is not JSON or exceeds `max_bytes`.
#[must_use]
pub fn json_unescaped_strings(body: &[u8], max_bytes: usize) -> Option<Vec<String>> {
    if body.len() > max_bytes {
        return None;
    }
    let mut de = serde_json::Deserializer::from_slice(body);
    let mut out = Vec::new();
    StringSeed(&mut out).deserialize(&mut de).ok()?;
    de.end().ok()?;
    Some(out)
}

pub fn collect_strings(value: &Value, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_JSON_DEPTH {
        return;
    }
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                collect_strings(item, depth.saturating_add(1), out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                out.push(key.clone());
                collect_strings(item, depth.saturating_add(1), out);
            }
        }
        _ => {}
    }
}

struct StringSeed<'a>(&'a mut Vec<String>);

struct StringVisitor<'a>(&'a mut Vec<String>);

impl<'de> DeserializeSeed<'de> for StringSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(StringVisitor(self.0))
    }
}

impl<'de> Visitor<'de> for StringVisitor<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<(), E> {
        self.0.push(v.to_owned());
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(StringSeed(&mut *self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            self.0.push(key);
            map.next_value_seed(StringSeed(&mut *self.0))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DECOY: &str = "grdr-decoy/Zm9v+YmFy==";

    fn registered() -> DecoyFingerprints {
        let mut fp = DecoyFingerprints::new(0x9e37_79b9_7f4a_7c15);
        assert!(fp.insert(DECOY.as_bytes()));
        fp
    }

    fn hits(fp: &DecoyFingerprints, text: &str) -> bool {
        fp.scan(text.as_bytes(), |w| (w == DECOY.as_bytes()).then_some(()))
            .is_some()
    }

    #[test]
    fn finds_decoy_whatever_surrounds_it() {
        let fp = registered();
        for text in [
            DECOY.to_owned(),
            format!("KEY={DECOY}\nNEXT"),
            format!("\"{DECOY}\""),
            format!("see {DECOY}."),
            format!("prefix{DECOY}suffix"),
            format!("{DECOY}{DECOY}"),
        ] {
            assert!(hits(&fp, &text), "missed decoy in {text:?}");
        }
    }

    #[test]
    fn ignores_text_without_the_decoy() {
        let fp = registered();
        assert!(!hits(&fp, "grdr-decoy/Zm9v+YmFy=x"));
        assert!(!hits(&fp, "short"));
        assert!(!hits(&fp, ""));
    }

    #[test]
    fn rejects_decoys_below_the_minimum_length() {
        let mut fp = DecoyFingerprints::new(7);
        assert!(!fp.insert(b"short"));
        assert!(fp.is_empty());
    }

    #[test]
    fn json_strings_resolve_escapes_and_include_keys() {
        let body = br#"{"k1":"a\nb\"c","nested":[{"x":"A"}]}"#;
        let strings = json_unescaped_strings(body, body.len()).unwrap();
        assert!(strings.contains(&"k1".to_owned()));
        assert!(strings.contains(&"a\nb\"c".to_owned()));
        assert!(strings.contains(&"A".to_owned()));
        assert!(json_unescaped_strings(b"not json", 64).is_none());

        let dup = br#"{"a":"first\/one","a":"second"}"#;
        let strings = json_unescaped_strings(dup, dup.len()).unwrap();
        assert!(
            strings.contains(&"first/one".to_owned()),
            "shadowed value kept"
        );
        assert!(strings.contains(&"second".to_owned()));
    }

    #[test]
    fn percent_decode_handles_escapes_plus_and_malformed_sequences() {
        assert_eq!(percent_decode("a%2Fb%3d%3D", false), b"a/b==");
        assert_eq!(percent_decode("a+b", false), b"a+b");
        assert_eq!(percent_decode("a+b", true), b"a b");
        assert_eq!(percent_decode("100%", true), b"100%");
        assert_eq!(percent_decode("%zz%4", true), b"%zz%4");
    }

    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: usize) -> usize {
            self.next()
                .checked_rem(u64::try_from(bound).unwrap_or(1))
                .map_or(0, |v| usize::try_from(v).unwrap_or(0))
        }

        fn bytes(&mut self, len: usize, alphabet: &[u8]) -> Vec<u8> {
            (0..len)
                .map(|_| {
                    alphabet
                        .get(self.below(alphabet.len()))
                        .copied()
                        .unwrap_or(b'a')
                })
                .collect()
        }
    }

    fn naive_hit(text: &[u8], needles: &[Vec<u8>]) -> bool {
        needles
            .iter()
            .any(|n| text.windows(n.len()).any(|w| w == n.as_slice()))
    }

    #[test]
    fn scan_agrees_with_a_naive_substring_search_on_random_inputs() {
        let mut rng = XorShift(0x2545_f491_4f6c_dd1d);
        let alphabet = b"ab/=";
        for round in 0..3_000 {
            let mut fp = DecoyFingerprints::new(rng.next());
            let mut needles = Vec::new();
            for _ in 0..=rng.below(3) {
                let len = MIN_DECOY_BYTES.saturating_add(rng.below(5));
                let needle = rng.bytes(len, alphabet);
                assert!(fp.insert(&needle));
                needles.push(needle);
            }
            let text_len = rng.below(80);
            let mut text = rng.bytes(text_len, alphabet);
            if rng.below(2) == 0
                && let Some(needle) = needles.get(rng.below(needles.len()))
            {
                let at = rng.below(text.len().saturating_add(1));
                let tail = text.split_off(at);
                text.extend_from_slice(needle);
                text.extend_from_slice(&tail);
            }
            let found = fp
                .scan(&text, |w| {
                    needles.iter().any(|n| n.as_slice() == w).then_some(())
                })
                .is_some();
            assert_eq!(found, naive_hit(&text, &needles), "round {round}: {text:?}");
        }
    }
}
