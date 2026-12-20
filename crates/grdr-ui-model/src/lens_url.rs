// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Activity search keys of docs/design/27 section 3.6: `range`, `filter`, `group`, `cmp`,
//! `turn`, `detail`, `only`, `selected` and `sv`, written in one order with defaults left out.

use crate::lens::{ActivityLocation, Focus, Lens, Scope, canonical_group, is_id};
use crate::lens_error::LensError;
use crate::lens_filter::canonical_filter;
use crate::lens_range::{Compare, Window};
use crate::lens_rules::LensRules;

const KEY_RANGE: &str = "range";
const KEY_FILTER: &str = "filter";
const KEY_GROUP: &str = "group";
const KEY_COMPARE: &str = "cmp";
const KEY_TURN: &str = "turn";
const KEY_DETAIL: &str = "detail";
const KEY_ONLY: &str = "only";
const KEY_SELECTED: &str = "selected";
const KEY_SAVED_VIEW: &str = "sv";
const GROUP_SEPARATOR: char = ',';
const ONLY_ON: &str = "1";

impl Lens {
    /// The canonical Lens string: its search keys in URL form with defaults left out. Equal
    /// Lenses give equal strings, so it keys caches across levels.
    #[must_use]
    pub fn canonical_string(&self, rules: &LensRules) -> String {
        encode_query(&lens_pairs(self, rules))
    }
}

impl ActivityLocation {
    /// A location with the scope's defaults and nothing selected.
    #[must_use]
    pub fn new(scope: Scope, rules: &LensRules) -> Self {
        Self {
            lens: Lens::new(scope, rules),
            focus: Focus::default(),
            detail: None,
            only: false,
            saved_view: None,
        }
    }

    /// The same location with every part checked and written canonically.
    pub fn canonicalise(&self, rules: &LensRules) -> Result<Self, LensError> {
        Ok(Self {
            lens: self.lens.canonicalise(rules)?,
            focus: self.focus.canonicalise(rules)?,
            detail: id_value(KEY_DETAIL, self.detail.as_deref(), rules.max_id_bytes)?,
            only: self.only,
            saved_view: id_value(
                KEY_SAVED_VIEW,
                self.saved_view.as_deref(),
                rules.max_id_bytes,
            )?,
        })
    }

    /// Reads search pairs, ignoring keys Activity does not own. A key that is given twice
    /// keeps its first value, and an empty value counts as absent. `session` is the path
    /// segment. A value a key does not accept is refused, never guessed.
    pub fn from_pairs(
        scope: Scope,
        session: Option<&str>,
        pairs: &[(String, String)],
        rules: &LensRules,
    ) -> Result<Self, LensError> {
        let get = |key: &str| {
            pairs
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.trim())
                .filter(|v| !v.is_empty())
        };
        let mut location = Self::new(scope, rules);
        if let Some(raw) = get(KEY_RANGE) {
            location.lens.window = Window::parse(raw, rules)?;
        }
        if let Some(raw) = get(KEY_FILTER) {
            location.lens.filter = canonical_filter(raw, rules)?;
        }
        if let Some(raw) = get(KEY_GROUP) {
            let fields: Vec<String> = raw.split(GROUP_SEPARATOR).map(str::to_owned).collect();
            location.lens.group = canonical_group(&fields, rules)?;
        }
        if let Some(raw) = get(KEY_COMPARE) {
            location.lens.compare = Some(Compare::parse(raw, rules)?);
        }
        let turn = match get(KEY_TURN) {
            Some(raw) => Some(
                raw.parse::<u32>()
                    .map_err(|_| LensError::value(KEY_TURN, raw))?,
            ),
            None => None,
        };
        location.focus = Focus {
            session: session.map(str::to_owned),
            turn,
            event: get(KEY_SELECTED).map(str::to_owned),
        }
        .canonicalise(rules)?;
        location.detail = id_value(KEY_DETAIL, get(KEY_DETAIL), rules.max_id_bytes)?;
        location.only = match get(KEY_ONLY) {
            Some(ONLY_ON) => true,
            Some(raw) => return Err(LensError::value(KEY_ONLY, raw)),
            None => false,
        };
        location.saved_view = id_value(KEY_SAVED_VIEW, get(KEY_SAVED_VIEW), rules.max_id_bytes)?;
        Ok(location)
    }

    /// Reads a query string such as `range=7d&filter=...`.
    pub fn from_query(
        scope: Scope,
        session: Option<&str>,
        query: &str,
        rules: &LensRules,
    ) -> Result<Self, LensError> {
        Self::from_pairs(scope, session, &decode_query(query)?, rules)
    }

    /// The search pairs of this location in canonical order, defaults left out.
    #[must_use]
    pub fn to_pairs(&self, rules: &LensRules) -> Vec<(&'static str, String)> {
        let mut pairs = lens_pairs(&self.lens, rules);
        if let Some(turn) = self.focus.turn {
            pairs.push((KEY_TURN, turn.to_string()));
        }
        if let Some(detail) = &self.detail {
            pairs.push((KEY_DETAIL, detail.clone()));
        }
        if self.only {
            pairs.push((KEY_ONLY, ONLY_ON.to_owned()));
        }
        if let Some(event) = &self.focus.event {
            pairs.push((KEY_SELECTED, event.clone()));
        }
        if let Some(saved_view) = &self.saved_view {
            pairs.push((KEY_SAVED_VIEW, saved_view.clone()));
        }
        pairs
    }

    #[must_use]
    pub fn to_query(&self, rules: &LensRules) -> String {
        encode_query(&self.to_pairs(rules))
    }
}

fn id_value(key: &str, raw: Option<&str>, max_bytes: usize) -> Result<Option<String>, LensError> {
    match raw {
        None => Ok(None),
        Some(id) if is_id(id, max_bytes) => Ok(Some(id.to_owned())),
        Some(id) => Err(LensError::value(key, id)),
    }
}

fn lens_pairs(lens: &Lens, rules: &LensRules) -> Vec<(&'static str, String)> {
    let mut pairs = Vec::new();
    if lens.window != rules.default_window(&lens.scope) {
        pairs.push((KEY_RANGE, lens.window.param(rules)));
    }
    if !lens.filter.is_empty() {
        pairs.push((KEY_FILTER, lens.filter.clone()));
    }
    if !lens.group.is_empty() {
        pairs.push((KEY_GROUP, lens.group.join(&GROUP_SEPARATOR.to_string())));
    }
    if let Some(compare) = &lens.compare {
        pairs.push((KEY_COMPARE, compare.param()));
    }
    pairs
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':' | b',')
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if is_unreserved(byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn percent_decode(raw: &str) -> Result<String, LensError> {
    let bad = || LensError::value("query", raw);
    let mut bytes = Vec::with_capacity(raw.len());
    let mut iter = raw.bytes();
    while let Some(byte) = iter.next() {
        match byte {
            b'+' => bytes.push(b' '),
            b'%' => {
                let hi = iter
                    .next()
                    .and_then(|b| char::from(b).to_digit(16))
                    .ok_or_else(bad)?;
                let lo = iter
                    .next()
                    .and_then(|b| char::from(b).to_digit(16))
                    .ok_or_else(bad)?;
                bytes.push(u8::try_from(hi * 16 + lo).map_err(|_| bad())?);
            }
            other => bytes.push(other),
        }
    }
    String::from_utf8(bytes).map_err(|_| bad())
}

fn encode_query(pairs: &[(&'static str, String)]) -> String {
    pairs
        .iter()
        .map(|(key, value)| format!("{key}={}", percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn decode_query(query: &str) -> Result<Vec<(String, String)>, LensError> {
    query
        .trim_start_matches('?')
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            Ok((percent_decode(key)?, percent_decode(value)?))
        })
        .collect()
}
