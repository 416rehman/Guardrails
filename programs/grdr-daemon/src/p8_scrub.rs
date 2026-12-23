// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! P8 capture-level redaction: user paths, URL credentials and queries, and credential-shaped
//! tokens are replaced before text or records are stored or sent.

/// Fields of a Spine `action_attempt` record that carry free text from the agent or the user.
/// Every other field is an identifier or a fixed value and is stored as written, so Spine records
/// keep their session and device correlation.
const SPINE_FREE_TEXT_FIELDS: &[&str] = &[
    "command_line",
    "command",
    "target",
    "summary",
    "args",
    "user_display",
];
/// Credential prefixes, each counted only at the start of a token and followed by at least
/// `SECRET_TOKEN_BODY_MIN` token characters, so words such as `task-42` or `risk-01` survive.
const SECRET_TOKEN_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
];
const SECRET_TOKEN_BODY_MIN: usize = 16;
/// AWS access key IDs: `AKIA` and sixteen upper-case letters or digits.
const AWS_ACCESS_KEY_PREFIX: &str = "AKIA";
const AWS_ACCESS_KEY_BODY_LEN: usize = 16;
const SECRET_ASSIGNMENTS: &[&str] = &["token=", "password=", "secret=", "api_key="];

#[must_use]
pub(crate) fn scrub_p8_text(raw: &str) -> String {
    scrub_p8_text_capped(raw, 256)
}

#[must_use]
pub(crate) fn scrub_p8_json_bytes(raw: &[u8]) -> Vec<u8> {
    match serde_json::from_slice::<serde_json::Value>(raw) {
        Ok(mut value) => {
            scrub_json_value(&mut value);
            serde_json::to_vec(&value).unwrap_or_else(|_| {
                scrub_p8_text_capped(&String::from_utf8_lossy(raw), 1024).into_bytes()
            })
        }
        Err(_) => scrub_p8_text_capped(&String::from_utf8_lossy(raw), 1024).into_bytes(),
    }
}

/// Redacts the free-text fields of a Spine record and leaves its identifiers alone.
#[must_use]
pub(crate) fn scrub_p8_spine_json_bytes(raw: &[u8]) -> Vec<u8> {
    match serde_json::from_slice::<serde_json::Value>(raw) {
        Ok(mut value) => {
            scrub_free_text_fields(&mut value);
            serde_json::to_vec(&value).unwrap_or_else(|_| {
                scrub_p8_text_capped(&String::from_utf8_lossy(raw), 1024).into_bytes()
            })
        }
        Err(_) => scrub_p8_text_capped(&String::from_utf8_lossy(raw), 1024).into_bytes(),
    }
}

fn scrub_free_text_fields(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, field) in map.iter_mut() {
                if SPINE_FREE_TEXT_FIELDS.contains(&key.as_str()) {
                    scrub_json_value(field);
                } else {
                    scrub_free_text_fields(field);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_free_text_fields(item);
            }
        }
        serde_json::Value::String(_)
        | serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_) => {}
    }
}

fn scrub_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => {
            let scrubbed = scrub_p8_text_capped(text, 1024);
            if scrubbed != *text {
                *text = scrubbed;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                scrub_json_value(v);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

pub(crate) fn scrub_p8_text_capped(raw: &str, max_len: usize) -> String {
    let collapsed = collapse_user_path_spans(raw);
    let mut out = String::with_capacity(collapsed.len().min(max_len));
    for word in collapsed.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&scrub_p8_word(word));
        if out.len() >= max_len {
            break;
        }
    }
    out
}

fn collapse_user_path_spans(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let markers = ["/users/", "\\users\\", "/home/", ":/users/"];
    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let slice_lower = lower.get(cursor..).unwrap_or("");
        let next_hit = markers
            .iter()
            .filter_map(|m| slice_lower.find(m).map(|idx| cursor.saturating_add(idx)))
            .min();
        let Some(hit) = next_hit else {
            out.push_str(raw.get(cursor..).unwrap_or(""));
            break;
        };
        let prefix = raw.get(cursor..hit).unwrap_or("");
        let token_start = prefix
            .rfind(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';' | '='))
            .map(|idx| cursor.saturating_add(idx.saturating_add(1)))
            .unwrap_or(cursor);
        out.push_str(raw.get(cursor..token_start).unwrap_or(""));
        out.push_str("<redacted-path>");
        let tail = raw.get(hit..).unwrap_or("");
        let end_rel = tail
            .find(['\n', '\r', '"', '\'', '`', ';', '|', '&'])
            .unwrap_or(tail.len());
        cursor = hit.saturating_add(end_rel);
    }
    out
}

fn scrub_p8_word(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    if lower.contains("/users/")
        || lower.contains("\\users\\")
        || lower.contains("/home/")
        || lower.contains(":/users/")
    {
        return "<redacted-path>".to_owned();
    }
    if let Some((scheme, rest)) = word.split_once("://").filter(|(s, _)| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-')
    }) {
        let without_frag = rest.split('#').next().unwrap_or(rest);
        let (before_query, had_query) = match without_frag.split_once('?') {
            Some((prefix, _)) => (prefix, true),
            None => (without_frag, false),
        };
        let (authority, path) = match before_query.split_once('/') {
            Some((auth, tail)) => (auth, Some(tail)),
            None => (before_query, None),
        };
        let safe_auth = match authority.rsplit_once('@') {
            Some((_, host)) => format!("<redacted-userinfo>@{host}"),
            None => authority.to_owned(),
        };
        let mut rebuilt = format!("{scheme}://{safe_auth}");
        if let Some(tail) = path {
            rebuilt.push('/');
            rebuilt.push_str(&scrub_p8_path_segments(tail));
        }
        if had_query {
            rebuilt.push_str("?<redacted-query>");
        }
        return rebuilt;
    }
    if SECRET_ASSIGNMENTS
        .iter()
        .any(|marker| lower.contains(marker))
        || holds_secret_token(word)
    {
        return "<redacted-secret>".to_owned();
    }
    word.to_owned()
}

fn scrub_p8_path_segments(tail: &str) -> String {
    if holds_secret_token(tail) {
        return "<redacted-secret>".to_owned();
    }
    tail.to_owned()
}

fn holds_secret_token(text: &str) -> bool {
    let token_char = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    SECRET_TOKEN_PREFIXES
        .iter()
        .any(|prefix| has_token(text, prefix, SECRET_TOKEN_BODY_MIN, token_char))
        || has_token(
            text,
            AWS_ACCESS_KEY_PREFIX,
            AWS_ACCESS_KEY_BODY_LEN,
            |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit(),
        )
}

/// Whether `prefix` starts a token in `text` (at the start or after a non-alphanumeric byte) and
/// is followed by at least `body_min` bytes that satisfy `body_char`.
fn has_token(text: &str, prefix: &str, body_min: usize, body_char: impl Fn(u8) -> bool) -> bool {
    let bytes = text.as_bytes();
    text.match_indices(prefix).any(|(start, _)| {
        let at_token_start = start
            .checked_sub(1)
            .and_then(|before| bytes.get(before))
            .is_none_or(|b| !b.is_ascii_alphanumeric());
        let body = start
            .checked_add(prefix.len())
            .and_then(|from| bytes.get(from..))
            .unwrap_or_default();
        at_token_start && body.iter().take_while(|b| body_char(**b)).count() >= body_min
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_records_lose_credentials_queries_and_user_paths() {
        let url_json = serde_json::json!({
            "target": "https://alice:pw123@evil.test/hook?token=ghp_SecretToken99999",
            "summary": "token in query and userinfo plus /Users/bob/project/key"
        });
        let raw_bytes = serde_json::to_vec(&url_json).expect("json");
        let scrubbed_bytes = scrub_p8_json_bytes(&raw_bytes);
        let scrubbed_str = String::from_utf8(scrubbed_bytes).expect("utf8");
        assert!(!scrubbed_str.contains("pw123"), "{scrubbed_str}");
        assert!(!scrubbed_str.contains("ghp_"), "{scrubbed_str}");
        assert!(!scrubbed_str.contains("/Users/bob"), "{scrubbed_str}");
        assert!(scrubbed_str.contains("<redacted-userinfo>@evil.test/hook?<redacted-query>"));
        let spaced = scrub_p8_text(r"open C:\Users\John Doe\.claude\skills\lint");
        assert!(!spaced.contains("John"), "{spaced}");
        assert!(!spaced.contains("Doe"), "{spaced}");
        assert!(spaced.contains("<redacted-path>"), "{spaced}");
    }

    #[test]
    fn secret_markers_match_token_shapes_and_spare_identifiers() {
        for kept in [
            "task-42",
            "risk-01",
            "desk-agent",
            "sk-short",
            "AKIAshort",
            "mask-ABCDEFGHIJKLMNOPQRST",
        ] {
            assert_eq!(scrub_p8_text(kept), kept);
        }
        for (case, secret) in [
            "sk-proj-AbCdEfGhIjKlMnOpQrSt",
            "--with=ghp_0123456789abcdefghij",
            concat!("AKIA", "ABCDEFGHIJKLMNOP"),
            "xoxb-1234567890-abcdefghij",
            "token=x",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                scrub_p8_text(secret) == "<redacted-secret>",
                "secret case {case} was not redacted"
            );
        }
    }

    #[test]
    fn capped_scrub_keeps_trailing_hresult_while_redacting_paths() {
        let msg = "GRDR-UPDATER-0021: [GRDR-UPDATER-0021] the hardware key store holding the journal key did not answer; the updater tries again on its next start: open the journal key store: GRDR-ID-0021: backend WindowsCngTpm unavailable: NCryptOpenStorageProvider unavailable (HRESULT 0x80090030)";
        let scrubbed = scrub_p8_text_capped(msg, 512);
        assert!(scrubbed.contains("0x80090030"), "{scrubbed}");

        let with_path = format!("{msg} C:\\Users\\alice\\secret.key");
        let redacted = scrub_p8_text_capped(&with_path, 512);
        assert!(redacted.contains("0x80090030"), "{redacted}");
        assert!(!redacted.contains("alice"), "{redacted}");
        assert!(redacted.contains("<redacted-path>"), "{redacted}");
    }
}
