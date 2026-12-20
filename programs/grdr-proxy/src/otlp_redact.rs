// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Pack-driven OpenTelemetry OTLP v1.11.1 secret redaction and attribute extraction (`P14`, `R-68`).

use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use grdr_core::analyze::content::redact_sensitive_text;
use grdr_llm_proto::strict_json::MAX_JSON_DEPTH;
use grdr_model::{SecretMarkerPack, default_secret_markers};
use grdr_strings::sanitize_untrusted_text;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ProxyError;
use crate::otlp::{MAX_OTLP_SUMMARY_BYTES, OtlpSignalKind, OtlpWireFormat};

pub const MAX_OTLP_DEPTH: usize = MAX_JSON_DEPTH;
pub const MAX_OTLP_RECORD_COUNT: usize = 4_096;
pub const MAX_OTLP_ATTR_COUNT: usize = 16_384;

const EMBEDDED_OTLP_PATTERNS_JSON: &str = include_str!("../manifests/otlp_secret_patterns.json");
const MAX_SUMMARY_ITEMS: usize = 64;

static CACHED_OTLP_PATTERNS: OnceLock<Result<OtlpSecretPatternsManifest, String>> = OnceLock::new();

/// The shared secret marker list (`packs/lists/secret-markers.yaml`) as the redactor sees it.
/// `Unavailable` is the default, so a config built without the list hides every value.
#[derive(Debug, Clone, Copy, Default)]
pub enum SecretLists {
    Loaded(&'static SecretMarkerPack),
    #[default]
    Unavailable,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct OtlpSecretPatternsManifest {
    #[serde(default = "default_redacted_marker")]
    pub redacted_marker: String,
    #[serde(default)]
    pub otlp_session_attr_keys: Vec<String>,
    #[serde(default)]
    pub otlp_agent_attr_keys: Vec<String>,
    #[serde(default)]
    pub otlp_model_attr_keys: Vec<String>,
    #[serde(skip)]
    pub secret_lists: SecretLists,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedOtlpSignal {
    pub format: OtlpWireFormat,
    pub session_id: String,
    pub agent_name: String,
    pub summary: String,
    pub sanitized_otlp_json: Value,
    pub record_count: usize,
}

pub(crate) struct OtlpExtractAcc<'a> {
    pub(crate) cfg: &'a OtlpSecretPatternsManifest,
    pub(crate) session_id: Option<String>,
    pub(crate) agent_name: Option<String>,
    pub(crate) summary_parts: Vec<String>,
    pub(crate) record_count: usize,
    pub(crate) attr_count: usize,
}

impl<'a> OtlpExtractAcc<'a> {
    pub(crate) fn new(cfg: &'a OtlpSecretPatternsManifest) -> Self {
        Self {
            cfg,
            session_id: None,
            agent_name: None,
            summary_parts: Vec::new(),
            record_count: 0,
            attr_count: 0,
        }
    }

    pub(crate) fn bump_record_count(&mut self) -> Result<(), ProxyError> {
        self.record_count = self.record_count.saturating_add(1);
        if self.record_count > MAX_OTLP_RECORD_COUNT {
            return Err(ProxyError::Sr39Rejected(format!(
                "OTLP record count exceeds limit ({MAX_OTLP_RECORD_COUNT})"
            )));
        }
        Ok(())
    }

    pub(crate) fn bump_attr_count(&mut self) -> Result<(), ProxyError> {
        self.attr_count = self.attr_count.saturating_add(1);
        if self.attr_count > MAX_OTLP_ATTR_COUNT {
            return Err(ProxyError::Sr39Rejected(format!(
                "OTLP attribute count exceeds limit ({MAX_OTLP_ATTR_COUNT})"
            )));
        }
        Ok(())
    }
}

impl OtlpSecretPatternsManifest {
    /// With the list unavailable every name counts as secret, so no value is kept.
    pub(crate) fn is_secret_key(&self, name: &str) -> bool {
        match self.secret_lists {
            SecretLists::Loaded(pack) => pack.is_secret_key_name(name),
            SecretLists::Unavailable => true,
        }
    }

    fn is_auth_scheme(&self, word: &str) -> bool {
        match self.secret_lists {
            SecretLists::Loaded(pack) => pack.is_auth_scheme(word),
            SecretLists::Unavailable => false,
        }
    }

    fn keeps_secret_key_name(&self, name: &str) -> bool {
        matches!(self.secret_lists, SecretLists::Loaded(_)) && self.is_secret_key(name)
    }
}

fn default_redacted_marker() -> String {
    "[REDACTED_TOKEN]".to_owned()
}

fn load_otlp_patterns() -> Result<OtlpSecretPatternsManifest, String> {
    let mut manifest =
        serde_json::from_str::<OtlpSecretPatternsManifest>(EMBEDDED_OTLP_PATTERNS_JSON)
            .map_err(|e| format!("invalid embedded OTLP secret patterns manifest: {e}"))?;
    manifest.secret_lists = match default_secret_markers() {
        Ok(pack) => SecretLists::Loaded(pack),
        Err(err) => {
            tracing::error!(
                code = err.code(),
                "secret marker list unavailable, OTLP text is hidden"
            );
            SecretLists::Unavailable
        }
    };
    Ok(manifest)
}

pub fn try_otlp_secret_patterns() -> Result<&'static OtlpSecretPatternsManifest, ProxyError> {
    let cached = CACHED_OTLP_PATTERNS.get_or_init(load_otlp_patterns);
    match cached {
        Ok(cfg) => Ok(cfg),
        Err(err) => Err(ProxyError::Sr39Rejected(err.clone())),
    }
}

pub(crate) fn check_otlp_depth(depth: usize) -> Result<(), ProxyError> {
    if depth > MAX_OTLP_DEPTH {
        return Err(ProxyError::Sr39Rejected(format!(
            "OTLP nesting depth {depth} exceeds maximum {MAX_OTLP_DEPTH}"
        )));
    }
    Ok(())
}

#[must_use]
pub fn redact_otlp_text(input: &str, cfg: &OtlpSecretPatternsManifest) -> String {
    if input.to_ascii_lowercase().contains("private key-----") {
        return "[REDACTED_PEM_PRIVATE_KEY]".into();
    }
    let marker = if cfg.redacted_marker.is_empty() {
        "[REDACTED_TOKEN]"
    } else {
        cfg.redacted_marker.as_str()
    };
    if matches!(cfg.secret_lists, SecretLists::Unavailable) {
        return marker.to_owned();
    }
    let url_scrubbed = redact_url_userinfo_and_query(input, cfg, marker);

    let mut tokens: Vec<String> = Vec::new();
    let mut redact_next = false;
    for raw_seg in
        url_scrubbed.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '{' | '}'))
    {
        if raw_seg.is_empty() {
            continue;
        }
        let no_semi = raw_seg.trim_end_matches(';');
        if is_exact_redacted_marker(no_semi, marker) {
            tokens.push(no_semi.to_owned());
            redact_next = false;
            continue;
        }
        let trimmed = raw_seg.trim_matches(|c| matches!(c, '[' | ']' | ';'));
        if trimmed.is_empty() {
            continue;
        }
        if redact_next && (trimmed == ":" || trimmed == "=") {
            tokens.push(trimmed.to_owned());
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let key_stem = lower.trim_end_matches([':', '=']);
        if redact_next && cfg.is_auth_scheme(key_stem) {
            tokens.push(trimmed.to_owned());
            continue;
        }
        if redact_next {
            tokens.push(marker.to_owned());
            redact_next = false;
            continue;
        }
        if cfg.is_secret_key(key_stem) && !lower.contains('=') && !lower.contains(':') {
            tokens.push(trimmed.to_owned());
            redact_next = true;
            continue;
        }
        if let Some((sep, sep_idx)) = first_kv_separator(trimmed)
            && let (Some(k), Some(v)) = (
                trimmed.get(..sep_idx),
                trimmed.get(sep_idx.saturating_add(1)..),
            )
        {
            let k_lower = k.trim().to_ascii_lowercase();
            if cfg.is_secret_key(&k_lower) {
                let v_trim = v.trim();
                if v_trim.is_empty() {
                    tokens.push(trimmed.to_owned());
                    redact_next = true;
                } else if cfg.is_auth_scheme(v_trim) {
                    tokens.push(format!("{k}{sep}{v_trim}"));
                    redact_next = true;
                } else {
                    tokens.push(format!("{k}{sep}{marker}"));
                }
                continue;
            }
            if (k_lower == "bearer" || k_lower == "basic") && !v.trim().is_empty() {
                tokens.push(format!("{k}{sep}{marker}"));
                continue;
            }
        }
        if value_looks_secret(trimmed) {
            tokens.push(marker.to_owned());
        } else {
            tokens.push(trimmed.to_owned());
        }
    }
    let manifest_scrubbed = tokens.join(" ");
    redact_sensitive_text(&manifest_scrubbed)
}

#[must_use]
pub(crate) fn redact_otlp_attr_key(raw_key: &str, cfg: &OtlpSecretPatternsManifest) -> String {
    let cleaned = sanitize_untrusted_text(raw_key);
    if cfg.keeps_secret_key_name(&cleaned) {
        return cleaned;
    }
    redact_otlp_text(&cleaned, cfg)
}

pub(crate) fn scrub_wire_bytes_value(
    bytes: &[u8],
    is_secret_key: bool,
    cfg: &OtlpSecretPatternsManifest,
) -> (String, String) {
    let marker = if cfg.redacted_marker.is_empty() {
        "[REDACTED_TOKEN]".to_owned()
    } else {
        cfg.redacted_marker.clone()
    };
    if is_secret_key {
        return (marker.clone(), marker);
    }
    let lossy = String::from_utf8_lossy(bytes);
    let scrubbed = redact_otlp_text(&lossy, cfg);
    if scrubbed != lossy {
        (scrubbed.clone(), scrubbed)
    } else {
        (BASE64_STANDARD.encode(bytes), scrubbed)
    }
}

pub(crate) fn scrub_json_bytes_value(
    raw_str: &str,
    is_secret_key: bool,
    cfg: &OtlpSecretPatternsManifest,
) -> String {
    let marker = if cfg.redacted_marker.is_empty() {
        "[REDACTED_TOKEN]".to_owned()
    } else {
        cfg.redacted_marker.clone()
    };
    if is_secret_key {
        return marker;
    }
    if let Ok(decoded) = BASE64_STANDARD.decode(raw_str) {
        let lossy = String::from_utf8_lossy(&decoded);
        let scrubbed = redact_otlp_text(&lossy, cfg);
        if scrubbed != lossy {
            return scrubbed;
        }
        let text_checked = redact_otlp_text(raw_str, cfg);
        return if text_checked != raw_str {
            text_checked
        } else {
            raw_str.to_owned()
        };
    }
    redact_otlp_text(raw_str, cfg)
}

pub(crate) fn record_attr_for_acc(raw_key: &str, raw_val: &str, acc: &mut OtlpExtractAcc<'_>) {
    if acc.session_id.is_none()
        && matches_any_ci(&acc.cfg.otlp_session_attr_keys, raw_key)
        && !raw_val.trim().is_empty()
    {
        acc.session_id = Some(raw_val.trim().to_owned());
        return;
    }
    if acc.agent_name.is_none()
        && matches_any_ci(&acc.cfg.otlp_agent_attr_keys, raw_key)
        && !raw_val.trim().is_empty()
    {
        acc.agent_name = Some(raw_val.trim().to_owned());
        return;
    }
    let scrubbed_val = if acc.cfg.is_secret_key(raw_key) {
        acc.cfg.redacted_marker.clone()
    } else {
        redact_otlp_text(raw_val, acc.cfg)
    };
    let clean_key = redact_otlp_attr_key(raw_key, acc.cfg);
    if !clean_key.trim().is_empty() {
        push_summary(acc, &format!("{clean_key}={scrubbed_val}"));
    }
}

pub(crate) fn finalize_decoded(
    format: OtlpWireFormat,
    signal: OtlpSignalKind,
    sanitized_otlp_json: Value,
    acc: OtlpExtractAcc<'_>,
) -> DecodedOtlpSignal {
    let raw_session = acc.session_id.as_deref().unwrap_or("sess-otlp");
    let raw_agent = acc.agent_name.as_deref().unwrap_or("otlp-agent");
    let joined_summary = if acc.summary_parts.is_empty() {
        format!("otlp-{}", signal.as_str())
    } else {
        acc.summary_parts.join(" | ")
    };
    let mut clean_summary = redact_otlp_text(&sanitize_untrusted_text(&joined_summary), acc.cfg);
    if clean_summary.len() > MAX_OTLP_SUMMARY_BYTES {
        clean_summary = clean_summary.chars().take(MAX_OTLP_SUMMARY_BYTES).collect();
    }
    DecodedOtlpSignal {
        format,
        session_id: redact_otlp_text(&sanitize_untrusted_text(raw_session), acc.cfg),
        agent_name: redact_otlp_text(&sanitize_untrusted_text(raw_agent), acc.cfg),
        summary: clean_summary,
        sanitized_otlp_json,
        record_count: acc.record_count,
    }
}

pub(crate) fn push_summary(acc: &mut OtlpExtractAcc<'_>, piece: &str) {
    let trimmed = piece.trim();
    if !trimmed.is_empty() && acc.summary_parts.len() < MAX_SUMMARY_ITEMS {
        acc.summary_parts.push(trimmed.to_owned());
    }
}

fn matches_any_ci(candidates: &[String], needle: &str) -> bool {
    let n = needle.trim().to_ascii_lowercase();
    candidates.iter().any(|c| c.to_ascii_lowercase() == n)
}

fn is_exact_redacted_marker(token: &str, cfg_marker: &str) -> bool {
    token == cfg_marker
        || token == "[REDACTED]"
        || token == "[REDACTED_TOKEN]"
        || token == "[REDACTED_CRED]"
        || token == "[REDACTED_PEM_PRIVATE_KEY]"
}

fn value_looks_secret(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    let matches_secret_pack = redact_sensitive_text(val) != val;
    let looks_like_jwt = lower.starts_with("eyj") && val.matches('.').count() >= 2;
    let inline_auth = (lower.starts_with("bearer:")
        || lower.starts_with("basic:")
        || lower.starts_with("bearer=")
        || lower.starts_with("basic="))
        && val.len() > 7;
    matches_secret_pack || looks_like_jwt || inline_auth
}

fn first_kv_separator(s: &str) -> Option<(char, usize)> {
    match (s.find('='), s.find(':')) {
        (Some(eq_i), Some(col_i)) => Some(if eq_i < col_i {
            ('=', eq_i)
        } else {
            (':', col_i)
        }),
        (Some(eq_i), None) => Some(('=', eq_i)),
        (None, Some(col_i)) => Some((':', col_i)),
        (None, None) => None,
    }
}

fn is_url_boundary_char(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '{' | '}' | '<' | '>')
}

fn scrub_relative_url_tokens(text: &str, cfg: &OtlpSecretPatternsManifest, marker: &str) -> String {
    if !text.contains(['?', '#']) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    for seg in text.split_inclusive(is_url_boundary_char) {
        let (token, delim) = seg
            .strip_suffix(is_url_boundary_char)
            .and_then(|prefix| seg.split_at_checked(prefix.len()))
            .unwrap_or((seg, ""));
        if token.contains(['?', '#']) {
            out.push_str(&scrub_url_path_and_query(token, cfg, marker));
        } else {
            out.push_str(token);
        }
        out.push_str(delim);
    }
    out
}

fn redact_url_userinfo_and_query(
    input: &str,
    cfg: &OtlpSecretPatternsManifest,
    marker: &str,
) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_idx) = rest.find("://") {
        let authority_start = scheme_idx.saturating_add(3);
        let Some((prefix, after_scheme)) = rest.split_at_checked(authority_start) else {
            break;
        };
        out.push_str(&scrub_relative_url_tokens(prefix, cfg, marker));
        let url_end = after_scheme
            .find(is_url_boundary_char)
            .unwrap_or(after_scheme.len());
        let (url_rest, tail) = after_scheme.split_at(url_end);
        let (authority, path_and_query) = match url_rest.find(['/', '?', '#']) {
            Some(idx) => url_rest.split_at(idx),
            None => (url_rest, ""),
        };
        if let Some((_creds, host)) = authority.rsplit_once('@') {
            out.push_str("[REDACTED_CRED]@");
            out.push_str(host);
        } else {
            out.push_str(authority);
        }
        out.push_str(&scrub_url_path_and_query(path_and_query, cfg, marker));
        rest = tail;
    }
    out.push_str(&scrub_relative_url_tokens(rest, cfg, marker));
    out
}

fn scrub_url_path_and_query(
    path_and_query: &str,
    cfg: &OtlpSecretPatternsManifest,
    marker: &str,
) -> String {
    if let Some((before_q, after_q)) = path_and_query.split_once('?') {
        let mut out = String::from(before_q);
        out.push('?');
        if let Some((query, frag)) = after_q.split_once('#') {
            out.push_str(&scrub_query_pairs(query, cfg, marker));
            out.push('#');
            out.push_str(&scrub_query_pairs(frag, cfg, marker));
        } else {
            out.push_str(&scrub_query_pairs(after_q, cfg, marker));
        }
        out
    } else if let Some((path, frag)) = path_and_query.split_once('#') {
        format!("{path}#{}", scrub_query_pairs(frag, cfg, marker))
    } else {
        path_and_query.to_owned()
    }
}

fn scrub_query_pairs(query: &str, cfg: &OtlpSecretPatternsManifest, marker: &str) -> String {
    query
        .split('&')
        .map(|pair| {
            if let Some((k, v)) = pair.split_once('=') {
                if cfg.is_secret_key(k) || value_looks_secret(v) {
                    format!("{k}={marker}")
                } else {
                    format!("{k}={}", redact_sensitive_text(v))
                }
            } else if value_looks_secret(pair) {
                marker.to_owned()
            } else {
                pair.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}
