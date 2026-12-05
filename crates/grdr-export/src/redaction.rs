// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::sync::OnceLock;

use grdr_crypto::sha256_hex;
use grdr_schema::brand::{brand_identity, load_embedded_brand_display};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::ExportError;

const EMBEDDED_BRAND_TOML: &str = include_str!("../../../contracts/interface/brand/brand.toml");
const EMBEDDED_SECRET_MARKERS_YAML: &str =
    include_str!("../../../packs/credential-locator/lists/secret-markers.yaml");
const EMBEDDED_LOCATORS_YAML: &str =
    include_str!("../../../packs/credential-locator/lists/locators.yaml");

const DEFAULT_REDACT_MAX_CHARS: usize = 240;
const DEFAULT_REDACT_REPLACEMENT: &str = "[redacted secret material]";

static DEFAULT_BRAND_IDENTITY: OnceLock<BrandExportIdentity> = OnceLock::new();
static DEFAULT_SECRET_MARKERS: OnceLock<SecretMarkerPack> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionPolicy {
    StrictP8,
    MetadataOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandExportIdentity {
    pub product_name: String,
    pub short_name: String,
    pub publisher: String,
    pub namespace: String,
    pub domain: String,
    pub product_uid: String,
    pub iana_pen: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMarkerPack {
    pub schema: String,
    pub max_redacted_chars: usize,
    pub replacement: String,
    pub token_prefixes: Vec<String>,
    pub auth_headers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkerYamlSection {
    Root,
    TokenPrefixes,
    AuthHeaders,
}

impl Default for SecretMarkerPack {
    fn default() -> Self {
        default_secret_markers().clone()
    }
}

impl SecretMarkerPack {
    /// Builds the marker set from the credential-locator pack's `lists/secret-markers.yaml` and
    /// the `prefix` of every entry in its `lists/locators.yaml`.
    pub fn from_pack_lists(markers_yaml: &str, locators_yaml: &str) -> Result<Self, ExportError> {
        let mut pack = Self::from_markers_yaml(markers_yaml)?;
        pack.merge_locator_prefixes(locators_yaml);
        Ok(pack)
    }

    fn from_markers_yaml(raw: &str) -> Result<Self, ExportError> {
        let mut schema = String::new();
        let mut max_redacted_chars = DEFAULT_REDACT_MAX_CHARS;
        let mut replacement = DEFAULT_REDACT_REPLACEMENT.to_owned();
        let mut token_prefixes = Vec::new();
        let mut auth_headers = Vec::new();
        let mut section = MarkerYamlSection::Root;

        for raw_line in raw.lines() {
            let trimmed = strip_yaml_comment(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(item) = trimmed.strip_prefix("- ") {
                let value = unquote_yaml_scalar(item.trim());
                if !value.is_empty() {
                    match section {
                        MarkerYamlSection::TokenPrefixes => token_prefixes.push(value),
                        MarkerYamlSection::AuthHeaders => {
                            auth_headers.push(value.to_ascii_lowercase())
                        }
                        MarkerYamlSection::Root => {}
                    }
                }
                continue;
            }
            if let Some((key, rest)) = trimmed.split_once(':') {
                let key = key.trim();
                let val = rest.trim();
                match key {
                    "token_prefixes" if val.is_empty() => {
                        section = MarkerYamlSection::TokenPrefixes;
                    }
                    "auth_headers" if val.is_empty() => {
                        section = MarkerYamlSection::AuthHeaders;
                    }
                    "schema" => {
                        section = MarkerYamlSection::Root;
                        schema = unquote_yaml_scalar(val);
                    }
                    "max_redacted_chars" => {
                        section = MarkerYamlSection::Root;
                        if let Ok(parsed) = val.parse::<usize>()
                            && parsed > 0
                        {
                            max_redacted_chars = parsed;
                        }
                    }
                    "replacement" => {
                        section = MarkerYamlSection::Root;
                        let cleaned = unquote_yaml_scalar(val);
                        if !cleaned.is_empty() {
                            replacement = cleaned;
                        }
                    }
                    _ => section = MarkerYamlSection::Root,
                }
            }
        }

        if token_prefixes.is_empty() {
            return Err(ExportError::Serialization(
                "secret-markers YAML defines zero token_prefixes".to_owned(),
            ));
        }

        Ok(Self {
            schema,
            max_redacted_chars,
            replacement,
            token_prefixes,
            auth_headers,
        })
    }

    fn merge_locator_prefixes(&mut self, locators_yaml: &str) {
        let mut seen: BTreeSet<String> = self.token_prefixes.iter().cloned().collect();
        let mut current_prefix: Option<String> = None;

        for raw_line in locators_yaml.lines() {
            let trimmed = strip_yaml_comment(raw_line).trim();
            if trimmed.starts_with("- id:") {
                if let Some(prefix) = current_prefix.take()
                    && prefix.len() >= 3
                    && seen.insert(prefix.clone())
                {
                    self.token_prefixes.push(prefix);
                }
                continue;
            }
            if let Some(val) = trimmed.strip_prefix("prefix:") {
                current_prefix = Some(unquote_yaml_scalar(val.trim()));
            }
        }
        if let Some(prefix) = current_prefix
            && prefix.len() >= 3
            && seen.insert(prefix.clone())
        {
            self.token_prefixes.push(prefix);
        }
    }
}

#[must_use]
pub fn embedded_brand_identity() -> &'static BrandExportIdentity {
    DEFAULT_BRAND_IDENTITY.get_or_init(|| parse_brand_export_identity(EMBEDDED_BRAND_TOML))
}

#[must_use]
pub fn default_secret_markers() -> &'static SecretMarkerPack {
    DEFAULT_SECRET_MARKERS.get_or_init(|| {
        SecretMarkerPack::from_pack_lists(EMBEDDED_SECRET_MARKERS_YAML, EMBEDDED_LOCATORS_YAML)
            .unwrap_or_else(|_| SecretMarkerPack {
                schema: "fallback".to_owned(),
                max_redacted_chars: DEFAULT_REDACT_MAX_CHARS,
                replacement: DEFAULT_REDACT_REPLACEMENT.to_owned(),
                token_prefixes: Vec::new(),
                auth_headers: Vec::new(),
            })
    })
}

#[must_use]
pub fn strip_control_and_bidi(raw: &str, max_chars: usize) -> String {
    strip_control_and_bidi_full(raw)
        .chars()
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn strip_control_and_bidi_full(raw: &str) -> String {
    raw.chars()
        .filter(|c| !is_bidi_or_invisible(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

#[must_use]
pub fn redact_untrusted_text(raw: &str, policy: RedactionPolicy) -> String {
    redact_untrusted_text_with(raw, policy, default_secret_markers())
}

#[must_use]
pub fn redact_untrusted_text_with(
    raw: &str,
    policy: RedactionPolicy,
    pack: &SecretMarkerPack,
) -> String {
    let char_count = raw.chars().count();
    if policy == RedactionPolicy::MetadataOnly {
        return format!("[redacted len={char_count}]");
    }
    let full_cleaned = strip_control_and_bidi_full(raw);
    if contains_secret_material(&full_cleaned, pack) {
        return pack.replacement.clone();
    }
    let bounded: String = full_cleaned.chars().take(pack.max_redacted_chars).collect();
    let short_digest: String = sha256_hex(full_cleaned.as_bytes())
        .chars()
        .take(12)
        .collect();
    if let Ok(parsed) = Url::parse(&full_cleaned)
        && matches!(parsed.scheme(), "https" | "http")
        && let Some(host) = parsed.host_str()
        && !host.is_empty()
    {
        return format!("host:{host} [sha256:{short_digest}]");
    }
    format!(
        "[redacted p8 len={} sha256={short_digest}]",
        bounded.chars().count()
    )
}

fn contains_secret_material(text: &str, pack: &SecretMarkerPack) -> bool {
    let lower = text.to_ascii_lowercase();
    for prefix in &pack.token_prefixes {
        if prefix.is_empty() {
            continue;
        }
        let p_lower = prefix.to_ascii_lowercase();
        let is_header_scheme = matches!(p_lower.as_str(), "bearer " | "basic " | "splunk ");
        if is_header_scheme {
            if lower.contains(&p_lower) {
                return true;
            }
        } else if text.contains(prefix.as_str()) {
            return true;
        }
    }
    if has_url_userinfo(text) {
        return true;
    }
    const KEY_SEPARATORS: &[&str] = &[
        "api_key=",
        "apikey=",
        "secret=",
        "token=",
        "password=",
        "passwd=",
        "access_token=",
        "client_secret=",
        "private_key=",
    ];
    let compact_lower: String = lower.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    KEY_SEPARATORS.iter().any(|k| compact_lower.contains(k))
}

fn has_url_userinfo(text: &str) -> bool {
    for tok in text.split_whitespace() {
        if let Some(after_scheme) = tok.split_once("://").map(|(_, rest)| rest) {
            let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
            if authority.contains('@') {
                return true;
            }
        }
    }
    false
}

#[must_use]
pub fn is_sensitive_header_name(name: &str, pack: &SecretMarkerPack) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    pack.auth_headers
        .iter()
        .any(|h| lower == h.trim().to_ascii_lowercase())
}

fn parse_brand_export_identity(raw_brand_toml: &str) -> BrandExportIdentity {
    let display = load_embedded_brand_display().ok();
    let ident = brand_identity();
    let mut section = String::new();
    let mut publisher = None;
    let mut iana_pen = None;

    for raw_line in raw_brand_toml.lines() {
        let trimmed = raw_line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = sec.trim().to_owned();
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if section == "identity" && key == "publisher" {
            publisher = Some(unquote_toml_string(val));
        } else if (section == "identity" || section == "iana") && key == "iana_pen" {
            iana_pen = val.parse::<u32>().ok().filter(|v| *v > 0);
        }
    }

    let product_name = display
        .as_ref()
        .map(|d| d.product_name.clone())
        .unwrap_or_else(|| ident.namespace.clone());
    let short_name = display
        .as_ref()
        .map(|d| d.short_name.clone())
        .unwrap_or_else(|| product_name.clone());
    let product_uid = format!("{}-adr", ident.namespace);

    BrandExportIdentity {
        product_name,
        short_name,
        publisher: publisher.unwrap_or_else(|| ident.domain.clone()),
        namespace: ident.namespace,
        domain: ident.domain,
        product_uid,
        iana_pen,
    }
}

fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return line.get(..idx).unwrap_or(""),
            _ => {}
        }
    }
    line
}

fn unquote_yaml_scalar(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.to_owned();
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.to_owned();
    }
    raw.to_owned()
}

fn unquote_toml_string(raw: &str) -> String {
    unquote_yaml_scalar(raw)
}
