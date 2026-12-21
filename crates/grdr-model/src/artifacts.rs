// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::domain_sha256_digest;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{FindingSeverity, MAX_OTHER_LABEL_CHARS, redaction::is_bidi_or_invisible};

const IDENTITY_DOMAIN: &str = "grdr.artifact.identity";
const ID_DIGEST_BYTES: usize = 16;
const BASE32_ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz234567";
const BASE32_BITS: usize = 5;
const BASE32_GROUP_BYTES: usize = 5;
pub const MAX_ARTIFACT_TOKEN_CHARS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactKind {
    Skill,
    Rule,
    Plugin,
    Command,
    Subagent,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactScope {
    User,
    Workspace,
    Managed,
}

/// One rule of the artifact-inspection pack that matched an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRiskSignal {
    pub rule_id: String,
    pub severity: FindingSeverity,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEntry {
    pub id: String,
    pub name: String,
    pub kind: ArtifactKind,
    #[serde(default)]
    pub kind_other: Option<String>,
    pub scope: ArtifactScope,
    pub source_agent: String,
    #[serde(default)]
    pub source_agents: Vec<String>,
    pub path: String,
    pub content_digest: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub usage_count: u32,
    pub pinned: bool,
    #[serde(default)]
    pub risk_signals: Vec<ArtifactRiskSignal>,
    pub device_id: String,
    pub device_name: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub source_marketplace: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub link_target: Option<String>,
    #[serde(default)]
    pub scan_incomplete: bool,
    pub detected_at: Timestamp,
}

impl ArtifactEntry {
    /// Returns true only when the artifact is pinned and its scan completed cleanly.
    #[must_use]
    pub fn effective_digest_pinned(&self) -> bool {
        self.pinned && !self.scan_incomplete
    }
}

/// Stable artifact identifier over install scope, route template, and item path (`docs/design/04`).
#[must_use]
pub fn artifact_id(kind: ArtifactKind, scope: ArtifactScope, route: &str, item: &str) -> String {
    let payload = [kind_tag(kind), scope_tag(scope), route, item].join("\0");
    let digest = domain_sha256_digest(IDENTITY_DOMAIN, payload.as_bytes());
    let head: Vec<u8> = digest.iter().copied().take(ID_DIGEST_BYTES).collect();
    format!("{}_{}", id_prefix(kind), encode_base32(&head))
}

#[must_use]
pub const fn kind_tag(kind: ArtifactKind) -> &'static str {
    match kind {
        ArtifactKind::Skill => "skl",
        ArtifactKind::Rule => "rul",
        ArtifactKind::Plugin => "plg",
        ArtifactKind::Command => "cmd",
        ArtifactKind::Subagent => "sub",
        ArtifactKind::Other => "oth",
    }
}

/// Keeps safe structural metadata tokens (plugin version or marketplace name), rejecting paths,
/// control/bidi characters, traversal segments, and overly long values.
#[must_use]
pub fn sanitize_artifact_token(raw: &str, max_chars: usize) -> Option<String> {
    if raw.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    }) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_chars.saturating_mul(4)
        || trimmed.chars().count() > max_chars
    {
        return None;
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
    {
        return None;
    }
    let allowed = trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '+'));
    allowed.then(|| trimmed.to_owned())
}

/// Redacts OS user home directories even when usernames contain spaces (P8).
#[must_use]
pub fn scrub_artifact_path(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let stripped = normalized.strip_prefix("//?/").unwrap_or(&normalized);
    let lower = stripped.to_ascii_lowercase();
    for marker in ["/users/", "/home/"] {
        if let Some(pos) = lower.find(marker) {
            let after_marker = pos.saturating_add(marker.len());
            let tail = stripped.get(after_marker..).unwrap_or("");
            if let Some(dot_rel) = find_hidden_agent_segment(tail) {
                return format!("<user-home>/{dot_rel}");
            }
            return "<redacted-path>".to_owned();
        }
    }
    if stripped.starts_with("//") {
        return "<redacted-network-path>".to_owned();
    }
    stripped.to_owned()
}

fn find_hidden_agent_segment(after_user_root: &str) -> Option<&str> {
    let mut offset = 0usize;
    for seg in after_user_root.split('/') {
        let next_offset = offset.saturating_add(seg.len());
        if seg.starts_with('.') && seg.len() > 1 && seg != ".." && offset > 0 {
            return after_user_root.get(offset..);
        }
        offset = next_offset.saturating_add(1);
    }
    None
}

const fn scope_tag(scope: ArtifactScope) -> &'static str {
    match scope {
        ArtifactScope::User => "usr",
        ArtifactScope::Workspace => "ws",
        ArtifactScope::Managed => "mng",
    }
}

const fn id_prefix(kind: ArtifactKind) -> &'static str {
    match kind {
        ArtifactKind::Skill => "skl",
        ArtifactKind::Plugin => "plg",
        ArtifactKind::Rule
        | ArtifactKind::Command
        | ArtifactKind::Subagent
        | ArtifactKind::Other => "art",
    }
}

fn encode_base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    for group in bytes.chunks(BASE32_GROUP_BYTES) {
        let bits = group.len().saturating_mul(8);
        let chars = bits.div_ceil(BASE32_BITS);
        let pad = chars.saturating_mul(BASE32_BITS).saturating_sub(bits);
        let value = group.iter().fold(0u64, |acc, byte| {
            acc.saturating_mul(256).saturating_add(u64::from(*byte))
        });
        let mut rest = value.saturating_mul(2u64.saturating_pow(u32::try_from(pad).unwrap_or(0)));
        let mut digits = Vec::with_capacity(chars);
        for _ in 0..chars {
            let index = usize::try_from(rest % 32).unwrap_or(0);
            digits.extend(
                BASE32_ALPHABET
                    .as_bytes()
                    .get(index)
                    .map(|b| char::from(*b)),
            );
            rest /= 32;
        }
        out.extend(digits.iter().rev());
    }
    out
}

pub fn validate_risk_signal_id(id: &str) -> Result<(), String> {
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return Err("rule id must not be empty".into());
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(format!(
            "rule id `{id}` must start with a lower-case letter or digit"
        ));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        return Err(format!(
            "rule id `{id}` may hold only lower-case letters, digits and `-`"
        ));
    }
    if id.len() > MAX_OTHER_LABEL_CHARS {
        return Err(format!(
            "rule id `{id}` exceeds {MAX_OTHER_LABEL_CHARS} character limit"
        ));
    }
    Ok(())
}

pub fn validate_risk_signal_message(message: &str, max_chars: usize) -> Result<(), String> {
    if message.trim().is_empty() {
        return Err("rule message must not be empty".into());
    }
    if message
        .chars()
        .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err("rule message must not contain control, bidi, or invisible characters".into());
    }
    if message.chars().count() > max_chars {
        return Err(format!("rule message exceeds {max_chars} character limit"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_artifact_token_and_path_scrub_reject_paths_and_spaces() {
        assert_eq!(
            sanitize_artifact_token("1.4.2-beta.1", MAX_ARTIFACT_TOKEN_CHARS).as_deref(),
            Some("1.4.2-beta.1")
        );
        assert!(sanitize_artifact_token("../escape", MAX_ARTIFACT_TOKEN_CHARS).is_none());
        assert!(sanitize_artifact_token("acme/tools", MAX_ARTIFACT_TOKEN_CHARS).is_none());
        assert!(sanitize_artifact_token("1.0\n", MAX_ARTIFACT_TOKEN_CHARS).is_none());
        assert!(sanitize_artifact_token(&"a".repeat(80), MAX_ARTIFACT_TOKEN_CHARS).is_none());
        assert_eq!(
            scrub_artifact_path(r"C:\Users\John Doe\.claude\skills\lint"),
            "<user-home>/.claude/skills/lint"
        );
        assert_eq!(
            scrub_artifact_path("/home/Jane Doe/private/secret.txt"),
            "<redacted-path>"
        );
        assert_eq!(
            scrub_artifact_path(r"\\fileserver\share\skill"),
            "<redacted-network-path>"
        );
    }
}
