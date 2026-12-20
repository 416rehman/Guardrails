// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Compact signed binary floor table (`GRDRFLT1`) shared between daemon compiler
//! and fail-safe hook fallback without `serde_json` (`docs/design/11`, `docs/design/07`).

use std::borrow::Cow;
use std::fmt;

use grdr_crypto::{SigningKeypair, verify_bytes};
use grdr_fastpath::{
    FLOOR_FORMAT_MAGIC, FLOOR_FORMAT_VERSION, FastActionClass, FastVerdict, starts_with_norm_icase,
    target_matches_contain_needle,
};

use crate::codes;
use crate::floor_canon::canonical_form;
use crate::floor_cursor::{
    Cursor, MAX_AGENTS_PER_RULE, MAX_PATTERN_LEN, MAX_RULE_ID_LEN, decode_floor_rule,
};

const FLOOR_SIG_DOMAIN: &str = "grdr.floor.v1\0";
pub const MAX_FLOOR_BYTES: usize = 64 * 1024;
pub const MAX_FLOOR_RULES: usize = 512;
const MAX_SIG_B64_LEN: usize = 256;
const MIN_RULE_WIRE_LEN: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloorBinError {
    Truncated {
        offset: usize,
    },
    InvalidHeader,
    TooManyRules {
        count: usize,
        max: usize,
    },
    MalformedField {
        detail: String,
    },
    UntrustedSignature,
    Expired {
        expires_at_unix_s: i64,
        now_unix_s: i64,
    },
    TableTooLarge {
        len: usize,
        max: usize,
    },
    EmptyTrustedKeys,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloorTableFreshness {
    Fresh,
    Stale { expired_at_unix_s: i64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedFloorTable {
    pub document: FloorTableDocument,
    pub freshness: FloorTableFreshness,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FloorMatchKind {
    #[default]
    Contains = 0,
    Prefix = 1,
    Any = 2,
    /// Class-level verdict that applies only while the policy engine cannot answer.
    OnEngineLoss = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorRuleRecord {
    pub action_class: FastActionClass,
    pub verdict: FastVerdict,
    pub match_kind: FloorMatchKind,
    pub rule_id: String,
    pub pattern: String,
    pub agents: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorTableDocument {
    pub epoch: u64,
    pub expires_at_unix_s: i64,
    pub signer_key_id: String,
    pub rules: Vec<FloorRuleRecord>,
}

impl FloorBinError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Truncated { .. } => codes::CODE_WIRE_FLOOR_TRUNCATED,
            Self::InvalidHeader => codes::CODE_WIRE_FLOOR_INVALID_HEADER,
            Self::TooManyRules { .. } => codes::CODE_WIRE_FLOOR_TOO_MANY_RULES,
            Self::MalformedField { .. } => codes::CODE_WIRE_FLOOR_MALFORMED_FIELD,
            Self::UntrustedSignature => codes::CODE_WIRE_FLOOR_UNTRUSTED_SIGNATURE,
            Self::Expired { .. } => codes::CODE_WIRE_FLOOR_EXPIRED,
            Self::TableTooLarge { .. } => codes::CODE_WIRE_FLOOR_TOO_LARGE,
            Self::EmptyTrustedKeys => codes::CODE_WIRE_FLOOR_EMPTY_KEYS,
        }
    }
}

impl fmt::Display for FloorBinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { offset } => {
                write!(
                    f,
                    "{}: floor table truncated at offset {offset}",
                    self.code()
                )
            }
            Self::InvalidHeader => {
                write!(f, "{}: invalid floor table magic or version", self.code())
            }
            Self::TooManyRules { count, max } => write!(
                f,
                "{}: floor table rule count {count} exceeds maximum {max}",
                self.code()
            ),
            Self::MalformedField { detail } => write!(
                f,
                "{}: floor table string or signature field malformed: {detail}",
                self.code()
            ),
            Self::UntrustedSignature => write!(
                f,
                "{}: floor table signature rejected or key untrusted",
                self.code()
            ),
            Self::Expired {
                expires_at_unix_s,
                now_unix_s,
            } => write!(
                f,
                "{}: floor table expired at {expires_at_unix_s} (now {now_unix_s})",
                self.code()
            ),
            Self::TableTooLarge { len, max } => write!(
                f,
                "{}: floor table size {len} exceeds maximum {max} bytes",
                self.code()
            ),
            Self::EmptyTrustedKeys => {
                write!(f, "{}: trusted floor key set cannot be empty", self.code())
            }
        }
    }
}

impl std::error::Error for FloorBinError {}

/// A target read once, in its raw and canonical spelling, so every row compares both.
struct FloorTarget<'a> {
    raw: &'a str,
    canonical: Cow<'a, str>,
}

impl<'a> FloorTarget<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            raw,
            canonical: canonical_form(raw),
        }
    }
}

impl FloorRuleRecord {
    /// Whether this pattern row decides `target`, read raw and in canonical spelling (backslashes,
    /// quotes, dot segments, whitespace and split short flags folded). An engine-unavailable row
    /// never matches here; see [`Self::applies_on_engine_loss`].
    #[must_use]
    pub fn matches(&self, action: FastActionClass, agent: &str, target: &str) -> bool {
        self.matches_target(action, agent, &FloorTarget::new(target))
    }

    fn matches_target(
        &self,
        action: FastActionClass,
        agent: &str,
        target: &FloorTarget<'_>,
    ) -> bool {
        if !self.covers(action, agent) {
            return false;
        }
        match self.match_kind {
            FloorMatchKind::Any => true,
            FloorMatchKind::Contains => self.pattern_hits(target, |t, p| {
                target_matches_contain_needle(&self.rule_id, t, p)
            }),
            FloorMatchKind::Prefix => self.pattern_hits(target, starts_with_norm_icase),
            FloorMatchKind::OnEngineLoss => false,
        }
    }

    fn pattern_hits(&self, target: &FloorTarget<'_>, hit: impl Fn(&str, &str) -> bool) -> bool {
        if hit(target.raw, &self.pattern) {
            return true;
        }
        let pattern = canonical_form(&self.pattern);
        let rewritten =
            matches!(target.canonical, Cow::Owned(_)) || matches!(pattern, Cow::Owned(_));
        rewritten && hit(&target.canonical, &pattern)
    }

    /// Whether this class-level row decides `action` from `agent` while the engine cannot answer.
    #[must_use]
    pub fn applies_on_engine_loss(&self, action: FastActionClass, agent: &str) -> bool {
        self.match_kind == FloorMatchKind::OnEngineLoss && self.covers(action, agent)
    }

    fn covers(&self, action: FastActionClass, agent: &str) -> bool {
        self.action_class == action
            && (self.agents.is_empty()
                || self
                    .agents
                    .iter()
                    .any(|pat| grdr_fastpath::agent_matches(pat, agent)))
    }
}

/// Whether the policy engine's verdict is available where the floor is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineReach {
    /// The engine answered; the floor only keeps its pattern rows from being weakened.
    Answered,
    /// No engine verdict: the daemon lost its engine, or a shim cannot reach the daemon.
    /// Engine-unavailable rows apply.
    Unavailable,
}

/// The strictest row (Deny over `StepUp` over Allow, the first on a tie) that decides `action`
/// from `agent` on any of `targets`. The daemon and every shim read the floor through this, so
/// one table gives one answer wherever the engine's verdict is missing.
#[must_use]
pub fn strictest_floor_match<'a>(
    rules: impl IntoIterator<Item = &'a FloorRuleRecord>,
    action: FastActionClass,
    agent: &str,
    targets: &[&str],
    engine: EngineReach,
) -> Option<&'a FloorRuleRecord> {
    let targets: Vec<FloorTarget<'_>> = targets.iter().map(|raw| FloorTarget::new(raw)).collect();
    let mut best: Option<&FloorRuleRecord> = None;
    for rule in rules {
        let decides = targets
            .iter()
            .any(|target| rule.matches_target(action, agent, target))
            || (engine == EngineReach::Unavailable && rule.applies_on_engine_loss(action, agent));
        if decides
            && best.is_none_or(|prev| {
                floor_verdict_rank(rule.verdict) > floor_verdict_rank(prev.verdict)
            })
        {
            best = Some(rule);
        }
    }
    best
}

#[must_use]
pub const fn floor_verdict_rank(verdict: FastVerdict) -> u8 {
    match verdict {
        FastVerdict::Allow => 0,
        FastVerdict::StepUp => 1,
        FastVerdict::Deny => 2,
    }
}

pub fn encode_signed_floor_table(
    doc: &FloorTableDocument,
    signing_key: &SigningKeypair,
) -> Result<Vec<u8>, FloorBinError> {
    if doc.rules.len() > MAX_FLOOR_RULES {
        return Err(FloorBinError::TooManyRules {
            count: doc.rules.len(),
            max: MAX_FLOOR_RULES,
        });
    }
    if doc.signer_key_id.is_empty()
        || doc.signer_key_id.len() > MAX_RULE_ID_LEN
        || doc.signer_key_id.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(FloorBinError::MalformedField {
            detail: "signer_key_id must be 1..=256 bytes without whitespace".to_string(),
        });
    }
    if doc.signer_key_id != signing_key.key_id() {
        return Err(FloorBinError::MalformedField {
            detail: "signer_key_id must match signing key".to_string(),
        });
    }
    let key_id_len =
        u16::try_from(doc.signer_key_id.len()).map_err(|_| FloorBinError::MalformedField {
            detail: "signer_key_id too long".to_string(),
        })?;

    let mut body = Vec::new();
    body.extend_from_slice(FLOOR_FORMAT_MAGIC);
    body.extend_from_slice(&FLOOR_FORMAT_VERSION.to_le_bytes());
    body.extend_from_slice(&doc.epoch.to_le_bytes());
    body.extend_from_slice(&doc.expires_at_unix_s.to_le_bytes());
    body.extend_from_slice(&key_id_len.to_le_bytes());
    body.extend_from_slice(doc.signer_key_id.as_bytes());
    let rule_count = u32::try_from(doc.rules.len()).map_err(|_| FloorBinError::TooManyRules {
        count: doc.rules.len(),
        max: MAX_FLOOR_RULES,
    })?;
    body.extend_from_slice(&rule_count.to_le_bytes());

    for rule in &doc.rules {
        encode_floor_rule(&mut body, rule)?;
    }

    let sig_b64 = signing_key.sign_bytes(FLOOR_SIG_DOMAIN, &body);
    let sig_len = u16::try_from(sig_b64.len()).map_err(|_| FloorBinError::MalformedField {
        detail: "signature length overflow".to_string(),
    })?;
    body.extend_from_slice(&sig_len.to_le_bytes());
    body.extend_from_slice(sig_b64.as_bytes());
    if body.len() > MAX_FLOOR_BYTES {
        return Err(FloorBinError::TableTooLarge {
            len: body.len(),
            max: MAX_FLOOR_BYTES,
        });
    }
    Ok(body)
}

fn encode_floor_rule(body: &mut Vec<u8>, rule: &FloorRuleRecord) -> Result<(), FloorBinError> {
    let pattern_ok = match rule.match_kind {
        FloorMatchKind::Any | FloorMatchKind::OnEngineLoss => rule.pattern.is_empty(),
        FloorMatchKind::Contains | FloorMatchKind::Prefix => {
            !rule.pattern.is_empty() && rule.pattern.len() <= MAX_PATTERN_LEN
        }
    };
    if rule.rule_id.is_empty()
        || rule.rule_id.len() > MAX_RULE_ID_LEN
        || !pattern_ok
        || rule.agents.len() > MAX_AGENTS_PER_RULE
        || rule.agents.iter().any(|agent| {
            agent.is_empty()
                || agent.len() > MAX_RULE_ID_LEN
                || agent.bytes().any(|b| b.is_ascii_whitespace())
        })
    {
        return Err(FloorBinError::MalformedField {
            detail: "floor rule id, pattern, or agents malformed or exceeds bound".to_string(),
        });
    }
    let id_len = u16::try_from(rule.rule_id.len()).map_err(|_| FloorBinError::MalformedField {
        detail: "rule_id length overflow".to_string(),
    })?;
    let pat_len = u16::try_from(rule.pattern.len()).map_err(|_| FloorBinError::MalformedField {
        detail: "pattern length overflow".to_string(),
    })?;
    let agent_count =
        u16::try_from(rule.agents.len()).map_err(|_| FloorBinError::MalformedField {
            detail: "agent count overflow".to_string(),
        })?;
    body.push(rule.action_class as u8);
    body.push(rule.verdict as u8);
    body.push(rule.match_kind as u8);
    body.extend_from_slice(&id_len.to_le_bytes());
    body.extend_from_slice(rule.rule_id.as_bytes());
    body.extend_from_slice(&pat_len.to_le_bytes());
    body.extend_from_slice(rule.pattern.as_bytes());
    body.extend_from_slice(&agent_count.to_le_bytes());
    for agent in &rule.agents {
        let agent_len = u16::try_from(agent.len()).map_err(|_| FloorBinError::MalformedField {
            detail: "agent length overflow".to_string(),
        })?;
        body.extend_from_slice(&agent_len.to_le_bytes());
        body.extend_from_slice(agent.as_bytes());
    }
    Ok(())
}

/// Verifies Ed25519 signature over the bounded `GRDRFLT1` floor table before checking expiry.
/// Validly signed expired tables (or wall clock <= 0) return `FloorTableFreshness::Stale` per D-37.
pub fn verify_and_decode_floor_table(
    bytes: &[u8],
    trusted_pubkeys_b64: &[(&str, &str)],
    now_unix_s: i64,
) -> Result<VerifiedFloorTable, FloorBinError> {
    if bytes.len() > MAX_FLOOR_BYTES {
        return Err(FloorBinError::TableTooLarge {
            len: bytes.len(),
            max: MAX_FLOOR_BYTES,
        });
    }
    if trusted_pubkeys_b64.is_empty() {
        return Err(FloorBinError::EmptyTrustedKeys);
    }

    let mut cursor = Cursor::new(bytes);
    let magic = cursor.take(FLOOR_FORMAT_MAGIC.len())?;
    if magic != FLOOR_FORMAT_MAGIC {
        return Err(FloorBinError::InvalidHeader);
    }
    let version = cursor.read_u32_le()?;
    if version != FLOOR_FORMAT_VERSION {
        return Err(FloorBinError::InvalidHeader);
    }
    let epoch = cursor.read_u64_le()?;
    let expires_at_unix_s = cursor.read_i64_le()?;
    let signer_key_id = cursor.read_nonempty_string(MAX_RULE_ID_LEN, false)?;
    let rule_count =
        usize::try_from(cursor.read_u32_le()?).map_err(|_| FloorBinError::TooManyRules {
            count: usize::MAX,
            max: MAX_FLOOR_RULES,
        })?;
    if rule_count > MAX_FLOOR_RULES {
        return Err(FloorBinError::TooManyRules {
            count: rule_count,
            max: MAX_FLOOR_RULES,
        });
    }
    let min_rule_bytes =
        rule_count
            .checked_mul(MIN_RULE_WIRE_LEN)
            .ok_or(FloorBinError::TooManyRules {
                count: rule_count,
                max: MAX_FLOOR_RULES,
            })?;
    if cursor.remaining() < min_rule_bytes {
        return Err(FloorBinError::Truncated {
            offset: cursor.offset,
        });
    }

    let mut rules = Vec::with_capacity(rule_count);
    for _ in 0..rule_count {
        rules.push(decode_floor_rule(&mut cursor)?);
    }
    let body_end = cursor.offset;
    let sig_b64 = cursor.read_nonempty_string(MAX_SIG_B64_LEN, false)?;
    if cursor.offset != bytes.len() {
        return Err(FloorBinError::MalformedField {
            detail: "trailing bytes after floor table signature".to_string(),
        });
    }

    let body = bytes.get(..body_end).ok_or(FloorBinError::InvalidHeader)?;
    let verified = trusted_pubkeys_b64
        .iter()
        .filter(|(id, _)| *id == signer_key_id)
        .any(|(_, pubkey)| verify_bytes(pubkey, FLOOR_SIG_DOMAIN, body, &sig_b64).is_ok());
    if !verified {
        return Err(FloorBinError::UntrustedSignature);
    }

    let freshness = if now_unix_s <= 0 || expires_at_unix_s <= now_unix_s {
        FloorTableFreshness::Stale {
            expired_at_unix_s: expires_at_unix_s,
        }
    } else {
        FloorTableFreshness::Fresh
    };

    Ok(VerifiedFloorTable {
        document: FloorTableDocument {
            epoch,
            expires_at_unix_s,
            signer_key_id,
            rules,
        },
        freshness,
    })
}

pub fn verify_and_decode_fresh_floor_table(
    bytes: &[u8],
    trusted_pubkeys_b64: &[(&str, &str)],
    now_unix_s: i64,
) -> Result<FloorTableDocument, FloorBinError> {
    let verified = verify_and_decode_floor_table(bytes, trusted_pubkeys_b64, now_unix_s)?;
    match verified.freshness {
        FloorTableFreshness::Fresh => Ok(verified.document),
        FloorTableFreshness::Stale { expired_at_unix_s } => Err(FloorBinError::Expired {
            expires_at_unix_s: expired_at_unix_s,
            now_unix_s,
        }),
    }
}
