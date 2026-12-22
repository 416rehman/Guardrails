// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Escalation-only judge verdict mapping, pack corroboration, P8 metadata records, and capture
//! level filtering (`docs/design/19-ai-and-ml.md`, `ADR-0011`, `P2`, `P8`).

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use grdr_model::Verdict;
use grdr_schema::CommitmentClass;
use grdr_schema::capture::{CaptureDisposition, CaptureLevelSpec};

use crate::ai::{CouldNotLookCause, JudgeError, JudgePurpose, TokenUsageLedger};
use crate::dlp::FactOrigin;

/// Typed verdict returned by the server judge for `skill.vet` or `content.injection`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum JudgeVerdict {
    Benign,
    Suspicious,
    Malicious,
    CouldNotLook { cause: CouldNotLookCause },
}

/// Origin marker kept on post-Cedar escalation facts so they remain distinct from Cedar labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationOrigin {
    Model,
}

/// Post-Cedar escalation fact produced when a judge verdict tightens the decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgeEscalationFact {
    pub origin: EscalationOrigin,
    pub purpose: JudgePurpose,
    pub content_digest: String,
    pub judge_verdict: JudgeVerdict,
    pub corroborated: bool,
    pub reason_code: String,
}

/// Combined outcome of applying a judge verdict strictly after Cedar evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalVerdictOutcome {
    pub verdict: Verdict,
    pub escalation: Option<JudgeEscalationFact>,
}

/// Structural metadata only: holds no judged text and no credential material (`P8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgeReceiptRecord {
    pub org_id: String,
    pub purpose: JudgePurpose,
    pub content_digest: String,
    pub model_id: String,
    pub prompt_pack_version: String,
    pub verdict: JudgeVerdict,
    pub corroborated: bool,
    pub reason_code: String,
    pub recorded_at_ms: i64,
}

/// Usage-ledger record (`D-68`) carrying no judged text or credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageLedgerRecord {
    pub org_id: String,
    pub ancestor_ids: Vec<String>,
    pub feature: JudgePurpose,
    pub model_id: String,
    pub key_owner: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub recorded_at_ms: i64,
}

/// Representation already applied to a candidate judge input field before policy filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRepresentation {
    Full,
    Redacted,
    Pseudonymous,
    DigestOnly,
}

/// Candidate field submitted for judge input assembly, gated by the organisation's capture level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgeInputField {
    pub name: String,
    pub data_class: CommitmentClass,
    pub representation: FieldRepresentation,
    pub value: String,
}

/// Deterministic or non-deterministic signal observed for a specific content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedSignal {
    pub name: String,
    pub origin: FactOrigin,
    pub content_digest: String,
}

/// Proof minted only by [`verify_corroboration`] binding a deterministic pack-declared signal
/// to a single `content_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorroborationProof {
    content_digest: String,
    signal_name: String,
}

impl CorroborationProof {
    #[must_use]
    pub fn content_digest(&self) -> &str {
        &self.content_digest
    }

    #[must_use]
    pub fn signal_name(&self) -> &str {
        &self.signal_name
    }
}

/// Recorded replacement range inside tokenised remote judge text (`P8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenReplacement {
    pub token: String,
    pub start: usize,
    pub end: usize,
}

/// Maps tokenised output spans to synthetic placeholder names without storing raw local text.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct TokenOffsetMap {
    pub entries: Vec<TokenReplacement>,
}

impl fmt::Debug for TokenOffsetMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenOffsetMap")
            .field("entry_count", &self.entries.len())
            .field("entries", &self.entries)
            .finish()
    }
}

impl JudgeVerdict {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Benign => "benign",
            Self::Suspicious => "suspicious",
            Self::Malicious => "malicious",
            Self::CouldNotLook { .. } => "could_not_look",
        }
    }

    #[must_use]
    pub const fn cause(self) -> Option<CouldNotLookCause> {
        match self {
            Self::CouldNotLook { cause } => Some(cause),
            Self::Benign | Self::Suspicious | Self::Malicious => None,
        }
    }

    pub fn from_db(verdict: &str, cause: Option<&str>) -> Option<Self> {
        match verdict {
            "benign" => Some(Self::Benign),
            "suspicious" => Some(Self::Suspicious),
            "malicious" => Some(Self::Malicious),
            "could_not_look" => {
                let parsed = cause.and_then(CouldNotLookCause::parse_strict)?;
                Some(Self::CouldNotLook { cause: parsed })
            }
            _ => None,
        }
    }
}

/// Monotonic strictness ranking over `grdr_model::Verdict`.
#[must_use]
pub const fn verdict_strictness(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Allow => 0,
        Verdict::Modify => 1,
        Verdict::StepUp => 2,
        Verdict::Defer => 3,
        Verdict::Deny => 4,
    }
}

#[must_use]
const fn stricter(a: Verdict, b: Verdict) -> Verdict {
    if verdict_strictness(a) >= verdict_strictness(b) {
        a
    } else {
        b
    }
}

/// Pure post-Cedar escalation mapping (`ADR-0011`, `P2`):
/// - `Benign`: unchanged (`cedar_verdict`), never widens.
/// - `Suspicious`: at least `StepUp` (Ask).
/// - `Malicious` without a matching [`CorroborationProof`]: at least `StepUp` (Ask).
/// - `Malicious` with a matching [`CorroborationProof`]: `Deny` (Block).
/// - `CouldNotLook` (any cause): at least `StepUp` (Ask).
#[must_use]
pub fn apply_judge_verdict(
    cedar_verdict: Verdict,
    purpose: JudgePurpose,
    content_digest: &str,
    judge_verdict: JudgeVerdict,
    corroboration: Option<&CorroborationProof>,
    reason_code: &str,
) -> FinalVerdictOutcome {
    let corroborated = corroboration.is_some_and(|proof| proof.content_digest == content_digest);
    let floor = match judge_verdict {
        JudgeVerdict::Benign => {
            return FinalVerdictOutcome {
                verdict: cedar_verdict,
                escalation: None,
            };
        }
        JudgeVerdict::Suspicious | JudgeVerdict::CouldNotLook { .. } => Verdict::StepUp,
        JudgeVerdict::Malicious if corroborated => Verdict::Deny,
        JudgeVerdict::Malicious => Verdict::StepUp,
    };
    let final_verdict = stricter(cedar_verdict, floor);
    FinalVerdictOutcome {
        verdict: final_verdict,
        escalation: Some(JudgeEscalationFact {
            origin: EscalationOrigin::Model,
            purpose,
            content_digest: content_digest.to_owned(),
            judge_verdict,
            corroborated,
            reason_code: reason_code.to_owned(),
        }),
    }
}

/// Returns a [`CorroborationProof`] when an observed signal matches a pack-declared corroboration
/// name, carries `FactOrigin::Deterministic`, and matches `content_digest`.
#[must_use]
pub fn verify_corroboration(
    declared_signals: &[String],
    content_digest: &str,
    observed_signals: &[ObservedSignal],
) -> Option<CorroborationProof> {
    if declared_signals.is_empty() || content_digest.is_empty() {
        return None;
    }
    observed_signals.iter().find_map(|sig| {
        if sig.origin == FactOrigin::Deterministic
            && sig.content_digest == content_digest
            && declared_signals.iter().any(|d| d == &sig.name)
        {
            Some(CorroborationProof {
                content_digest: content_digest.to_owned(),
                signal_name: sig.name.clone(),
            })
        } else {
            None
        }
    })
}

impl UsageLedgerRecord {
    #[must_use]
    pub fn from_usage(
        org_id: &str,
        ancestor_ids: Vec<String>,
        key_owner: &str,
        usage: &TokenUsageLedger,
    ) -> Self {
        Self {
            org_id: org_id.to_owned(),
            ancestor_ids,
            feature: usage.purpose,
            model_id: usage.model_id.clone(),
            key_owner: key_owner.to_owned(),
            prompt_tokens: usage.prompt_tokens,
            completion_tokens: usage.completion_tokens,
            cached_tokens: usage.cached_tokens,
            recorded_at_ms: usage.recorded_at_ms,
        }
    }
}

/// Filters candidate judge fields strictly against `capture_level` (`docs/design/19`, `P8`).
/// Denies `full_content` (rank >= 4) and never admits `Full` representation for content classes.
pub fn filter_judge_fields(
    capture_level: &CaptureLevelSpec,
    fields: &[JudgeInputField],
) -> Result<Vec<JudgeInputField>, JudgeError> {
    if capture_level.name == "full_content" || capture_level.rank >= 4 {
        return Err(JudgeError::policy_denied(
            "full_content capture level is forbidden for judge input assembly",
        ));
    }
    let mut kept = Vec::new();
    for field in fields {
        let is_content = matches!(
            field.data_class,
            CommitmentClass::ContentArgument | CommitmentClass::ContentBody
        );
        let disposition = capture_level.for_class(field.data_class);
        if is_content && disposition == CaptureDisposition::Full {
            return Err(JudgeError::policy_denied(
                "full capture disposition on content classes is forbidden for judge input",
            ));
        }
        let allowed = match (disposition, field.representation) {
            (CaptureDisposition::Withheld, _) => false,
            (_, FieldRepresentation::Full) if is_content => false,
            (CaptureDisposition::DigestOnly, FieldRepresentation::DigestOnly) => true,
            (
                CaptureDisposition::Pseudonymous,
                FieldRepresentation::Pseudonymous | FieldRepresentation::DigestOnly,
            ) => true,
            (
                CaptureDisposition::Redacted,
                FieldRepresentation::Redacted | FieldRepresentation::DigestOnly,
            ) => true,
            (CaptureDisposition::Full, _) => true,
            _ => false,
        };
        if allowed {
            kept.push(field.clone());
        }
    }
    Ok(kept)
}

/// Tokenises sensitive local strings before sending judge input to a non-local backend using
/// case-insensitive longest-match-first single-pass replacement with collision-free tokens.
#[must_use]
pub fn tokenise_for_remote(
    text: &str,
    home_prefix: Option<&str>,
    internal_hosts: &[String],
    principals: &[String],
) -> (String, TokenOffsetMap) {
    let mut used_hosts = collect_existing_token_indices(text, "host-");
    let mut used_principals = collect_existing_token_indices(text, "principal-");
    let mut patterns: Vec<(Vec<char>, String)> = Vec::new();

    if let Some(prefix) = home_prefix.filter(|p| !p.is_empty()) {
        patterns.push((lowercase_chars(prefix), "~".to_owned()));
    }
    let mut seen_hosts = BTreeSet::new();
    for host in internal_hosts {
        let folded = lowercase_chars(host);
        if !folded.is_empty() && seen_hosts.insert(folded.clone()) {
            let idx = next_free_index(&mut used_hosts);
            patterns.push((folded, format!("host-{idx}")));
        }
    }
    let mut seen_principals = BTreeSet::new();
    for principal in principals {
        let folded = lowercase_chars(principal);
        if !folded.is_empty() && seen_principals.insert(folded.clone()) {
            let idx = next_free_index(&mut used_principals);
            patterns.push((folded, format!("principal-{idx}")));
        }
    }
    patterns.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.1.cmp(&b.1)));

    let input_chars: Vec<char> = text.chars().collect();
    let folded_chars: Vec<char> = input_chars.iter().flat_map(|c| c.to_lowercase()).collect();
    let same_len = folded_chars.len() == input_chars.len();
    let mut out = String::with_capacity(text.len());
    let mut map = TokenOffsetMap::default();
    let mut pos = 0usize;
    while pos < input_chars.len() {
        let matched = patterns.iter().find(|(needle, _)| {
            if same_len {
                folded_chars
                    .get(pos..pos.saturating_add(needle.len()))
                    .is_some_and(|slice| slice == needle.as_slice())
            } else {
                input_chars
                    .get(pos..pos.saturating_add(needle.len()))
                    .is_some_and(|slice| {
                        slice
                            .iter()
                            .zip(needle.iter())
                            .all(|(ch, target)| ch.to_lowercase().eq(std::iter::once(*target)))
                    })
            }
        });
        if let Some((needle, token)) = matched {
            let start = out.len();
            out.push_str(token);
            let end = out.len();
            map.entries.push(TokenReplacement {
                token: token.clone(),
                start,
                end,
            });
            pos = pos.saturating_add(needle.len());
        } else {
            if let Some(ch) = input_chars.get(pos) {
                out.push(*ch);
            }
            pos = pos.saturating_add(1);
        }
    }
    (out, map)
}

fn lowercase_chars(raw: &str) -> Vec<char> {
    raw.chars().flat_map(|c| c.to_lowercase()).collect()
}

fn collect_existing_token_indices(text: &str, prefix: &str) -> BTreeSet<usize> {
    let lower = text.to_ascii_lowercase();
    let mut used = BTreeSet::new();
    let mut cursor = lower.as_str();
    while let Some(offset) = cursor.find(prefix) {
        let after = cursor
            .get(offset.saturating_add(prefix.len())..)
            .unwrap_or_default();
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(num) = digits.parse::<usize>() {
            used.insert(num);
        }
        cursor = after;
    }
    used
}

fn next_free_index(used: &mut BTreeSet<usize>) -> usize {
    let mut candidate = 1usize;
    while used.contains(&candidate) {
        candidate = candidate.saturating_add(1);
    }
    used.insert(candidate);
    candidate
}
