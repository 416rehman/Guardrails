// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Threat intel index lookup and observable extraction helpers for `grdr-engine`.

use grdr_intel::index::{IntelCircuitBreaker, IntelIndex, ReputationVerdict};
use grdr_intel::pack::validate_intel_pack_json;
use grdr_intel::record::ObservableKind;
use grdr_model::{
    ActionAttempt, ActionClass, Finding, FindingClass, FindingLifecycle, FindingSeverity, Mode,
    Verdict,
};
use grdr_wire::messages::EngineForwardFrame;
use jiff::Timestamp;

use crate::detections::DetectionOutcome;
use crate::types::EngineError;

pub(crate) fn load_intel_indexes<N: AsRef<str>, J: AsRef<str>>(
    packs: &[(N, J)],
) -> Result<Vec<IntelIndex>, EngineError> {
    let mut indexes = Vec::with_capacity(packs.len());
    for (name, raw_json) in packs {
        indexes.push(load_intel_index(name.as_ref(), raw_json.as_ref())?);
    }
    Ok(indexes)
}

pub(crate) fn load_intel_index(name: &str, raw_json: &str) -> Result<IntelIndex, EngineError> {
    let pack = validate_intel_pack_json(raw_json)
        .map_err(|err| EngineError::InvalidBundle(format!("intel pack {name} invalid: {err}")))?;
    IntelIndex::from_pack(&pack).map_err(|err| {
        EngineError::InvalidBundle(format!("intel index {name} build failed: {err}"))
    })
}

pub(crate) fn evaluate_intel_observables<'a>(
    indexes: impl Iterator<Item = &'a IntelIndex> + Clone,
    breaker: &mut IntelCircuitBreaker,
    attempt: &ActionAttempt,
    fwd: &EngineForwardFrame,
    now_wall: Timestamp,
    outcome: &mut DetectionOutcome,
) {
    for (kind, value) in extract_observables(attempt, fwd) {
        for index in indexes.clone() {
            if let Ok(lookup) = index.lookup_with_tier(
                kind,
                &value,
                &attempt.device_id,
                now_wall.as_millisecond(),
                Mode::Block,
                breaker,
            ) {
                apply_intel_verdict(attempt, &lookup.verdict, &value, now_wall, outcome);
            }
        }
    }
}

pub(crate) fn derive_target_classes<'a>(
    attempt: &ActionAttempt,
    tags: &'a [String],
) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = tags.iter().map(String::as_str).collect();
    if matches!(
        attempt.action_class,
        ActionClass::FileRead | ActionClass::CredUse
    ) {
        let lower = attempt.target.to_ascii_lowercase();
        if (lower.contains(".ssh") || lower.contains(".aws") || lower.contains("id_rsa"))
            && !out.contains(&"credential-store")
        {
            out.push("credential-store");
        }
    }
    out
}

pub(crate) fn pick_stricter(a: Option<Verdict>, b: Option<Verdict>) -> Option<Verdict> {
    match (a, b) {
        (Some(Verdict::Deny), _) | (_, Some(Verdict::Deny)) => Some(Verdict::Deny),
        (Some(Verdict::StepUp), _) | (_, Some(Verdict::StepUp)) => Some(Verdict::StepUp),
        (Some(x), _) => Some(x),
        (None, y) => y,
    }
}

pub(crate) fn redact_target_for_finding(target: &str, has_secret: bool) -> String {
    if has_secret {
        return "[redacted:secret-content]".to_owned();
    }
    let mut cleaned = String::with_capacity(target.len().min(256));
    for word in target.split_whitespace() {
        if !cleaned.is_empty() {
            cleaned.push(' ');
        }
        cleaned.push_str(&scrub_target_word(word));
        if cleaned.len() >= 256 {
            break;
        }
    }
    cleaned.chars().take(256).collect()
}

fn scrub_target_word(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    for marker in [
        "sk-",
        "ghp_",
        "gho_",
        "ghs_",
        "glpat-",
        "akia",
        "xoxb-",
        "xoxp-",
        "bearer ",
        "token=",
        "password=",
        "secret=",
        "api_key=",
    ] {
        if lower.contains(marker) && !lower.contains("://") {
            return "[redacted:secret-content]".to_owned();
        }
    }
    if let Some((scheme, rest)) = word.split_once("://").filter(|(s, _)| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-')
    }) {
        let without_frag = rest.split('#').next().unwrap_or(rest);
        let (before_query, had_query) = match without_frag.split_once('?') {
            Some((path, _)) => (path, true),
            None => (without_frag, false),
        };
        let (authority, path) = match before_query.split_once('/') {
            Some((auth, tail)) => (auth, Some(tail)),
            None => (before_query, None),
        };
        let safe_host = match authority.rsplit_once('@') {
            Some((_, host)) => format!("<redacted-userinfo>@{host}"),
            None => authority.to_owned(),
        };
        let mut rebuilt = format!("{scheme}://{safe_host}");
        if let Some(p) = path {
            rebuilt.push('/');
            rebuilt.push_str(p);
        }
        if had_query {
            rebuilt.push_str("?<redacted-query>");
        }
        return rebuilt;
    }
    for marker in [
        "sk-",
        "ghp_",
        "gho_",
        "ghs_",
        "glpat-",
        "akia",
        "xoxb-",
        "xoxp-",
        "token=",
        "password=",
        "secret=",
        "api_key=",
    ] {
        if lower.contains(marker) {
            return "[redacted:secret-content]".to_owned();
        }
    }
    word.to_owned()
}

fn apply_intel_verdict(
    attempt: &ActionAttempt,
    verdict: &ReputationVerdict,
    observable: &str,
    now_wall: Timestamp,
    outcome: &mut DetectionOutcome,
) {
    let (m, severity, label) = match verdict {
        ReputationVerdict::Malicious(m) => (m, FindingSeverity::Critical, "malicious"),
        ReputationVerdict::Suspicious(m) => (m, FindingSeverity::High, "suspicious"),
        ReputationVerdict::Vulnerable(m) => (m, FindingSeverity::Medium, "vulnerable"),
        ReputationVerdict::Withdrawn | ReputationVerdict::Unrated => return,
    };
    let safe_observable = redact_target_for_finding(observable, false);
    let next_v = match m.effective_mode {
        Mode::Block => Some(Verdict::Deny),
        Mode::Ask => Some(Verdict::StepUp),
        Mode::Watch | Mode::Off => None,
    };
    outcome.escalated_verdict = pick_stricter(outcome.escalated_verdict, next_v);
    if next_v.is_some() && outcome.override_rule_id.is_none() {
        outcome.override_rule_id = Some(format!("intel.{}", m.entry.record_id));
        outcome.override_reason = Some(format!(
            "Threat intel `{}` matched {label} observable `{safe_observable}`.",
            m.entry.record_id
        ));
    }
    outcome.findings.push(Finding {
        organisation: None,
        id: format!("fnd_intel_{}_{}", attempt.id, m.entry.record_id),
        session_id: attempt.session_id.clone(),
        device_id: attempt.device_id.clone(),
        device_name: attempt.device_name.clone(),
        agent_name: attempt.agent_name.clone(),
        class: FindingClass::Threat,
        finding_class_other: None,
        severity,
        lifecycle: FindingLifecycle::Open,
        rule_id: Some(format!("intel.{}", m.entry.record_id)),
        title: format!("Threat intel {label} observable match"),
        summary: format!(
            "Observable matched {} record {} (mode={:?})",
            label, m.entry.record_id, m.effective_mode
        ),
        target: safe_observable,
        detected_at: now_wall,
    });
}

fn extract_observables(
    attempt: &ActionAttempt,
    fwd: &EngineForwardFrame,
) -> Vec<(ObservableKind, String)> {
    let mut out = Vec::new();
    for raw in [&attempt.target, &fwd.command_line] {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        for token in trimmed.split_whitespace() {
            if token.starts_with("pkg:") {
                out.push((ObservableKind::PackagePurl, token.to_owned()));
            } else if token.starts_with("https://") || token.starts_with("http://") {
                out.push((ObservableKind::Url, token.to_owned()));
                if let Some(host) = extract_url_host(token) {
                    out.push((ObservableKind::Domain, host));
                }
            } else if token.starts_with("GHSA-") {
                out.push((ObservableKind::Ghsa, token.to_owned()));
            } else if token.starts_with("CVE-") {
                out.push((ObservableKind::Cve, token.to_owned()));
            } else if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
                out.push((ObservableKind::Sha256, token.to_ascii_lowercase()));
            }
        }
    }
    out
}

fn extract_url_host(url: &str) -> Option<String> {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = without_scheme.split('/').next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if host_port.starts_with('[') {
        host_port.split(']').next()?.trim_start_matches('[')
    } else {
        host_port.split(':').next()?
    };
    let lower = host.trim().to_ascii_lowercase();
    if lower.is_empty() { None } else { Some(lower) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_url_userinfo_query_tokens_and_secrets_in_findings() {
        let with_userinfo =
            "https://alice:hunter2@evil.example/exfil?token=ghp_SecretToken12345#frag";
        let scrubbed = redact_target_for_finding(with_userinfo, false);
        assert!(!scrubbed.contains("hunter2"), "got {scrubbed}");
        assert!(!scrubbed.contains("alice"), "got {scrubbed}");
        assert!(!scrubbed.contains("ghp_"), "got {scrubbed}");
        assert!(
            scrubbed.contains("https://<redacted-userinfo>@evil.example/exfil?<redacted-query>")
        );

        let raw_secret = redact_target_for_finding("sk-proj-supersecretkeyvalue123456", false);
        assert_eq!(raw_secret, "[redacted:secret-content]");
    }
}
