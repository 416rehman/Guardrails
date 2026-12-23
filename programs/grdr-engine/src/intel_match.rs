// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Threat intel index lookup and observable extraction helpers for `grdr-engine`.

use grdr_crypto::sha256_hex;
use grdr_intel::index::{IntelCircuitBreaker, IntelIndex, ReputationVerdict};
use grdr_intel::record::ObservableKind;
use grdr_intel::{sanitized_refusal_reason, validate_org_intel_pack_json};
use grdr_model::{
    ActionAttempt, ActionClass, Finding, FindingClass, FindingLifecycle, FindingSeverity, Mode,
    Verdict,
};
use grdr_wire::messages::EngineForwardFrame;
use jiff::Timestamp;

use crate::detections::DetectionOutcome;
use crate::types::{EngineError, IntelPackSource, IntelPacksSyncReport, RefusedOrgIntelPack};

#[derive(Debug, Clone)]
pub(crate) struct LoadedIntelIndex {
    pub(crate) index: IntelIndex,
    pub(crate) mode: Mode,
}

pub(crate) fn sync_org_intel_indexes(
    packs: &[IntelPackSource],
    org_intel_epoch: &mut u64,
    last_org_intel_digest: &mut String,
) -> (Vec<LoadedIntelIndex>, IntelPacksSyncReport) {
    let next_digest = org_intel_set_digest(packs);
    let epoch = if &next_digest != last_org_intel_digest {
        let next = org_intel_epoch.saturating_add(1);
        *org_intel_epoch = next;
        *last_org_intel_digest = next_digest;
        next
    } else {
        *org_intel_epoch
    };
    let mut indexes = Vec::with_capacity(packs.len());
    let mut refused = Vec::new();
    for pack in packs {
        if !matches!(pack.mode, Mode::Watch | Mode::Ask | Mode::Block) {
            refused.push(RefusedOrgIntelPack {
                name: pack.name.clone(),
                reason: "org-intel pack mode must be watch, ask, or block".to_owned(),
            });
            continue;
        }
        match load_intel_index_with_epoch(&pack.name, &pack.pack_json, epoch) {
            Ok(index) => indexes.push(LoadedIntelIndex {
                index,
                mode: pack.mode,
            }),
            Err((_, reason)) => refused.push(RefusedOrgIntelPack {
                name: pack.name.clone(),
                reason: reason.to_owned(),
            }),
        }
    }
    let report = IntelPacksSyncReport {
        loaded: indexes.len(),
        refused,
    };
    (indexes, report)
}

fn org_intel_set_digest(packs: &[IntelPackSource]) -> String {
    let mut buf = Vec::new();
    for pack in packs {
        let n_len = u32::try_from(pack.name.len()).unwrap_or(u32::MAX);
        buf.extend_from_slice(&n_len.to_le_bytes());
        buf.extend_from_slice(pack.name.as_bytes());
        buf.push(match pack.mode {
            Mode::Off => 0,
            Mode::Watch => 1,
            Mode::Ask => 2,
            Mode::Block => 3,
        });
        let p_len = u64::try_from(pack.pack_json.len()).unwrap_or(u64::MAX);
        buf.extend_from_slice(&p_len.to_le_bytes());
        buf.extend_from_slice(pack.pack_json.as_bytes());
    }
    sha256_hex(&buf)
}

pub(crate) fn load_intel_indexes<N: AsRef<str>, J: AsRef<str>>(
    packs: &[(N, J)],
) -> Result<Vec<LoadedIntelIndex>, EngineError> {
    let mut indexes = Vec::with_capacity(packs.len());
    for (name, raw_json) in packs {
        let index = load_intel_index_with_epoch(name.as_ref(), raw_json.as_ref(), 1)
            .map_err(|(err, _)| err)?;
        indexes.push(LoadedIntelIndex {
            index,
            mode: Mode::Block,
        });
    }
    Ok(indexes)
}

pub(crate) fn load_intel_index_with_epoch(
    name: &str,
    raw_json: &str,
    activation_epoch: u64,
) -> Result<IntelIndex, (EngineError, &'static str)> {
    let pack = validate_org_intel_pack_json(raw_json).map_err(|err| {
        let reason = sanitized_refusal_reason(&err);
        (
            EngineError::InvalidBundle(format!("intel pack {name} invalid: {reason}")),
            reason,
        )
    })?;
    IntelIndex::from_pack_with_guard_list(&pack, &pack.manifest.guard_domains, activation_epoch)
        .map_err(|err| {
            let reason = sanitized_refusal_reason(&err);
            (
                EngineError::InvalidBundle(format!("intel index {name} build failed: {reason}")),
                reason,
            )
        })
}

pub(crate) fn evaluate_intel_observables<'a>(
    indexes: impl Iterator<Item = &'a LoadedIntelIndex> + Clone,
    breaker: &mut IntelCircuitBreaker,
    attempt: &ActionAttempt,
    fwd: &EngineForwardFrame,
    now_wall: Timestamp,
    outcome: &mut DetectionOutcome,
) {
    for (kind, value) in extract_observables(attempt, fwd) {
        for loaded in indexes.clone() {
            if let Ok(lookup) = loaded.index.lookup_with_tier(
                kind,
                &value,
                &attempt.device_id,
                now_wall.as_millisecond(),
                loaded.mode,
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
    let trimmed_sha = fwd
        .sha256
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or_else(|| fwd.sha256.trim());
    if trimmed_sha.len() == 64 && trimmed_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        out.push((ObservableKind::Sha256, trimmed_sha.to_ascii_lowercase()));
    }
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

    fn make_pack_json(pack_id: &str, observables: &[&str], extra_root_field: &str) -> String {
        let records_json: Vec<String> = observables
            .iter()
            .enumerate()
            .map(|(idx, val)| {
                let id_num = idx.saturating_add(1);
                let obs = format!(
                    r#"{{"kind":"package-purl","value":"{val}","version_range":">=1.0.0, <2.0.0"}}"#
                );
                format!(
                    r#"{{"id":"GRDRI-2026-9000{id_num}","title":"blocked pkg","severity":"critical","withdrawn":false,"observables":[{obs}],"evidence":[{{"feed":"ossf","organisation":"OpenSSF","method_family":"human_review","nature":"malicious","review_state":"published_external_human_review","disposition":"active","reference_url":null,"summary":"test entry"}}]}}"#
                )
            })
            .collect();
        format!(
            r#"{{"pack_id":"{pack_id}","kind":"intel","polarity":"protect","version":"1.0.0","channel":"standard","publisher":"org","guard_domains":[],{extra_root_field}"records":[{}]}}"#,
            records_json.join(",")
        )
    }

    fn make_attempt(device_id: &str, target: &str) -> ActionAttempt {
        ActionAttempt {
            id: format!("att_{target}"),
            session_id: "sess_1".to_owned(),
            device_id: device_id.to_owned(),
            device_name: "dev".to_owned(),
            agent_name: "codex".to_owned(),
            action_class: grdr_model::ActionClass::Exec,
            target: target.to_owned(),
            timestamp: Timestamp::UNIX_EPOCH,
            ..Default::default()
        }
    }

    #[test]
    fn sync_org_intel_indexes_reports_sanitized_refusals_and_tracks_epoch() {
        let valid = make_pack_json("org.intel.valid", &["pkg:npm/bad-pkg"], "");
        let with_mode = make_pack_json("org.intel.p7", &["pkg:npm/evil-pkg"], r#""mode":"block","#);
        let packs = vec![
            IntelPackSource {
                name: "watch.json".to_owned(),
                pack_json: valid.clone(),
                mode: Mode::Watch,
            },
            IntelPackSource {
                name: "off.json".to_owned(),
                pack_json: valid,
                mode: Mode::Off,
            },
            IntelPackSource {
                name: "p7-mode.json".to_owned(),
                pack_json: with_mode,
                mode: Mode::Block,
            },
            IntelPackSource {
                name: "secret-corrupt.json".to_owned(),
                pack_json: "{SECRET_PAYLOAD_SHOULD_NOT_ECHO".to_owned(),
                mode: Mode::Ask,
            },
        ];
        let mut epoch = 0_u64;
        let mut digest = String::new();
        let (loaded, report) = sync_org_intel_indexes(&packs, &mut epoch, &mut digest);
        assert_eq!(epoch, 1);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.first().map(|entry| entry.mode), Some(Mode::Watch));
        assert_eq!(report.loaded, 1);
        assert_eq!(report.refused.len(), 3);
        for item in &report.refused {
            assert!(!item.reason.contains("SECRET_PAYLOAD_SHOULD_NOT_ECHO"));
        }

        let (_, report_same) = sync_org_intel_indexes(&packs, &mut epoch, &mut digest);
        assert_eq!(epoch, 1);
        assert_eq!(report_same.loaded, 1);
    }

    #[test]
    fn evaluate_intel_observables_applies_pack_mode_and_shared_breaker() {
        let _ = std::any::type_name::<crate::types::IntelPackSource>();
        let shipped_json = make_pack_json(
            "grdr.intel.shipped",
            &["pkg:npm/shipped-1", "pkg:npm/shipped-2"],
            "",
        );
        let org_watch = make_pack_json("org.intel.watch", &["pkg:npm/org-watch"], "");
        let org_ask = make_pack_json("org.intel.ask", &["pkg:npm/org-ask"], "");
        let org_block = make_pack_json(
            "org.intel.block",
            &["pkg:npm/org-block-1", "pkg:npm/org-block-2"],
            "",
        );
        let shipped =
            load_intel_indexes(&[("shipped.json", shipped_json)]).expect("shipped pack loads");
        let mut epoch = 0_u64;
        let mut digest = String::new();
        let (org_loaded, report) = sync_org_intel_indexes(
            &[
                IntelPackSource {
                    name: "watch.json".to_owned(),
                    pack_json: org_watch,
                    mode: Mode::Watch,
                },
                IntelPackSource {
                    name: "ask.json".to_owned(),
                    pack_json: org_ask,
                    mode: Mode::Ask,
                },
                IntelPackSource {
                    name: "block.json".to_owned(),
                    pack_json: org_block,
                    mode: Mode::Block,
                },
            ],
            &mut epoch,
            &mut digest,
        );
        assert!(report.refused.is_empty());

        let mut breaker = IntelCircuitBreaker::default();
        let now = Timestamp::from_millisecond(1_700_000_000_000).expect("ts");
        let eval = |target: &str, brk: &mut IntelCircuitBreaker| {
            let attempt = make_attempt("dev_1", target);
            let fwd = EngineForwardFrame {
                session_id: "sess_1".to_owned(),
                ..EngineForwardFrame::default()
            };
            let mut outcome = DetectionOutcome::default();
            evaluate_intel_observables(
                shipped.iter().chain(org_loaded.iter()),
                brk,
                &attempt,
                &fwd,
                now,
                &mut outcome,
            );
            outcome
        };

        let out_watch = eval("pkg:npm/org-watch@1.0.5", &mut breaker);
        assert_eq!(out_watch.escalated_verdict, None);
        assert_eq!(out_watch.findings.len(), 1);

        let out_ask = eval("pkg:npm/org-ask@1.0.5", &mut breaker);
        assert_eq!(out_ask.escalated_verdict, Some(Verdict::StepUp));

        // Hits 1 & 2 from shipped Block pack -> Deny
        assert_eq!(
            eval("pkg:npm/shipped-1@1.0.5", &mut breaker).escalated_verdict,
            Some(Verdict::Deny)
        );
        assert_eq!(
            eval("pkg:npm/shipped-2@1.0.5", &mut breaker).escalated_verdict,
            Some(Verdict::Deny)
        );
        // Hit 3 from org Block pack -> Deny (fills the 3/hour shared cap)
        assert_eq!(
            eval("pkg:npm/org-block-1@1.0.5", &mut breaker).escalated_verdict,
            Some(Verdict::Deny)
        );
        // Hit 4 from org Block pack -> breaker caps Block at StepUp
        assert_eq!(
            eval("pkg:npm/org-block-2@1.0.5", &mut breaker).escalated_verdict,
            Some(Verdict::StepUp)
        );
    }
}
