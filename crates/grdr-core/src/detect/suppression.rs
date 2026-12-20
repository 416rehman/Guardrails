// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Single canonical scoped, expiring rule suppression validator and detection-time matcher (`D-54`).

use std::sync::OnceLock;

use jiff::Timestamp;

use grdr_crypto::{domain_sha256_digest, encode_lower_hex};
use grdr_model::{ProtoTimestamp, Suppression, SuppressionScope};
use grdr_schema::limits::{DetectTuningLimits, load_embedded_limits};

use crate::detect::types::DetectError;

const SUPPRESSION_SCOPE_DOMAIN: &str = "grdr.detect.suppression.scope.v1";
const SUPPRESSION_ID_DOMAIN: &str = "grdr.detect.suppression.id.v1";
const SECS_PER_DAY: i64 = 86_400;

static TUNING_LIMITS: OnceLock<DetectTuningLimits> = OnceLock::new();

#[derive(Debug, Clone, Copy)]
pub struct SuppressionMatchInput<'a> {
    pub org_id: &'a str,
    pub rule_id: &'a str,
    pub observable: &'a str,
    pub agent_type: &'a str,
    pub device_id: &'a str,
    pub group_ids: &'a [String],
    pub observed_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct NewSuppressionParams {
    pub org_id: String,
    pub rule_id: String,
    pub scope: SuppressionScope,
    pub owner: String,
    pub justification: String,
    pub expires_at: Option<ProtoTimestamp>,
    pub approver_id: Option<String>,
    pub now: Timestamp,
}

/// Returns operational detection tuning limits from `contracts/limits.toml`.
#[must_use]
pub fn detect_tuning_limits() -> &'static DetectTuningLimits {
    TUNING_LIMITS.get_or_init(|| match load_embedded_limits() {
        Ok(cfg) => cfg.detect.tuning,
        Err(_) => DetectTuningLimits {
            suppression_default_days: 30,
            suppression_max_days: 90,
            suppression_max_per_org: 4_096,
            suppression_justification_max_chars: 512,
            suppression_max_matched_records: 4_096,
            tunable_max_list_items: 64,
            tunable_max_duration_secs: 86_400,
            tunable_max_int_value: 10_000,
            tunable_max_overrides_per_org: 4_096,
            scope_token_max_chars: 512,
            identifier_max_chars: 160,
            tunable_item_max_chars: 256,
            tunable_name_max_chars: 64,
            tunable_description_max_chars: 256,
        },
    })
}

#[must_use]
pub fn timestamp_to_proto(ts: Timestamp) -> ProtoTimestamp {
    ProtoTimestamp {
        seconds: ts.as_second(),
        nanos: ts.subsec_nanosecond(),
    }
}

pub fn proto_to_timestamp(ts: &ProtoTimestamp) -> Result<Timestamp, DetectError> {
    if !(0..1_000_000_000).contains(&ts.nanos) {
        return Err(DetectError::InvalidSuppression(
            "timestamp nanoseconds out of range".into(),
        ));
    }
    Timestamp::new(ts.seconds, ts.nanos)
        .map_err(|err| DetectError::InvalidSuppression(format!("invalid timestamp: {err}")))
}

#[must_use]
pub fn default_suppression_expiry(now: Timestamp) -> ProtoTimestamp {
    let days = i64::from(detect_tuning_limits().suppression_default_days);
    let secs = now
        .as_second()
        .saturating_add(days.saturating_mul(SECS_PER_DAY));
    ProtoTimestamp {
        seconds: secs,
        nanos: 0,
    }
}

#[must_use]
pub fn normalize_observable(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let replaced = trimmed.replace('\\', "/");
    if replaced.len() > 1 {
        replaced.trim_end_matches('/').to_owned()
    } else {
        replaced
    }
}

#[must_use]
pub fn normalize_scope(scope: &SuppressionScope) -> SuppressionScope {
    let clean = |v: &Option<String>, is_obs: bool| -> Option<String> {
        let s = v.as_deref()?.trim();
        if s.is_empty() {
            return None;
        }
        if is_obs {
            let norm = normalize_observable(s);
            if norm.is_empty() { None } else { Some(norm) }
        } else {
            Some(s.to_owned())
        }
    };
    SuppressionScope {
        observable: clean(&scope.observable, true),
        agent_type: clean(&scope.agent_type, false),
        group_id: clean(&scope.group_id, false),
        device_id: clean(&scope.device_id, false),
    }
}

fn is_wildcard_scope_token(val: &str) -> bool {
    let low = val.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "*" | "**" | "*/*" | "all" | "any" | "/" | "~" | "~/" | ".*"
    ) || low.chars().all(|c| c == '*' || c == '/' || c == '?')
}

fn validate_scope_token(label: &str, value: &str) -> Result<(), DetectError> {
    let max_chars = detect_tuning_limits().scope_token_max_chars;
    if value.chars().count() > max_chars {
        return Err(DetectError::InvalidSuppression(format!(
            "scope.{label} exceeds {max_chars} characters"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(DetectError::InvalidSuppression(format!(
            "scope.{label} cannot contain control characters"
        )));
    }
    if is_wildcard_scope_token(value) {
        return Err(DetectError::InvalidSuppression(format!(
            "scope.{label} cannot be a whole-rule wildcard; narrow scope or change rule Mode"
        )));
    }
    Ok(())
}

/// Validates and normalizes a suppression scope; refuses empty or wildcard whole-rule scopes.
pub fn validate_scope(scope: &SuppressionScope) -> Result<SuppressionScope, DetectError> {
    let norm = normalize_scope(scope);
    let has_narrowing = norm.observable.is_some()
        || norm.agent_type.is_some()
        || norm.group_id.is_some()
        || norm.device_id.is_some();
    if !has_narrowing {
        return Err(DetectError::InvalidSuppression(
            "whole-rule suppression is refused; scope to an observable, agent_type, group_id, or device_id (or change rule Mode)".into(),
        ));
    }
    if let Some(obs) = &norm.observable {
        validate_scope_token("observable", obs)?;
    }
    if let Some(agent) = &norm.agent_type {
        validate_scope_token("agent_type", agent)?;
    }
    if let Some(group) = &norm.group_id {
        validate_scope_token("group_id", group)?;
    }
    if let Some(device) = &norm.device_id {
        validate_scope_token("device_id", device)?;
    }
    Ok(norm)
}

#[must_use]
pub fn canonical_scope_digest(rule_id: &str, scope: &SuppressionScope) -> String {
    let norm = normalize_scope(scope);
    let mut buf = Vec::new();
    for part in [
        rule_id.trim(),
        norm.observable.as_deref().unwrap_or(""),
        norm.agent_type.as_deref().unwrap_or(""),
        norm.group_id.as_deref().unwrap_or(""),
        norm.device_id.as_deref().unwrap_or(""),
    ] {
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(part.as_bytes());
    }
    encode_lower_hex(&domain_sha256_digest(SUPPRESSION_SCOPE_DOMAIN, &buf))
}

pub fn validate_expiry(
    expires_at: Option<&ProtoTimestamp>,
    now: Timestamp,
) -> Result<Timestamp, DetectError> {
    let Some(raw) = expires_at else {
        return Err(DetectError::InvalidSuppression(
            "suppression requires a mandatory expires_at timestamp".into(),
        ));
    };
    if raw.seconds == 0 && raw.nanos == 0 {
        return Err(DetectError::InvalidSuppression(
            "suppression requires a non-zero expires_at timestamp".into(),
        ));
    }
    let exp = proto_to_timestamp(raw)?;
    if exp <= now {
        return Err(DetectError::InvalidSuppression(
            "suppression expires_at must be in the future".into(),
        ));
    }
    let max_days = detect_tuning_limits().suppression_max_days;
    let max_secs = i64::from(max_days).saturating_mul(SECS_PER_DAY);
    let delta = exp.as_second().saturating_sub(now.as_second());
    if delta > max_secs || (delta == max_secs && exp.subsec_nanosecond() > now.subsec_nanosecond())
    {
        return Err(DetectError::InvalidSuppression(format!(
            "suppression expiry exceeds maximum of {max_days} days"
        )));
    }
    Ok(exp)
}

pub fn validate_justification(justification: &str) -> Result<String, DetectError> {
    let trimmed = justification.trim();
    if trimmed.is_empty() {
        return Err(DetectError::InvalidSuppression(
            "suppression requires a written justification".into(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(DetectError::InvalidSuppression(
            "suppression justification cannot contain control characters".into(),
        ));
    }
    let max_chars = detect_tuning_limits().suppression_justification_max_chars;
    if trimmed.chars().count() > max_chars {
        return Err(DetectError::InvalidSuppression(format!(
            "suppression justification exceeds {max_chars} characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_non_empty_id(label: &str, raw: &str) -> Result<String, DetectError> {
    let max_chars = detect_tuning_limits().identifier_max_chars;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_chars {
        return Err(DetectError::InvalidSuppression(format!(
            "{label} must be non-empty and at most {max_chars} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(DetectError::InvalidSuppression(format!(
            "{label} cannot contain control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_approver(
    owner: &str,
    approver_id: Option<&str>,
) -> Result<Option<String>, DetectError> {
    let Some(raw) = approver_id else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let clean = validate_non_empty_id("approver_id", trimmed)?;
    if clean.eq_ignore_ascii_case(owner.trim()) {
        return Err(DetectError::InvalidSuppression(
            "approver_id cannot match suppression owner (self-approval refused)".into(),
        ));
    }
    Ok(Some(clean))
}

/// Validates and builds a new canonical `Suppression` record.
pub fn build_suppression(params: NewSuppressionParams) -> Result<Suppression, DetectError> {
    let org_id = validate_non_empty_id("org_id", &params.org_id)?;
    let rule_id = validate_non_empty_id("rule_id", &params.rule_id)?;
    let owner = validate_non_empty_id("owner", &params.owner)?;
    let scope = validate_scope(&params.scope)?;
    let justification = validate_justification(&params.justification)?;
    let exp = validate_expiry(params.expires_at.as_ref(), params.now)?;
    let approver_id = validate_approver(&owner, params.approver_id.as_deref())?;
    let scope_digest = canonical_scope_digest(&rule_id, &scope);

    let mut id_buf = Vec::new();
    for part in [org_id.as_bytes(), scope_digest.as_bytes()] {
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
        id_buf.extend_from_slice(&len.to_le_bytes());
        id_buf.extend_from_slice(part);
    }
    id_buf.extend_from_slice(&params.now.as_nanosecond().to_le_bytes());
    let hex = encode_lower_hex(&domain_sha256_digest(SUPPRESSION_ID_DOMAIN, &id_buf));
    let suppression_id = format!("sup_{}", hex.get(..20).unwrap_or(&hex));

    Ok(Suppression {
        suppression_id,
        rule_id,
        scope_digest,
        owner,
        justification,
        expires_at: Some(timestamp_to_proto(exp)),
        org_id,
        scope: Some(scope),
        created_at: Some(timestamp_to_proto(params.now)),
        renewed_at: None,
        renewal_count: 0,
        suppressed_count: 0,
        last_matched_at: None,
        approver_id,
    })
}

/// Validates an existing `Suppression` loaded from storage or wire input.
pub fn validate_suppression(sup: &Suppression, now: Timestamp) -> Result<(), DetectError> {
    let _ = validate_non_empty_id("org_id", &sup.org_id)?;
    let _ = validate_non_empty_id("rule_id", &sup.rule_id)?;
    let owner = validate_non_empty_id("owner", &sup.owner)?;
    let Some(scope) = sup.scope.as_ref() else {
        return Err(DetectError::InvalidSuppression(
            "suppression missing scope; whole-rule suppression is refused".into(),
        ));
    };
    let _ = validate_scope(scope)?;
    let _ = validate_justification(&sup.justification)?;
    let _ = validate_expiry(sup.expires_at.as_ref(), now)?;
    let _ = validate_approver(&owner, sup.approver_id.as_deref())?;
    Ok(())
}

/// Renews an existing suppression with a fresh bounded expiry and audited justification.
pub fn renew_suppression(
    sup: &mut Suppression,
    new_expires_at: Option<&ProtoTimestamp>,
    justification: &str,
    approver_id: Option<&str>,
    now: Timestamp,
) -> Result<(), DetectError> {
    let exp = validate_expiry(new_expires_at, now)?;
    let clean_just = validate_justification(justification)?;
    let clean_approver = validate_approver(&sup.owner, approver_id)?;
    sup.expires_at = Some(timestamp_to_proto(exp));
    sup.justification = clean_just;
    sup.renewed_at = Some(timestamp_to_proto(now));
    sup.renewal_count = sup.renewal_count.saturating_add(1);
    if clean_approver.is_some() {
        sup.approver_id = clean_approver;
    }
    Ok(())
}

#[must_use]
pub fn is_suppression_active(sup: &Suppression, now: Timestamp) -> bool {
    let Some(raw) = sup.expires_at.as_ref() else {
        return false;
    };
    if raw.seconds == 0 && raw.nanos == 0 {
        return false;
    }
    proto_to_timestamp(raw).is_ok_and(|exp| exp > now)
}

fn strip_home_prefix(path: &str) -> Option<&str> {
    for prefix in ["/home/", "/Users/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            let (_user, tail) = rest.split_once('/')?;
            if !_user.is_empty() && !tail.is_empty() {
                return Some(tail);
            }
        }
    }
    if let Some(tail) = path.strip_prefix("/root/")
        && !tail.is_empty()
    {
        return Some(tail);
    }
    let bytes = path.as_bytes();
    if bytes.len() > 10
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && path
            .get(2..9)
            .is_some_and(|seg| seg.eq_ignore_ascii_case("/Users/"))
    {
        let rest = path.get(9..)?;
        let (_user, tail) = rest.split_once('/')?;
        if !_user.is_empty() && !tail.is_empty() {
            return Some(tail);
        }
    }
    None
}

#[must_use]
pub fn observable_matches(scope_observable: &str, event_observable: &str) -> bool {
    let scope_norm = normalize_observable(scope_observable);
    let event_norm = normalize_observable(event_observable);
    if scope_norm.is_empty() || event_norm.is_empty() {
        return false;
    }
    if scope_norm == event_norm {
        return true;
    }
    if let Some(suffix) = scope_norm.strip_prefix("~/")
        && !suffix.is_empty()
        && let Some(event_tail) = strip_home_prefix(&event_norm)
    {
        return event_tail == suffix;
    }
    false
}

/// Checks whether a single suppression actively matches an event at detection time.
#[must_use]
pub fn suppression_matches(sup: &Suppression, input: &SuppressionMatchInput<'_>) -> bool {
    if !is_suppression_active(sup, input.observed_at) {
        return false;
    }
    if sup.org_id.is_empty() || sup.org_id != input.org_id {
        return false;
    }
    if sup.rule_id != input.rule_id {
        return false;
    }
    let Some(scope) = sup.scope.as_ref() else {
        return false;
    };
    let norm = normalize_scope(scope);
    if norm.observable.is_none()
        && norm.agent_type.is_none()
        && norm.group_id.is_none()
        && norm.device_id.is_none()
    {
        return false;
    }
    if let Some(obs) = &norm.observable
        && !observable_matches(obs, input.observable)
    {
        return false;
    }
    if let Some(agent) = &norm.agent_type
        && !agent.eq_ignore_ascii_case(input.agent_type.trim())
    {
        return false;
    }
    if let Some(dev) = &norm.device_id
        && dev != input.device_id.trim()
    {
        return false;
    }
    if let Some(grp) = &norm.group_id
        && !input.group_ids.iter().any(|g| g == grp)
    {
        return false;
    }
    true
}

/// Finds the first matching active suppression, increments its suppressed count, and stamps `last_matched_at`.
pub fn match_and_count_suppression<'a>(
    suppressions: &'a mut [Suppression],
    input: &SuppressionMatchInput<'_>,
) -> Option<&'a mut Suppression> {
    let matched = suppressions
        .iter_mut()
        .find(|sup| suppression_matches(sup, input))?;
    matched.suppressed_count = matched.suppressed_count.saturating_add(1);
    matched.last_matched_at = Some(timestamp_to_proto(input.observed_at));
    Some(matched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::types::CODE_DETECT_INVALID_SUPPRESSION;
    use grdr_model::CodedError;

    fn ts(sec: i64) -> Timestamp {
        Timestamp::from_second(sec).unwrap()
    }

    #[test]
    fn refuses_missing_expiry_excess_expiry_and_whole_rule_scope() {
        let now = ts(1_700_000_000);
        let valid_exp = Some(ProtoTimestamp {
            seconds: now.as_second() + 14 * SECS_PER_DAY,
            nanos: 0,
        });

        let missing_exp = build_suppression(NewSuppressionParams {
            org_id: "org-1".into(),
            rule_id: "det.cred.aws".into(),
            scope: SuppressionScope {
                observable: Some("~/.aws/credentials".into()),
                device_id: Some("dev-1".into()),
                ..Default::default()
            },
            owner: "secops".into(),
            justification: "expected local aws profile".into(),
            expires_at: None,
            approver_id: None,
            now,
        })
        .unwrap_err();
        assert_eq!(
            CodedError::from(missing_exp).code,
            CODE_DETECT_INVALID_SUPPRESSION
        );

        let too_long = build_suppression(NewSuppressionParams {
            org_id: "org-1".into(),
            rule_id: "det.cred.aws".into(),
            scope: SuppressionScope {
                observable: Some("~/.aws/credentials".into()),
                ..Default::default()
            },
            owner: "secops".into(),
            justification: "too long".into(),
            expires_at: Some(ProtoTimestamp {
                seconds: now.as_second() + 91 * SECS_PER_DAY,
                nanos: 0,
            }),
            approver_id: None,
            now,
        })
        .unwrap_err();
        assert_eq!(
            CodedError::from(too_long).code,
            CODE_DETECT_INVALID_SUPPRESSION
        );

        let whole_rule = build_suppression(NewSuppressionParams {
            org_id: "org-1".into(),
            rule_id: "det.cred.aws".into(),
            scope: SuppressionScope::default(),
            owner: "secops".into(),
            justification: "suppress entire rule".into(),
            expires_at: valid_exp,
            approver_id: None,
            now,
        })
        .unwrap_err();
        assert_eq!(
            CodedError::from(whole_rule).code,
            CODE_DETECT_INVALID_SUPPRESSION
        );

        let wildcard = build_suppression(NewSuppressionParams {
            org_id: "org-1".into(),
            rule_id: "det.cred.aws".into(),
            scope: SuppressionScope {
                observable: Some("*".into()),
                ..Default::default()
            },
            owner: "secops".into(),
            justification: "wildcard".into(),
            expires_at: valid_exp,
            approver_id: None,
            now,
        })
        .unwrap_err();
        assert_eq!(
            CodedError::from(wildcard).code,
            CODE_DETECT_INVALID_SUPPRESSION
        );
    }

    #[test]
    fn matches_home_relative_observable_on_scoped_device_only_and_expires() {
        let now = ts(1_700_000_000);
        let mut sup = build_suppression(NewSuppressionParams {
            org_id: "org-1".into(),
            rule_id: "det.cred.aws".into(),
            scope: SuppressionScope {
                observable: Some("~/.aws/credentials".into()),
                device_id: Some("dev-1".into()),
                ..Default::default()
            },
            owner: "secops".into(),
            justification: "dev-1 uses temporary STS creds".into(),
            expires_at: Some(ProtoTimestamp {
                seconds: now.as_second() + 7 * SECS_PER_DAY,
                nanos: 0,
            }),
            approver_id: Some("reviewer-2".into()),
            now,
        })
        .unwrap();

        let match_dev1 = SuppressionMatchInput {
            org_id: "org-1",
            rule_id: "det.cred.aws",
            observable: "/Users/alice/.aws/credentials",
            agent_type: "claude-code",
            device_id: "dev-1",
            group_ids: &[],
            observed_at: ts(now.as_second() + 60),
        };
        assert!(suppression_matches(&sup, &match_dev1));

        let other_dev = SuppressionMatchInput {
            device_id: "dev-2",
            ..match_dev1
        };
        assert!(!suppression_matches(&sup, &other_dev));

        let expired = SuppressionMatchInput {
            observed_at: ts(now.as_second() + 8 * SECS_PER_DAY),
            ..match_dev1
        };
        assert!(!suppression_matches(&sup, &expired));

        renew_suppression(
            &mut sup,
            Some(&ProtoTimestamp {
                seconds: now.as_second() + 30 * SECS_PER_DAY,
                nanos: 0,
            }),
            "still testing temporary STS creds",
            Some("reviewer-3"),
            ts(now.as_second() + 8 * SECS_PER_DAY),
        )
        .unwrap();
        assert_eq!(sup.renewal_count, 1);
        assert!(suppression_matches(&sup, &expired));
    }
}
