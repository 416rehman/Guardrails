// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use buffa::EnumValue;
use grdr_proto::common as pb;

use crate::error::CODE_INVALID_INPUT;
use crate::proto_conv::bounds::{check_embedded_list_len, embedded_limits};
use crate::{
    ArtifactKind, ArtifactRiskSignal, ArtifactScope, FindingClass, FindingLifecycle,
    FindingSeverity, MAX_OTHER_LABEL_CHARS, validate_risk_signal_id, validate_risk_signal_message,
};

pub(crate) fn validate_other_label(
    raw: Option<String>,
    is_other: bool,
    field_name: &str,
) -> Result<Option<String>, String> {
    if !is_other {
        return Ok(None);
    }
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.trim().is_empty() {
        return Err(format!("{field_name} cannot be empty or whitespace-only"));
    }
    if val.chars().any(char::is_control) {
        return Err(format!("{field_name} cannot contain control characters"));
    }
    if val.chars().count() > MAX_OTHER_LABEL_CHARS {
        return Err(format!(
            "{field_name} exceeds {MAX_OTHER_LABEL_CHARS} character limit"
        ));
    }
    Ok(Some(val))
}

pub fn finding_class_to_proto(val: FindingClass) -> EnumValue<pb::FindingClass> {
    EnumValue::Known(match val {
        FindingClass::Threat => pb::FindingClass::FINDING_CLASS_THREAT,
        FindingClass::PolicyViolation => pb::FindingClass::FINDING_CLASS_POLICY_VIOLATION,
        FindingClass::Overeager => pb::FindingClass::FINDING_CLASS_OVEREAGER,
        FindingClass::Tamper => pb::FindingClass::FINDING_CLASS_TAMPER,
        FindingClass::CoverageGap => pb::FindingClass::FINDING_CLASS_COVERAGE_GAP,
        FindingClass::Other => pb::FindingClass::FINDING_CLASS_OTHER,
    })
}

pub fn proto_to_finding_class(val: EnumValue<pb::FindingClass>) -> FindingClass {
    match val.as_known() {
        Some(
            pb::FindingClass::FINDING_CLASS_THREAT | pb::FindingClass::FINDING_CLASS_UNSPECIFIED,
        ) => FindingClass::Threat,
        Some(pb::FindingClass::FINDING_CLASS_POLICY_VIOLATION) => FindingClass::PolicyViolation,
        Some(pb::FindingClass::FINDING_CLASS_OVEREAGER) => FindingClass::Overeager,
        Some(pb::FindingClass::FINDING_CLASS_TAMPER) => FindingClass::Tamper,
        Some(pb::FindingClass::FINDING_CLASS_COVERAGE_GAP) => FindingClass::CoverageGap,
        Some(pb::FindingClass::FINDING_CLASS_OTHER) | None => FindingClass::Other,
    }
}

pub fn finding_severity_to_proto(val: FindingSeverity) -> EnumValue<pb::FindingSeverity> {
    EnumValue::Known(match val {
        FindingSeverity::Low => pb::FindingSeverity::FINDING_SEVERITY_LOW,
        FindingSeverity::Medium => pb::FindingSeverity::FINDING_SEVERITY_MEDIUM,
        FindingSeverity::High => pb::FindingSeverity::FINDING_SEVERITY_HIGH,
        FindingSeverity::Critical => pb::FindingSeverity::FINDING_SEVERITY_CRITICAL,
    })
}

pub fn proto_to_finding_severity(val: EnumValue<pb::FindingSeverity>) -> FindingSeverity {
    proto_to_finding_severity_strict(val).unwrap_or(FindingSeverity::Low)
}

pub fn proto_to_finding_severity_strict(
    val: EnumValue<pb::FindingSeverity>,
) -> Option<FindingSeverity> {
    match val.as_known()? {
        pb::FindingSeverity::FINDING_SEVERITY_LOW => Some(FindingSeverity::Low),
        pb::FindingSeverity::FINDING_SEVERITY_MEDIUM => Some(FindingSeverity::Medium),
        pb::FindingSeverity::FINDING_SEVERITY_HIGH => Some(FindingSeverity::High),
        pb::FindingSeverity::FINDING_SEVERITY_CRITICAL => Some(FindingSeverity::Critical),
        pb::FindingSeverity::FINDING_SEVERITY_UNSPECIFIED => None,
    }
}

pub(crate) fn proto_to_artifact_risk_signals(
    signals: Vec<pb::ArtifactRiskSignal>,
) -> Result<Vec<ArtifactRiskSignal>, String> {
    check_embedded_list_len(
        signals.len(),
        |l| l.artifact_risk_signals,
        "artifact.risk_signals",
    )?;
    let max_msg_chars = embedded_limits()?.endpoint.enrolment.server_text_max_chars;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(signals.len());
    for signal in signals {
        validate_risk_signal_id(&signal.rule_id)
            .map_err(|e| format!("{CODE_INVALID_INPUT}: `artifact.risk_signals.rule_id`: {e}"))?;
        if !seen.insert(signal.rule_id.clone()) {
            return Err(format!(
                "{CODE_INVALID_INPUT}: duplicate `artifact.risk_signals.rule_id` `{}`",
                signal.rule_id
            ));
        }
        validate_risk_signal_message(&signal.message, max_msg_chars)
            .map_err(|e| format!("{CODE_INVALID_INPUT}: `artifact.risk_signals.message`: {e}"))?;
        let severity = proto_to_finding_severity_strict(signal.severity).ok_or_else(|| {
            format!("{CODE_INVALID_INPUT}: `artifact.risk_signals.severity` must be specified")
        })?;
        out.push(ArtifactRiskSignal {
            rule_id: signal.rule_id,
            severity,
            message: signal.message,
        });
    }
    Ok(out)
}

pub fn finding_lifecycle_to_proto(val: FindingLifecycle) -> EnumValue<pb::FindingLifecycle> {
    EnumValue::Known(match val {
        FindingLifecycle::Open => pb::FindingLifecycle::FINDING_LIFECYCLE_OPEN,
        FindingLifecycle::Acknowledged => pb::FindingLifecycle::FINDING_LIFECYCLE_ACKNOWLEDGED,
        FindingLifecycle::Contained => pb::FindingLifecycle::FINDING_LIFECYCLE_CONTAINED,
        FindingLifecycle::Resolved => pb::FindingLifecycle::FINDING_LIFECYCLE_RESOLVED,
    })
}

pub fn proto_to_finding_lifecycle(
    val: EnumValue<pb::FindingLifecycle>,
) -> Option<FindingLifecycle> {
    match val.as_known()? {
        pb::FindingLifecycle::FINDING_LIFECYCLE_OPEN => Some(FindingLifecycle::Open),
        pb::FindingLifecycle::FINDING_LIFECYCLE_ACKNOWLEDGED => {
            Some(FindingLifecycle::Acknowledged)
        }
        pb::FindingLifecycle::FINDING_LIFECYCLE_CONTAINED => Some(FindingLifecycle::Contained),
        pb::FindingLifecycle::FINDING_LIFECYCLE_RESOLVED => Some(FindingLifecycle::Resolved),
        pb::FindingLifecycle::FINDING_LIFECYCLE_UNSPECIFIED => None,
    }
}

pub fn artifact_kind_to_proto(val: ArtifactKind) -> EnumValue<pb::ArtifactKind> {
    EnumValue::Known(match val {
        ArtifactKind::Skill => pb::ArtifactKind::ARTIFACT_KIND_SKILL,
        ArtifactKind::Rule => pb::ArtifactKind::ARTIFACT_KIND_RULE,
        ArtifactKind::Plugin => pb::ArtifactKind::ARTIFACT_KIND_PLUGIN,
        ArtifactKind::Command => pb::ArtifactKind::ARTIFACT_KIND_COMMAND,
        ArtifactKind::Subagent => pb::ArtifactKind::ARTIFACT_KIND_SUBAGENT,
        ArtifactKind::Other => pb::ArtifactKind::ARTIFACT_KIND_OTHER,
    })
}

pub fn proto_to_artifact_kind(val: EnumValue<pb::ArtifactKind>) -> ArtifactKind {
    match val.as_known() {
        Some(
            pb::ArtifactKind::ARTIFACT_KIND_SKILL | pb::ArtifactKind::ARTIFACT_KIND_UNSPECIFIED,
        ) => ArtifactKind::Skill,
        Some(pb::ArtifactKind::ARTIFACT_KIND_RULE) => ArtifactKind::Rule,
        Some(pb::ArtifactKind::ARTIFACT_KIND_PLUGIN) => ArtifactKind::Plugin,
        Some(pb::ArtifactKind::ARTIFACT_KIND_COMMAND) => ArtifactKind::Command,
        Some(pb::ArtifactKind::ARTIFACT_KIND_SUBAGENT) => ArtifactKind::Subagent,
        Some(pb::ArtifactKind::ARTIFACT_KIND_OTHER) | None => ArtifactKind::Other,
    }
}

pub fn artifact_scope_to_proto(val: ArtifactScope) -> EnumValue<pb::ArtifactScope> {
    EnumValue::Known(match val {
        ArtifactScope::User => pb::ArtifactScope::ARTIFACT_SCOPE_USER,
        ArtifactScope::Workspace => pb::ArtifactScope::ARTIFACT_SCOPE_WORKSPACE,
        ArtifactScope::Managed => pb::ArtifactScope::ARTIFACT_SCOPE_MANAGED,
    })
}

pub fn proto_to_artifact_scope(val: EnumValue<pb::ArtifactScope>) -> ArtifactScope {
    match val.as_known() {
        Some(pb::ArtifactScope::ARTIFACT_SCOPE_WORKSPACE) => ArtifactScope::Workspace,
        Some(pb::ArtifactScope::ARTIFACT_SCOPE_MANAGED) => ArtifactScope::Managed,
        _ => ArtifactScope::User,
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use crate::proto_conv::{
        artifact_to_proto, finding_to_proto, proto_to_artifact, proto_to_finding,
    };
    use crate::{
        ArtifactEntry, ArtifactKind, ArtifactRiskSignal, ArtifactScope, Finding, FindingClass,
        FindingLifecycle, FindingSeverity,
    };

    #[test]
    fn artifact_kind_other_lossless_round_trip() {
        let ts = "2026-06-01T12:00:00Z".parse::<Timestamp>().expect("ts");
        let entry = ArtifactEntry {
            id: "art_oth_ws_prompt".into(),
            name: "review-template".into(),
            kind: ArtifactKind::Other,
            kind_other: Some("prompt-template".into()),
            scope: ArtifactScope::Workspace,
            source_agent: "claude-code".into(),
            source_agents: vec!["claude-code".into()],
            path: ".claude/prompts/review.md".into(),
            content_digest: "abc123".into(),
            file_count: 1,
            total_bytes: 512,
            usage_count: 2,
            pinned: true,
            risk_signals: vec![ArtifactRiskSignal {
                rule_id: "requests-broad-tools".into(),
                severity: FindingSeverity::High,
                message: "Asks for every tool without limits.".into(),
            }],
            device_id: "dev-1".into(),
            device_name: "ws-1".into(),
            user_id: Some("usr-1".into()),
            parent_id: None,
            version: None,
            source_marketplace: None,
            enabled: None,
            link_target: None,
            scan_incomplete: false,
            detected_at: ts,
        };

        let proto = artifact_to_proto(&entry);
        assert_eq!(proto.kind_other.as_deref(), Some("prompt-template"));
        let decoded = proto_to_artifact(proto).expect("proto_to_artifact");
        assert_eq!(decoded, entry);

        let json = serde_json::to_string(&entry).expect("serialize");
        let from_json: ArtifactEntry = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(from_json, entry);
    }

    #[test]
    fn finding_class_other_lossless_round_trip() {
        let ts = "2026-06-01T12:00:00Z".parse::<Timestamp>().expect("ts");
        let finding = Finding {
            id: "fnd-oth-1".into(),
            session_id: "sess-1".into(),
            device_id: "dev-1".into(),
            device_name: "ws-1".into(),
            agent_name: "codex".into(),
            class: FindingClass::Other,
            finding_class_other: Some("supply_chain_drift".into()),
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Acknowledged,
            rule_id: Some("custom.rule".into()),
            title: "Custom drift".into(),
            summary: "Detected out-of-band manifest edit".into(),
            target: "mcp.json".into(),
            detected_at: ts,
        };

        let proto = finding_to_proto(&finding);
        assert_eq!(
            proto.finding_class_other.as_deref(),
            Some("supply_chain_drift")
        );
        let decoded = proto_to_finding(proto).expect("proto_to_finding");
        assert_eq!(decoded, finding);

        let json = serde_json::to_string(&finding).expect("serialize");
        let from_json: Finding = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(from_json, finding);
    }

    #[test]
    fn other_labels_enforce_bounds_clear_on_non_other_and_fallback_unknown_enum() {
        use grdr_proto::common as pb;

        assert_eq!(
            crate::proto_conv::proto_to_artifact_kind(9_999.into()),
            ArtifactKind::Other
        );
        assert_eq!(
            crate::proto_conv::proto_to_finding_class(9_999.into()),
            FindingClass::Other
        );

        let mut base_art = artifact_to_proto(&ArtifactEntry {
            id: "art-1".into(),
            name: "n".into(),
            kind: ArtifactKind::Skill,
            kind_other: Some("stale".into()),
            scope: ArtifactScope::Workspace,
            source_agent: "claude".into(),
            source_agents: vec!["claude".into()],
            path: "p".into(),
            content_digest: "d".into(),
            file_count: 1,
            total_bytes: 1,
            usage_count: 1,
            pinned: false,
            risk_signals: vec![],
            device_id: "dev".into(),
            device_name: "ws".into(),
            user_id: None,
            parent_id: None,
            version: None,
            source_marketplace: None,
            enabled: None,
            link_target: None,
            scan_incomplete: false,
            detected_at: "2026-06-01T12:00:00Z".parse::<Timestamp>().expect("ts"),
        });
        assert!(base_art.kind_other.is_none());
        base_art.kind_other = Some("stale".into());
        let cleared_art = proto_to_artifact(base_art.clone()).expect("non-Other clears stale");
        assert_eq!(cleared_art.kind_other, None);

        base_art.kind = pb::ArtifactKind::ARTIFACT_KIND_OTHER.into();
        base_art.kind_other = None;
        assert_eq!(
            proto_to_artifact(base_art.clone())
                .expect("Other without label")
                .kind_other,
            None
        );

        for bad in ["", "   ", "bad\nline", "bad\0nul", &"x".repeat(129)] {
            base_art.kind_other = Some(bad.to_owned());
            assert!(
                proto_to_artifact(base_art.clone()).is_err(),
                "expected rejection for kind_other={bad:?}"
            );
        }
        base_art.kind_other = Some("a".repeat(128));
        assert!(proto_to_artifact(base_art).is_ok());

        let mut base_finding = finding_to_proto(&Finding {
            id: "f-1".into(),
            session_id: "s-1".into(),
            device_id: "d-1".into(),
            device_name: "ws".into(),
            agent_name: "claude".into(),
            class: FindingClass::Threat,
            finding_class_other: Some("stale".into()),
            severity: FindingSeverity::Low,
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: "t".into(),
            summary: "s".into(),
            target: "x".into(),
            detected_at: "2026-06-01T12:00:00Z".parse::<Timestamp>().expect("ts"),
        });
        assert!(base_finding.finding_class_other.is_none());
        base_finding.finding_class_other = Some("stale".into());
        let cleared_finding =
            proto_to_finding(base_finding.clone()).expect("non-Other finding clears stale");
        assert_eq!(cleared_finding.finding_class_other, None);

        base_finding.finding_class = pb::FindingClass::FINDING_CLASS_OTHER.into();
        base_finding.finding_class_other = None;
        assert_eq!(
            proto_to_finding(base_finding.clone())
                .expect("Other finding without label")
                .finding_class_other,
            None
        );

        for bad in ["", " \t ", "ctrl\rbad", "null\0byte", &"y".repeat(129)] {
            base_finding.finding_class_other = Some(bad.to_owned());
            assert!(
                proto_to_finding(base_finding.clone()).is_err(),
                "expected rejection for finding_class_other={bad:?}"
            );
        }
    }

    #[test]
    fn artifact_risk_signals_reject_invalid_fields_duplicates_and_unspecified_severity() {
        use grdr_proto::common as pb;

        let make_art = |signals: Vec<pb::ArtifactRiskSignal>| pb::ArtifactEntry {
            id: "art-1".into(),
            kind: pb::ArtifactKind::ARTIFACT_KIND_SKILL.into(),
            scope: pb::ArtifactScope::ARTIFACT_SCOPE_WORKSPACE.into(),
            risk_signals: signals,
            detected_at: "2026-06-01T12:00:00Z".into(),
            ..Default::default()
        };
        let valid = |rule_id: &str| pb::ArtifactRiskSignal {
            rule_id: rule_id.into(),
            severity: pb::FindingSeverity::FINDING_SEVERITY_HIGH.into(),
            message: "Flags risky pattern.".into(),
            ..Default::default()
        };

        assert!(proto_to_artifact(make_art(vec![valid("has-scripts")])).is_ok());
        assert!(
            proto_to_artifact(make_art(vec![valid("has-scripts"), valid("has-scripts")])).is_err()
        );
        for bad_id in ["", "-leading-dash", "Upper", "bad_char", &"a".repeat(129)] {
            assert!(
                proto_to_artifact(make_art(vec![valid(bad_id)])).is_err(),
                "expected rejection for rule_id={bad_id:?}"
            );
        }
        for bad_msg in [
            "",
            "   ",
            "line\nbreak",
            "bidi\u{202E}hide",
            "zw\u{200B}space",
            "vs\u{E0100}hidden",
            &"m".repeat(257),
        ] {
            let mut sig = valid("has-scripts");
            sig.message = bad_msg.into();
            assert!(
                proto_to_artifact(make_art(vec![sig])).is_err(),
                "expected rejection for message={bad_msg:?}"
            );
        }
        for bad_sev in [
            buffa::EnumValue::Known(pb::FindingSeverity::FINDING_SEVERITY_UNSPECIFIED),
            buffa::EnumValue::Unknown(9_999),
        ] {
            let mut sig = valid("has-scripts");
            sig.severity = bad_sev;
            assert!(
                proto_to_artifact(make_art(vec![sig])).is_err(),
                "expected rejection for severity={bad_sev:?}"
            );
        }
    }
}
