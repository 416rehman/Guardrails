// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_proto::common as pb;

use crate::{
    ArtifactKind, ArtifactRiskFlag, ArtifactScope, FindingClass, FindingLifecycle, FindingSeverity,
    MAX_OTHER_LABEL_CHARS,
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

pub fn finding_class_to_proto(val: FindingClass) -> i32 {
    match val {
        FindingClass::Threat => pb::FindingClass::Threat as i32,
        FindingClass::PolicyViolation => pb::FindingClass::PolicyViolation as i32,
        FindingClass::Overeager => pb::FindingClass::Overeager as i32,
        FindingClass::Tamper => pb::FindingClass::Tamper as i32,
        FindingClass::CoverageGap => pb::FindingClass::CoverageGap as i32,
        FindingClass::Other => pb::FindingClass::Other as i32,
    }
}

pub fn finding_severity_to_proto(val: FindingSeverity) -> i32 {
    match val {
        FindingSeverity::Low => pb::FindingSeverity::Low as i32,
        FindingSeverity::Medium => pb::FindingSeverity::Medium as i32,
        FindingSeverity::High => pb::FindingSeverity::High as i32,
        FindingSeverity::Critical => pb::FindingSeverity::Critical as i32,
    }
}

pub fn finding_lifecycle_to_proto(val: FindingLifecycle) -> i32 {
    match val {
        FindingLifecycle::Open => pb::FindingLifecycle::Open as i32,
        FindingLifecycle::Acknowledged => pb::FindingLifecycle::Acknowledged as i32,
        FindingLifecycle::Contained => pb::FindingLifecycle::Contained as i32,
        FindingLifecycle::Resolved => pb::FindingLifecycle::Resolved as i32,
    }
}

pub fn proto_to_finding_lifecycle(val: i32) -> Option<FindingLifecycle> {
    match pb::FindingLifecycle::try_from(val).ok()? {
        pb::FindingLifecycle::Open => Some(FindingLifecycle::Open),
        pb::FindingLifecycle::Acknowledged => Some(FindingLifecycle::Acknowledged),
        pb::FindingLifecycle::Contained => Some(FindingLifecycle::Contained),
        pb::FindingLifecycle::Resolved => Some(FindingLifecycle::Resolved),
        pb::FindingLifecycle::Unspecified => None,
    }
}

pub fn artifact_kind_to_proto(val: ArtifactKind) -> i32 {
    match val {
        ArtifactKind::Skill => pb::ArtifactKind::Skill as i32,
        ArtifactKind::Rule => pb::ArtifactKind::Rule as i32,
        ArtifactKind::Plugin => pb::ArtifactKind::Plugin as i32,
        ArtifactKind::Command => pb::ArtifactKind::Command as i32,
        ArtifactKind::Subagent => pb::ArtifactKind::Subagent as i32,
        ArtifactKind::Other => pb::ArtifactKind::Other as i32,
    }
}

pub fn proto_to_artifact_kind(val: i32) -> ArtifactKind {
    match pb::ArtifactKind::try_from(val).ok() {
        Some(pb::ArtifactKind::Skill | pb::ArtifactKind::Unspecified) => ArtifactKind::Skill,
        Some(pb::ArtifactKind::Rule) => ArtifactKind::Rule,
        Some(pb::ArtifactKind::Plugin) => ArtifactKind::Plugin,
        Some(pb::ArtifactKind::Command) => ArtifactKind::Command,
        Some(pb::ArtifactKind::Subagent) => ArtifactKind::Subagent,
        Some(pb::ArtifactKind::Other) | None => ArtifactKind::Other,
    }
}

pub fn artifact_scope_to_proto(val: ArtifactScope) -> i32 {
    match val {
        ArtifactScope::User => pb::ArtifactScope::User as i32,
        ArtifactScope::Workspace => pb::ArtifactScope::Workspace as i32,
        ArtifactScope::Managed => pb::ArtifactScope::Managed as i32,
    }
}

pub fn proto_to_artifact_scope(val: i32) -> ArtifactScope {
    match pb::ArtifactScope::try_from(val).ok() {
        Some(pb::ArtifactScope::Workspace) => ArtifactScope::Workspace,
        Some(pb::ArtifactScope::Managed) => ArtifactScope::Managed,
        _ => ArtifactScope::User,
    }
}

pub fn artifact_risk_to_proto(val: ArtifactRiskFlag) -> i32 {
    match val {
        ArtifactRiskFlag::HasScripts => pb::ArtifactRiskFlag::HasScripts as i32,
        ArtifactRiskFlag::RequestsBroadTools => pb::ArtifactRiskFlag::RequestsBroadTools as i32,
        ArtifactRiskFlag::BidiObfuscation => pb::ArtifactRiskFlag::BidiObfuscation as i32,
        ArtifactRiskFlag::UnpinnedDigest => pb::ArtifactRiskFlag::UnpinnedDigest as i32,
    }
}

pub fn proto_to_artifact_risk(val: i32) -> Option<ArtifactRiskFlag> {
    match pb::ArtifactRiskFlag::try_from(val).ok()? {
        pb::ArtifactRiskFlag::HasScripts => Some(ArtifactRiskFlag::HasScripts),
        pb::ArtifactRiskFlag::RequestsBroadTools => Some(ArtifactRiskFlag::RequestsBroadTools),
        pb::ArtifactRiskFlag::BidiObfuscation => Some(ArtifactRiskFlag::BidiObfuscation),
        pb::ArtifactRiskFlag::UnpinnedDigest => Some(ArtifactRiskFlag::UnpinnedDigest),
        pb::ArtifactRiskFlag::Unspecified => None,
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use grdr_proto::canonical::common_types::ProtoTimestamp;

    use crate::proto_conv::{
        artifact_to_proto, finding_severity_to_proto, finding_to_proto, incident_to_proto,
        proto_to_artifact,
    };
    use crate::{
        ArtifactEntry, ArtifactKind, ArtifactRiskFlag, ArtifactScope, Finding, FindingClass,
        FindingLifecycle, FindingSeverity, Incident, SessionLabel,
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
            risk_flags: vec![ArtifactRiskFlag::RequestsBroadTools],
            device_id: "dev-1".into(),
            device_name: "ws-1".into(),
            user_id: Some("usr-1".into()),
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

        let proto = finding_to_proto("org-1", &finding);
        assert_eq!(
            proto.finding_class_other.as_deref(),
            Some("supply_chain_drift")
        );
        assert_eq!(proto.finding_id, finding.id);
        assert_eq!(proto.org_id, "org-1");
        assert_eq!(proto.device_name, finding.device_name);
        assert_eq!(proto.agent_name, finding.agent_name);
        assert_eq!(
            proto.detected_at,
            Some(ProtoTimestamp {
                seconds: ts.as_second(),
                nanos: 0,
            })
        );
        let target = proto.target.expect("target ref");
        assert_eq!(target.value.as_deref(), Some("mcp.json"));
        assert!(!target.target_digest.is_empty());

        let json = serde_json::to_string(&finding).expect("serialize");
        let from_json: Finding = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(from_json, finding);
    }

    #[test]
    fn finding_to_proto_drops_the_class_label_unless_the_class_is_other() {
        let finding = Finding {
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
            detected_at: Timestamp::UNIX_EPOCH,
        };
        assert_eq!(
            finding_to_proto("org-1", &finding).finding_class_other,
            None
        );
    }

    #[test]
    fn finding_severity_wire_numbers_follow_the_derived_order() {
        let ascending = [
            FindingSeverity::Low,
            FindingSeverity::Medium,
            FindingSeverity::High,
            FindingSeverity::Critical,
        ];
        for pair in ascending.windows(2) {
            let [lower, higher] = pair else { continue };
            assert!(lower < higher);
            assert!(finding_severity_to_proto(*lower) < finding_severity_to_proto(*higher));
        }
    }

    #[test]
    fn incident_to_proto_carries_everything_the_console_lists() {
        let ts = "2026-06-01T12:00:00Z".parse::<Timestamp>().expect("ts");
        let incident = Incident {
            id: "inc-1".into(),
            session_id: "sess-1".into(),
            device_id: "dev-1".into(),
            device_name: "ws-1".into(),
            agent_name: "codex".into(),
            title: "t".into(),
            summary: "s".into(),
            severity: FindingSeverity::Critical,
            lifecycle: FindingLifecycle::Contained,
            finding_ids: vec!["f-1".into(), "f-2".into()],
            finding_count: 2,
            labels: vec![SessionLabel::CredentialAccessed],
            first_seen: ts,
            last_seen: ts,
        };
        let proto = incident_to_proto("org-1", &incident);
        assert_eq!(proto.incident_id, "inc-1");
        assert_eq!(proto.org_id, "org-1");
        assert_eq!(proto.finding_ids, incident.finding_ids);
        assert_eq!(proto.finding_count, 2);
        assert_eq!(proto.labels.len(), 1);
        assert_eq!(
            proto.severity,
            finding_severity_to_proto(FindingSeverity::Critical)
        );
        assert_eq!(proto.first_seen_at, proto.last_seen_at);
        assert_eq!(proto.device_name, "ws-1");
        assert_eq!(proto.agent_name, "codex");
    }

    #[test]
    fn other_labels_enforce_bounds_clear_on_non_other_and_fallback_unknown_enum() {
        use grdr_proto::common as pb;

        assert_eq!(
            crate::proto_conv::proto_to_artifact_kind(9_999),
            ArtifactKind::Other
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
            risk_flags: vec![],
            device_id: "dev".into(),
            device_name: "ws".into(),
            user_id: None,
            detected_at: "2026-06-01T12:00:00Z".parse::<Timestamp>().expect("ts"),
        });
        assert!(base_art.kind_other.is_none());
        base_art.kind_other = Some("stale".into());
        let cleared_art = proto_to_artifact(base_art.clone()).expect("non-Other clears stale");
        assert_eq!(cleared_art.kind_other, None);

        base_art.kind = pb::ArtifactKind::Other as i32;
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
    }
}
