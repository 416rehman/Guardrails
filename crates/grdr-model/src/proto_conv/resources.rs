// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use grdr_proto::common as pb;

use super::bounds::{
    capped_collect, capped_collect_from_embedded, check_embedded_list_len,
    model_repeated_item_limits, validate_optional_event_id,
};
use super::enums::{
    action_class_to_proto, artifact_kind_to_proto, artifact_scope_to_proto, assurance_to_proto,
    control_point_to_proto, control_strength_to_proto, finding_severity_to_proto,
    install_profile_to_proto, mode_to_proto, on_failure_to_proto, proto_to_action_class,
    proto_to_artifact_kind, proto_to_artifact_scope, proto_to_assurance, proto_to_control_point,
    proto_to_control_strength, proto_to_install_profile, proto_to_mode, proto_to_on_failure,
    proto_to_provenance, proto_to_span_kind, proto_to_tamper_grade, proto_to_verdict,
    proto_to_visibility, provenance_to_proto, span_kind_to_proto, tamper_grade_to_proto,
    validate_other_label, verdict_to_proto, visibility_to_proto,
};
use super::enums_ops::proto_to_artifact_risk_signals;
use super::telemetry::{proto_to_telemetry_gap, telemetry_gap_to_proto};
use super::workload::{proto_to_workload, workload_to_proto};
use crate::{
    ActionAttempt, ActionClass, ArtifactEntry, ArtifactKind, AssuranceRecord, CheckinRefusal,
    ControlPoint, DecisionReceipt, Device, DeviceTelemetry, DiscoveredAgent, McpServerEntry,
    SecondaryAction, SessionSummary, TrustedKeyInfo, TurnSummary, UpdateReport, Verdict,
    purposes_from_names,
};

pub fn parse_ts(raw: &str) -> Result<Timestamp, String> {
    if raw.trim().is_empty() {
        return Ok(Timestamp::UNIX_EPOCH);
    }
    raw.parse::<Timestamp>()
        .map_err(|e| format!("invalid RFC 3339 timestamp '{raw}': {e}"))
}

pub fn key_to_proto(k: &TrustedKeyInfo) -> pb::TrustedKeyInfo {
    pb::TrustedKeyInfo {
        key_id: k.key_id.clone(),
        public_key_b64: k.public_key_b64.clone(),
        purposes: k
            .purposes
            .iter()
            .map(|purpose| purpose.name().to_owned())
            .collect(),
    }
}

pub fn proto_to_key(k: pb::TrustedKeyInfo) -> Result<TrustedKeyInfo, String> {
    check_embedded_list_len(k.purposes.len(), |l| l.key_purposes, "key.purposes")?;
    Ok(TrustedKeyInfo {
        key_id: k.key_id,
        public_key_b64: k.public_key_b64,
        purposes: purposes_from_names(k.purposes.iter().map(String::as_str)),
    })
}

pub fn mcp_to_proto(m: &McpServerEntry) -> pb::McpServerEntry {
    pb::McpServerEntry {
        name: m.name.clone(),
        transport: m.transport.clone(),
        command: m.command.clone(),
        source_agent: m.source_agent.clone(),
        source_agents: m.source_agents.clone(),
        config_path: m.config_path.clone(),
        pinned: m.pinned,
    }
}

pub fn proto_to_mcp(m: pb::McpServerEntry) -> Result<McpServerEntry, String> {
    check_embedded_list_len(
        m.source_agents.len(),
        |l| l.device_agents,
        "mcp_server.source_agents",
    )?;
    Ok(McpServerEntry {
        name: m.name,
        transport: m.transport,
        command: m.command,
        source_agent: m.source_agent,
        source_agents: m.source_agents,
        config_path: m.config_path,
        pinned: m.pinned,
    })
}

pub fn agent_to_proto(a: &DiscoveredAgent) -> pb::DiscoveredAgent {
    pb::DiscoveredAgent {
        id: a.id.clone(),
        name: a.name.clone(),
        kind: a.kind.clone(),
        config_path: a.config_path.clone(),
        hook_installed: a.hook_installed,
        mcp_count: u64::try_from(a.mcp_count).unwrap_or(u64::MAX),
        assurance: Some(pb::AssuranceRecord {
            visibility: visibility_to_proto(a.assurance.visibility),
            control: control_strength_to_proto(a.assurance.control),
            on_failure: on_failure_to_proto(a.assurance.on_failure),
            tamper: tamper_grade_to_proto(a.assurance.tamper),
        }),
        assurance_level: assurance_to_proto(a.assurance_level),
        sponsor: a.sponsor.clone(),
        detected_at: a.detected_at.to_string(),
    }
}

pub fn proto_to_agent(a: pb::DiscoveredAgent) -> Result<DiscoveredAgent, String> {
    let rec = a.assurance.unwrap_or_default();
    Ok(DiscoveredAgent {
        id: a.id,
        name: a.name,
        kind: a.kind,
        config_path: a.config_path,
        hook_installed: a.hook_installed,
        mcp_count: usize::try_from(a.mcp_count).unwrap_or(usize::MAX),
        assurance: AssuranceRecord {
            visibility: proto_to_visibility(rec.visibility),
            control: proto_to_control_strength(rec.control),
            on_failure: proto_to_on_failure(rec.on_failure),
            tamper: proto_to_tamper_grade(rec.tamper),
        },
        assurance_level: proto_to_assurance(a.assurance_level),
        sponsor: a.sponsor,
        detected_at: parse_ts(&a.detected_at)?,
    })
}

pub fn artifact_to_proto(a: &ArtifactEntry) -> pb::ArtifactEntry {
    pb::ArtifactEntry {
        id: a.id.clone(),
        name: a.name.clone(),
        kind: artifact_kind_to_proto(a.kind),
        kind_other: (a.kind == ArtifactKind::Other)
            .then(|| a.kind_other.clone())
            .flatten(),
        scope: artifact_scope_to_proto(a.scope),
        source_agent: a.source_agent.clone(),
        source_agents: a.source_agents.clone(),
        path: a.path.clone(),
        content_digest: a.content_digest.clone(),
        file_count: u64::try_from(a.file_count).unwrap_or(u64::MAX),
        total_bytes: a.total_bytes,
        usage_count: a.usage_count,
        pinned: a.pinned,
        device_id: a.device_id.clone(),
        device_name: a.device_name.clone(),
        user_id: a.user_id.clone(),
        detected_at: a.detected_at.to_string(),
        risk_signals: a
            .risk_signals
            .iter()
            .map(|signal| pb::ArtifactRiskSignal {
                rule_id: signal.rule_id.clone(),
                severity: finding_severity_to_proto(signal.severity),
                message: signal.message.clone(),
            })
            .collect(),
    }
}

pub fn proto_to_artifact(a: pb::ArtifactEntry) -> Result<ArtifactEntry, String> {
    let kind = proto_to_artifact_kind(a.kind);
    let kind_other = validate_other_label(a.kind_other, kind == ArtifactKind::Other, "kind_other")?;
    let risk_signals = proto_to_artifact_risk_signals(a.risk_signals)?;
    check_embedded_list_len(
        a.source_agents.len(),
        |l| l.device_agents,
        "artifact.source_agents",
    )?;
    Ok(ArtifactEntry {
        id: a.id,
        name: a.name,
        kind,
        kind_other,
        scope: proto_to_artifact_scope(a.scope),
        source_agent: a.source_agent,
        source_agents: a.source_agents,
        path: a.path,
        content_digest: a.content_digest,
        file_count: usize::try_from(a.file_count).unwrap_or(usize::MAX),
        total_bytes: a.total_bytes,
        usage_count: a.usage_count,
        pinned: a.pinned,
        risk_signals,
        device_id: a.device_id,
        device_name: a.device_name,
        user_id: a.user_id,
        detected_at: parse_ts(&a.detected_at)?,
    })
}

pub fn device_to_proto(d: &Device) -> pb::Device {
    pb::Device {
        id: d.id.clone(),
        hostname: d.hostname.clone(),
        os: d.os.clone(),
        arch: d.arch.clone(),
        install_profile: install_profile_to_proto(d.install_profile),
        daemon_version: d.daemon_version.clone(),
        online: d.online,
        hook_effective: d.hook_effective,
        agents: d.agents.iter().map(agent_to_proto).collect(),
        mcp_servers: d.mcp_servers.iter().map(mcp_to_proto).collect(),
        artifacts: d.artifacts.iter().map(artifact_to_proto).collect(),
        user_id: d.user_id.clone(),
        user_display: d.user_display.clone(),
        last_seen: d.last_seen.to_string(),
        public_key: d.public_key.as_ref().map(key_to_proto),
        last_refusal: d.last_refusal.as_ref().map(refusal_to_proto),
        telemetry_complete_through: d.telemetry.complete_through,
        open_gap_count: d.telemetry.open_gap_count(),
        telemetry_gaps: d
            .telemetry
            .gaps
            .iter()
            .map(telemetry_gap_to_proto)
            .collect(),
    }
}

pub fn refusal_to_proto(r: &CheckinRefusal) -> pb::CheckinRefusal {
    pb::CheckinRefusal {
        code: r.code.clone(),
        refused_at: r.refused_at.to_string(),
    }
}

pub fn proto_to_refusal(r: pb::CheckinRefusal) -> Result<CheckinRefusal, String> {
    Ok(CheckinRefusal {
        code: r.code,
        refused_at: parse_ts(&r.refused_at)?,
    })
}

pub fn proto_to_device(d: pb::Device) -> Result<Device, String> {
    let limits = model_repeated_item_limits()?;
    let agents = capped_collect(
        d.agents,
        limits.device_agents,
        "device.agents",
        proto_to_agent,
    )?;
    let mcp_servers = capped_collect(
        d.mcp_servers,
        limits.device_mcp_servers,
        "device.mcp_servers",
        proto_to_mcp,
    )?;
    let artifacts = capped_collect(
        d.artifacts,
        limits.device_artifacts,
        "device.artifacts",
        proto_to_artifact,
    )?;
    Ok(Device {
        id: d.id,
        hostname: d.hostname,
        os: d.os,
        arch: d.arch,
        install_profile: proto_to_install_profile(d.install_profile),
        daemon_version: d.daemon_version,
        online: d.online,
        hook_effective: d.hook_effective,
        agents,
        mcp_servers,
        artifacts,
        user_id: d.user_id,
        user_display: d.user_display,
        last_seen: parse_ts(&d.last_seen)?,
        public_key: d.public_key.map(proto_to_key).transpose()?,
        last_refusal: d.last_refusal.map(proto_to_refusal).transpose()?,
        telemetry: DeviceTelemetry {
            complete_through: d.telemetry_complete_through,
            gaps: d
                .telemetry_gaps
                .into_iter()
                .map(proto_to_telemetry_gap)
                .collect::<Result<_, _>>()?,
        },
    })
}

pub fn attempt_to_proto(a: &ActionAttempt) -> pb::ActionAttempt {
    pb::ActionAttempt {
        id: a.id.clone(),
        session_id: a.session_id.clone(),
        device_id: a.device_id.clone(),
        device_name: a.device_name.clone(),
        agent_name: a.agent_name.clone(),
        action_class: action_class_to_proto(a.action_class),
        control_point: control_point_to_proto(a.control_point),
        target: a.target.clone(),
        summary: a.summary.clone(),
        timestamp: a.timestamp.to_string(),
        user_id: a.user_id.clone(),
        user_display: a.user_display.clone(),
        turn_index: a.turn_index,
        span_id: a.span_id.clone(),
        parent_span_id: a.parent_span_id.clone(),
        span_kind: span_kind_to_proto(a.span_kind),
        duration_ms: a.duration_ms,
        provenance: provenance_to_proto(a.provenance),
        secondary_actions: a
            .secondary_actions
            .iter()
            .map(|s| pb::SecondaryAction {
                command: s.command.clone(),
                action_class: action_class_to_proto(s.action_class),
                target: s.target.clone(),
            })
            .collect(),
        skill_used: a.skill_used.clone(),
        compaction: a.compaction,
        workload: a.workload.as_deref().map(workload_to_proto),
    }
}

pub fn proto_to_attempt(a: pb::ActionAttempt) -> Result<ActionAttempt, String> {
    validate_optional_event_id(&a.id, "attempt.id")?;
    let secondary = capped_collect_from_embedded(
        a.secondary_actions,
        |l| l.attempt_secondary_actions,
        "attempt.secondary_actions",
        |s| {
            Ok(SecondaryAction {
                command: s.command,
                action_class: proto_to_action_class(s.action_class).unwrap_or(ActionClass::Exec),
                target: s.target,
            })
        },
    )?;
    Ok(ActionAttempt {
        id: a.id,
        session_id: a.session_id,
        device_id: a.device_id,
        device_name: a.device_name,
        agent_name: a.agent_name,
        action_class: proto_to_action_class(a.action_class).unwrap_or(ActionClass::Exec),
        control_point: proto_to_control_point(a.control_point).unwrap_or(ControlPoint::Hook),
        target: a.target,
        summary: a.summary,
        timestamp: parse_ts(&a.timestamp)?,
        user_id: a.user_id,
        user_display: a.user_display,
        turn_index: a.turn_index.max(1),
        span_id: a.span_id,
        parent_span_id: a.parent_span_id,
        span_kind: proto_to_span_kind(a.span_kind),
        duration_ms: a.duration_ms,
        provenance: proto_to_provenance(a.provenance),
        secondary_actions: secondary,
        skill_used: a.skill_used,
        compaction: a.compaction,
        workload: a.workload.map(proto_to_workload).transpose()?.map(Box::new),
        ..ActionAttempt::default()
    })
}

pub fn receipt_to_proto(r: &DecisionReceipt) -> pb::DecisionReceipt {
    pb::DecisionReceipt {
        receipt_id: r.receipt_id.clone(),
        attempt_id: r.attempt_id.clone(),
        session_id: r.session_id.clone(),
        device_id: r.device_id.clone(),
        agent_name: r.agent_name.clone(),
        action_class: action_class_to_proto(r.action_class),
        control_point: control_point_to_proto(r.control_point),
        target: r.target.clone(),
        verdict: verdict_to_proto(r.verdict),
        would_be: r.would_be.map(verdict_to_proto),
        rule_id: r.rule_id.clone(),
        pack_id: r.pack_id.clone(),
        mode_applied: r.mode_applied.map(mode_to_proto),
        grant_id: r.grant_id.clone(),
        reason: r.reason.clone(),
        next_step: r.next_step.clone(),
        receipt_digest: r.receipt_digest.clone(),
        key_id: r.key_id.clone(),
        signature: r.signature.clone(),
        signature_verified: r.signature_verified,
        decided_at: r.decided_at.to_string(),
        claimed_session_id: r.claimed_session_id.clone(),
        root_session_id: r.root_session_id.clone(),
    }
}

pub fn proto_to_receipt(r: pb::DecisionReceipt) -> Result<DecisionReceipt, String> {
    validate_optional_event_id(&r.attempt_id, "receipt.attempt_id")?;
    Ok(DecisionReceipt {
        receipt_id: r.receipt_id,
        attempt_id: r.attempt_id,
        session_id: r.session_id,
        device_id: r.device_id,
        agent_name: r.agent_name,
        action_class: proto_to_action_class(r.action_class).unwrap_or(ActionClass::Exec),
        control_point: proto_to_control_point(r.control_point).unwrap_or(ControlPoint::Hook),
        target: r.target,
        verdict: proto_to_verdict(r.verdict).unwrap_or(Verdict::Allow),
        would_be: r.would_be.and_then(proto_to_verdict),
        rule_id: r.rule_id,
        pack_id: r.pack_id,
        mode_applied: r.mode_applied.and_then(proto_to_mode),
        grant_id: r.grant_id,
        reason: r.reason,
        next_step: r.next_step,
        receipt_digest: r.receipt_digest,
        key_id: r.key_id,
        signature: r.signature,
        signature_verified: r.signature_verified,
        decided_at: parse_ts(&r.decided_at)?,
        claimed_session_id: r.claimed_session_id,
        root_session_id: r.root_session_id,
    })
}

pub fn turn_to_proto(t: &TurnSummary) -> pb::TurnSummary {
    pb::TurnSummary {
        turn_index: t.turn_index,
        trace_id: t.trace_id.clone(),
        span_count: u64::try_from(t.span_count).unwrap_or(u64::MAX),
        duration_ms: t.duration_ms,
        blocked_count: u64::try_from(t.blocked_count).unwrap_or(u64::MAX),
        asked_count: u64::try_from(t.asked_count).unwrap_or(u64::MAX),
        has_compaction: t.has_compaction,
        has_subagent_handoff: t.has_subagent_handoff,
        started_at: t.started_at.to_string(),
    }
}

pub fn session_to_proto(s: &SessionSummary) -> pb::SessionSummary {
    pb::SessionSummary {
        id: s.id.clone(),
        device_id: s.device_id.clone(),
        device_name: s.device_name.clone(),
        agent_name: s.agent_name.clone(),
        user_id: s.user_id.clone(),
        user_display: s.user_display.clone(),
        turn_count: u64::try_from(s.turn_count).unwrap_or(u64::MAX),
        parent_session_id: s.parent_session_id.clone(),
        started_at: s.started_at.to_string(),
        last_activity: s.last_activity.to_string(),
        total_actions: s.total_actions,
        blocked_count: s.blocked_count,
        step_up_count: s.step_up_count,
        watch_hits: s.watch_hits,
        assurance_level: assurance_to_proto(s.assurance_level),
        labels: s
            .labels
            .iter()
            .copied()
            .map(super::enums::session_label_to_proto)
            .collect(),
    }
}

pub fn update_report_to_proto(
    r: &UpdateReport,
) -> grdr_proto::canonical::fleet::ReportUpdateRequest {
    grdr_proto::canonical::fleet::ReportUpdateRequest {
        device_id: r.device_id.clone(),
        report_id: r.report_id.clone(),
        channel: r.channel.clone(),
        outcome: r.outcome.as_str().to_owned(),
        from_version: r.from_version.clone(),
        target_version: r.target_version.clone(),
        active_slot: r.active_slot.clone(),
        authority: r.authority.as_str().to_owned(),
        reason_code: r.reason_code.clone(),
        reason: r.reason.clone(),
        reported_at: Some(grdr_proto::canonical::common_types::ProtoTimestamp {
            seconds: r.reported_at.as_second(),
            nanos: r.reported_at.subsec_nanosecond(),
        }),
    }
}

pub fn proto_to_update_report(
    r: grdr_proto::canonical::fleet::ReportUpdateRequest,
) -> Result<UpdateReport, String> {
    let outcome = r
        .outcome
        .parse::<crate::update::UpdateAttemptOutcome>()
        .map_err(|e| e.to_string())?;
    let authority = r
        .authority
        .parse::<crate::update::UpdateAuthority>()
        .map_err(|e| e.to_string())?;
    let reported_at = match r.reported_at {
        Some(ts) => Timestamp::new(ts.seconds, ts.nanos).map_err(|e| e.to_string())?,
        None => Timestamp::UNIX_EPOCH,
    };
    Ok(UpdateReport {
        device_id: r.device_id,
        report_id: r.report_id,
        channel: r.channel,
        outcome,
        from_version: r.from_version,
        target_version: r.target_version,
        active_slot: r.active_slot,
        authority,
        reason_code: r.reason_code,
        reason: r.reason,
        reported_at,
    })
}
