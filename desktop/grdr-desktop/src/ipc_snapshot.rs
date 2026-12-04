// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{DecisionReceipt, Verdict};
use grdr_schema::special_actions::{SpecialActionClass, special_action_class};
use grdr_strings::MessageKey;
use grdr_ui_model::{
    AgentScanState, InstallProfile, LiveAgentInput, LiveConditionInput, LiveReceiptInput,
    LiveSyncInput, OsKind, decision_code, degraded_text, detect_locale, local_day, rule_title_in,
    say,
};
use grdr_wire::messages::{DaemonHealthSummary, LocalCommandKind, WireEnforcementMode};
use grdr_wire::peer_auth::Profile;

use crate::ipc_decode::parse_status_payload;
use crate::ipc_transport::send_local_command;

pub(crate) fn query_live_snapshot(
    profile: Profile,
    device_os: OsKind,
    device_name: &str,
    agents: Vec<LiveAgentInput>,
    agent_scan: AgentScanState,
    agent_caller: bool,
) -> Result<LiveSyncInput, String> {
    let status = send_local_command(
        profile,
        LocalCommandKind::Status,
        String::new(),
        Vec::new(),
        1,
    )?;
    if !status.ok {
        return Err(format!("{}: {}", status.error_code, status.message));
    }
    let health: DaemonHealthSummary = status
        .health
        .ok_or_else(|| "daemon status response omitted health summary".to_owned())?;
    let install_profile = match profile {
        Profile::Protected => InstallProfile::Protected,
        Profile::User | Profile::Inherited => InstallProfile::User,
    };
    let limits = grdr_wire::limits::embedded_limits()
        .map_err(|e| format!("GRDR-DESK-0002: embedded limits unavailable: {e}"))?;
    let receipt_fetch_limit = u32::try_from(limits.desktop_receipt_fetch_limit).unwrap_or(u32::MAX);

    let (raw_receipts, approvals) = if agent_caller {
        (Vec::new(), Vec::new())
    } else {
        let receipts_reply = send_local_command(
            profile,
            LocalCommandKind::ListReceipts,
            String::new(),
            Vec::new(),
            receipt_fetch_limit,
        )?;
        let receipts: Vec<DecisionReceipt> =
            if receipts_reply.ok && !receipts_reply.payload.is_empty() {
                serde_json::from_slice(&receipts_reply.payload)
                    .map_err(|e| format!("decode receipts: {e}"))?
            } else {
                Vec::new()
            };
        let reply = send_local_command(
            profile,
            LocalCommandKind::ListApprovals,
            String::new(),
            Vec::new(),
            0,
        )?;
        if !reply.ok {
            return Err(format!("{}: {}", reply.error_code, reply.message));
        }
        let approvals =
            serde_json::from_slice(&reply.payload).map_err(|e| format!("decode approvals: {e}"))?;
        (receipts, approvals)
    };
    let receipt_kill_active = raw_receipts.last().is_some_and(|r| {
        r.rule_id.as_deref().and_then(special_action_class) == Some(SpecialActionClass::KillSwitch)
    });
    let (rules, grants) = parse_status_payload(&status.payload, install_profile);
    let locale = detect_locale();
    let receipts: Vec<LiveReceiptInput> = raw_receipts
        .into_iter()
        .map(|r| {
            let verdict_kind = match r.verdict {
                Verdict::Allow => "allow",
                Verdict::Modify => "modify",
                Verdict::StepUp => "step_up",
                Verdict::Defer => "ask",
                Verdict::Deny => "block",
            };
            let rule_id = r.rule_id.clone().unwrap_or_default();
            let rule_title = rule_title_in(locale, &rules, &rule_id);
            LiveReceiptInput {
                receipt_id: r.receipt_id,
                reference: r.attempt_id,
                session_id: r.session_id,
                agent_name: r.agent_name,
                action_class: r.action_class,
                verdict_kind: verdict_kind.to_owned(),
                decision_code: decision_code(r.verdict).to_owned(),
                rule_id,
                rule_title,
                target_preview: r.target,
                day_label: local_day(r.decided_at),
            }
        })
        .collect();

    let mut conditions = Vec::new();
    if !health.degraded_reason.trim().is_empty() {
        conditions.push(LiveConditionInput {
            code: "daemon-degraded".to_owned(),
            severity: "warning".to_owned(),
            summary: degraded_text(locale, &health.degraded_reason).detail,
            remediation: say(locale, MessageKey::UiConditionFixDiagnostics, &[]),
        });
    }
    if health.spool_bytes > 0 {
        conditions.push(LiveConditionInput {
            code: "spool-backlog".to_owned(),
            severity: "info".to_owned(),
            summary: say(
                locale,
                MessageKey::UiConditionSpool,
                &[("bytes", &health.spool_bytes.to_string())],
            ),
            remediation: say(locale, MessageKey::UiConditionFixSpool, &[]),
        });
    }
    let enforcement_off = health.enforcement_mode == WireEnforcementMode::Off as i32;
    if enforcement_off {
        conditions.push(LiveConditionInput {
            code: "enforcement-off".to_owned(),
            severity: "warning".to_owned(),
            summary: say(detect_locale(), MessageKey::ConditionEnforcementOff, &[]),
            remediation: say(locale, MessageKey::UiConditionFixEnforcement, &[]),
        });
    }
    let degraded_reason = if health.degraded_reason.trim().is_empty() {
        enforcement_off.then(|| say(detect_locale(), MessageKey::ConditionEnforcementOff, &[]))
    } else {
        Some(health.degraded_reason.clone())
    };

    Ok(LiveSyncInput {
        install_profile,
        device_os,
        device_name: device_name.to_owned(),
        daemon_version: None,
        organization_name: health
            .uplink_alive
            .then(|| say(detect_locale(), MessageKey::ManagedOrgUnnamed, &[])),
        kill_switch_active: receipt_kill_active,
        daemon_degraded_reason: degraded_reason,
        stale_bundle: None,
        spool_backlog: health.spool_bytes,
        receipts_total: health.receipts_total,
        cluster_cap: usize::try_from(limits.desktop_cluster_cap).unwrap_or(usize::MAX),
        agents,
        agent_scan,
        receipts,
        approvals,
        grants,
        rules,
        conditions,
        last_sync_label: "live".to_owned(),
    })
}
