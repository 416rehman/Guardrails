// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::Read;
use std::path::Path;

use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_messages::{
    GENERATED_BRAND_NAME, OFFLINE_FLOOR_BLOCKED_NEXT_STEP, OFFLINE_FLOOR_STEP_UP_NEXT_STEP,
    format_offline_floor_reason, format_offline_floor_unavailable_reason,
};
use grdr_model::{ActionAttempt, ActionClass, DecisionReceipt, Verdict};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, open_nofollow_dir, open_nofollow_file, verify_open_dir_trust,
    verify_open_file_trust,
};
use grdr_wire::floor_bin::{
    EngineReach, FloorRuleRecord, FloorTableFreshness, MAX_FLOOR_BYTES, strictest_floor_match,
    verify_and_decode_floor_table,
};
use jiff::Timestamp;

use crate::ipc_transport::system_state_dir;
use crate::{build_acp_receipt, fail_closed_receipt};

const MAX_FLOOR_PUB_BYTES: usize = 512;
const CODE_ACP_DEGRADED: &str = "GRDR-ACP-0005";

pub(crate) fn evaluate_signed_floor(
    attempt: &ActionAttempt,
    state_dir: &Path,
    protected: bool,
    now: Timestamp,
) -> DecisionReceipt {
    let unavailable =
        || format_offline_floor_unavailable_reason(GENERATED_BRAND_NAME, CODE_ACP_DEGRADED);
    if protected && state_dir != system_state_dir() {
        return fail_closed_receipt(attempt, &unavailable(), now);
    }
    let Ok(dir_file) = open_nofollow_dir(state_dir) else {
        return fail_closed_receipt(attempt, &unavailable(), now);
    };
    if verify_open_dir_trust(&dir_file, state_dir, protected).is_err() {
        return fail_closed_receipt(attempt, &unavailable(), now);
    }
    let floor_path = state_dir.join("floor.bin");
    let pub_path = state_dir.join("floor.pub");
    let Ok(floor_bytes) = read_trusted_bounded_file(&floor_path, MAX_FLOOR_BYTES, protected) else {
        return fail_closed_receipt(attempt, &unavailable(), now);
    };
    let Ok(pub_bytes) = read_trusted_bounded_file(&pub_path, MAX_FLOOR_PUB_BYTES, protected) else {
        return fail_closed_receipt(attempt, &unavailable(), now);
    };
    let Ok(pub_text) = std::str::from_utf8(&pub_bytes) else {
        return fail_closed_receipt(attempt, &unavailable(), now);
    };
    let Some((key_id, key_b64)) = pub_text.trim().split_once(':') else {
        return fail_closed_receipt(attempt, &unavailable(), now);
    };
    let Ok(verified) = verify_and_decode_floor_table(
        &floor_bytes,
        &[(key_id.trim(), key_b64.trim())],
        now.as_second(),
    ) else {
        return fail_closed_receipt(attempt, &unavailable(), now);
    };
    let stale = matches!(verified.freshness, FloorTableFreshness::Stale { .. });
    let fast_action = model_to_fast_action(attempt.action_class);
    let matched = strictest_floor_match(
        &verified.document.rules,
        fast_action,
        &attempt.agent_name,
        &[&attempt.target],
        EngineReach::Unavailable,
    );
    match matched {
        Some(rule) => build_floor_receipt(attempt, rule, stale, now),
        None => fail_closed_receipt(attempt, &unavailable(), now),
    }
}

fn read_trusted_bounded_file(
    path: &Path,
    max_bytes: usize,
    protected: bool,
) -> Result<Vec<u8>, String> {
    let file =
        open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| e.to_string())?;
    verify_open_file_trust(&file, protected).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if usize::try_from(meta.len()).unwrap_or(usize::MAX) > max_bytes {
        return Err("file exceeds size bound".to_string());
    }
    let mut out = Vec::new();
    file.take(u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX))
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    if out.len() > max_bytes {
        return Err("file grew past size bound".to_string());
    }
    Ok(out)
}

fn build_floor_receipt(
    attempt: &ActionAttempt,
    rule: &FloorRuleRecord,
    stale: bool,
    now: Timestamp,
) -> DecisionReceipt {
    let verdict = match rule.verdict {
        FastVerdict::Allow => Verdict::Allow,
        FastVerdict::StepUp => Verdict::StepUp,
        FastVerdict::Deny => Verdict::Deny,
    };
    let next_step = match verdict {
        Verdict::Allow => "",
        Verdict::StepUp => OFFLINE_FLOOR_STEP_UP_NEXT_STEP,
        _ => OFFLINE_FLOOR_BLOCKED_NEXT_STEP,
    };
    build_acp_receipt(
        attempt,
        verdict,
        Some(&rule.rule_id),
        &format_offline_floor_reason(GENERATED_BRAND_NAME, &rule.rule_id, stale),
        next_step,
        None,
        now,
    )
}

fn model_to_fast_action(class: ActionClass) -> FastActionClass {
    match class {
        ActionClass::Exec => FastActionClass::Exec,
        ActionClass::FileRead => FastActionClass::FileRead,
        ActionClass::FileWrite => FastActionClass::FileWrite,
        ActionClass::FileDelete => FastActionClass::FileDelete,
        ActionClass::NetConnect => FastActionClass::NetConnect,
        ActionClass::NetRequest => FastActionClass::NetRequest,
        ActionClass::LlmRequest => FastActionClass::LlmRequest,
        ActionClass::McpConnect => FastActionClass::McpConnect,
        ActionClass::McpCall => FastActionClass::McpCall,
        ActionClass::CredUse => FastActionClass::CredUse,
        ActionClass::AgentSpawn => FastActionClass::AgentSpawn,
        ActionClass::ConfigChange => FastActionClass::ConfigChange,
        ActionClass::Elevate => FastActionClass::Elevate,
        ActionClass::UiAct => FastActionClass::UiAct,
        ActionClass::DataFlow => FastActionClass::DataFlow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_floor_omits_pipe_paths_and_raw_daemon_errors() {
        let missing = std::env::temp_dir().join(format!(
            "grdr-acp-missing-floor-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let receipt = evaluate_signed_floor(
            &ActionAttempt {
                action_class: ActionClass::Exec,
                agent_name: "claude-code".to_owned(),
                target: "ls".to_owned(),
                ..ActionAttempt::default()
            },
            &missing,
            false,
            Timestamp::UNIX_EPOCH,
        );
        assert_eq!(receipt.verdict, Verdict::Deny);
        assert!(receipt.reason.contains("protection is not running"));
        assert!(receipt.reason.contains("GRDR-ACP-0005"));
        assert!(!receipt.reason.contains(r"\\.\pipe"));
        assert!(!receipt.reason.contains("S-1-5-21"));
        assert!(!receipt.reason.contains("os error 2"));
        assert!(!receipt.next_step.contains(r"\\.\pipe"));
        assert!(!receipt.next_step.contains("S-1-5-21"));
    }
}
