// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::Read;
use std::path::Path;

use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_messages::{
    GENERATED_BRAND_NAME, format_offline_floor_reason, format_offline_floor_unavailable_reason,
};
use grdr_model::{ActionAttempt, ActionClass, DecisionReceipt, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, open_nofollow_dir, open_nofollow_file, verify_open_dir_trust,
    verify_open_file_trust,
};
use grdr_wire::floor_bin::{
    EngineReach, FloorRuleRecord, FloorTableFreshness, MAX_FLOOR_BYTES, strictest_floor_match,
    verify_and_decode_floor_table,
};
use jiff::Timestamp;

use crate::decision::{build_mcp_receipt, synthetic_floor_receipt};
use crate::ipc_transport::system_state_dir;

const MAX_FLOOR_PUB_BYTES: usize = 512;
const CODE_MCP_DEGRADED: &str = "GRDR-MCP-0006";

pub(crate) fn evaluate_signed_floor(
    attempt: &ActionAttempt,
    state_dir: &Path,
    protected: bool,
    _daemon_err: &str,
) -> Option<DecisionReceipt> {
    if protected && state_dir != system_state_dir() {
        return Some(synthetic_deny_receipt(
            attempt,
            CODE_MCP_DEGRADED,
            &format_offline_floor_unavailable_reason(GENERATED_BRAND_NAME, CODE_MCP_DEGRADED),
        ));
    }
    let dir_file = open_nofollow_dir(state_dir).ok()?;
    verify_open_dir_trust(&dir_file, state_dir, protected).ok()?;
    let floor_bytes =
        read_trusted_bounded_file(&state_dir.join("floor.bin"), MAX_FLOOR_BYTES, protected).ok()?;
    let pub_bytes =
        read_trusted_bounded_file(&state_dir.join("floor.pub"), MAX_FLOOR_PUB_BYTES, protected)
            .ok()?;
    let pub_text = std::str::from_utf8(&pub_bytes).ok()?;
    let (key_id, key_b64) = pub_text.trim().split_once(':')?;
    let now = SystemClock::new().now_wall().ok()?;
    let verified = verify_and_decode_floor_table(
        &floor_bytes,
        &[(key_id.trim(), key_b64.trim())],
        now.as_second(),
    )
    .ok()?;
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
        Some(rule) => Some(rule_to_receipt(attempt, rule, stale, now)),
        None => Some(synthetic_deny_receipt(
            attempt,
            "floor.fail-closed",
            &format_offline_floor_unavailable_reason(GENERATED_BRAND_NAME, CODE_MCP_DEGRADED),
        )),
    }
}

pub(crate) fn synthetic_deny_receipt(
    attempt: &ActionAttempt,
    rule_id: &str,
    reason: &str,
) -> DecisionReceipt {
    synthetic_floor_receipt(attempt, Verdict::Deny, Some(rule_id), reason)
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

fn rule_to_receipt(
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
        Verdict::StepUp => "Approval is required while protection is offline. Run grdr doctor.",
        _ => "Blocked by the offline rule set. Run grdr doctor to restore protection.",
    };
    build_mcp_receipt(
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
    use std::fs;
    use std::path::PathBuf;

    use grdr_crypto::SigningKeypair;
    use grdr_peer_os::fs_open::{
        check_no_ancestor_symlinks, create_private_dir_all, open_nofollow_dir,
        verify_open_dir_trust,
    };
    use grdr_wire::floor_bin::{FloorMatchKind, FloorTableDocument, encode_signed_floor_table};

    use super::*;

    struct StateDir(PathBuf);

    impl Drop for StateDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn private_base_dir() -> PathBuf {
        #[cfg(unix)]
        let keys = ["XDG_RUNTIME_DIR", "HOME"];
        #[cfg(windows)]
        let keys = ["LOCALAPPDATA", "USERPROFILE"];
        #[cfg(any(unix, windows))]
        for key in keys {
            if let Some(val) = std::env::var_os(key) {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute()
                    && check_no_ancestor_symlinks(&candidate).is_ok()
                    && open_nofollow_dir(&candidate)
                        .and_then(|dir| verify_open_dir_trust(&dir, &candidate, false))
                        .is_ok()
                {
                    return candidate;
                }
            }
        }
        std::env::temp_dir()
    }

    fn row(class: FastActionClass, rule_id: &str, pattern: &str) -> FloorRuleRecord {
        FloorRuleRecord {
            action_class: class,
            verdict: FastVerdict::Deny,
            match_kind: FloorMatchKind::Contains,
            rule_id: rule_id.to_owned(),
            pattern: pattern.to_owned(),
            agents: Vec::new(),
        }
    }

    fn signed_state_dir(rules: Vec<FloorRuleRecord>) -> StateDir {
        let dir = private_base_dir().join(format!(
            ".grdr-floor-canonical-{}-{}",
            env!("CARGO_PKG_NAME"),
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        create_private_dir_all(&dir).expect("create private floor dir");
        let key = SigningKeypair::generate().expect("generate floor signing key");
        fs::write(
            dir.join("floor.pub"),
            format!("{}:{}", key.key_id(), key.public_key_b64()),
        )
        .expect("write floor.pub");
        let doc = FloorTableDocument {
            epoch: 1,
            expires_at_unix_s: i64::MAX / 2,
            signer_key_id: key.key_id().to_string(),
            rules,
        };
        let bin = encode_signed_floor_table(&doc, &key).expect("encode signed floor");
        fs::write(dir.join("floor.bin"), bin).expect("write floor.bin");
        StateDir(dir)
    }

    fn attempt(class: ActionClass, target: &str) -> ActionAttempt {
        ActionAttempt {
            id: "att-canonical".to_owned(),
            session_id: "sess-canonical".to_owned(),
            agent_name: "claude-code".to_owned(),
            action_class: class,
            target: target.to_owned(),
            ..ActionAttempt::default()
        }
    }

    #[test]
    fn signed_floor_rows_match_windows_paths_dot_segments_and_split_flags() {
        let state = signed_state_dir(vec![
            row(
                FastActionClass::FileWrite,
                "FLOOR-CONTROL",
                ".claude/settings.json",
            ),
            row(FastActionClass::Exec, "FLOOR-EXEC-RM", "rm -rf /"),
        ]);
        for (class, target, rule_id) in [
            (
                ActionClass::FileWrite,
                r"C:\work\.claude\settings.json",
                "FLOOR-CONTROL",
            ),
            (
                ActionClass::FileWrite,
                "/work/app/../.claude/./settings.json",
                "FLOOR-CONTROL",
            ),
            (ActionClass::Exec, "rm -r -f /", "FLOOR-EXEC-RM"),
            (ActionClass::Exec, "rm \"-r\" '-f' /", "FLOOR-EXEC-RM"),
        ] {
            let receipt =
                evaluate_signed_floor(&attempt(class, target), &state.0, false, "daemon-down")
                    .expect("a verified floor answers");
            assert_eq!(receipt.verdict, Verdict::Deny, "{target}");
            assert_eq!(receipt.rule_id.as_deref(), Some(rule_id), "{target}");
        }
        let unmatched = evaluate_signed_floor(
            &attempt(ActionClass::FileWrite, "src/main.rs"),
            &state.0,
            false,
            r"GRDR-IPC-0003: \\.\pipe\grdr-user-S-1-5-21-999-decide",
        )
        .expect("a verified floor answers");
        assert_eq!(unmatched.rule_id.as_deref(), Some("floor.fail-closed"));
        assert!(unmatched.reason.contains("protection is not running"));
        assert!(!unmatched.reason.contains(r"\\.\pipe"));
        assert!(!unmatched.reason.contains("S-1-5-21"));
    }
}
