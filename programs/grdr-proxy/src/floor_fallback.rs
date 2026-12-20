// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Signed `GRDRFLT1` floor fallback verification via trusted `grdr-peer-os` file open.

use std::io::Read;
use std::path::Path;

use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_model::{ActionAttempt, ActionClass, DecisionReceipt, Verdict};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, open_nofollow_dir_for_inspection, open_nofollow_file,
    verify_open_dir_trust, verify_open_file_trust,
};
use grdr_wire::floor_bin::{
    EngineReach, FloorRuleRecord, FloorTableFreshness, MAX_FLOOR_BYTES, strictest_floor_match,
    verify_and_decode_floor_table,
};
use jiff::Timestamp;

use crate::ipc_transport::system_state_dir;
use crate::{CODE_PROXY_DEGRADED, build_proxy_receipt};

const MAX_FLOOR_PUB_BYTES: usize = 512;

#[derive(Debug, Clone, Copy)]
enum FloorUnavailableKind {
    StateDirOpen,
    StateDirTrust,
    FloorRead,
    PubKeyRead,
    PubKeyFormat,
    FloorVerify,
}

impl FloorUnavailableKind {
    const fn public_reason(self) -> &'static str {
        match self {
            Self::StateDirOpen => "state directory inaccessible",
            Self::StateDirTrust => "state directory failed trust check",
            Self::FloorRead => "floor table unreadable",
            Self::PubKeyRead => "floor signing key unreadable",
            Self::PubKeyFormat => "floor signing key invalid",
            Self::FloorVerify => "floor table verification failed",
        }
    }
}

struct FloorLoadError {
    kind: FloorUnavailableKind,
    detail: String,
}

impl FloorLoadError {
    fn new(kind: FloorUnavailableKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

pub(crate) fn evaluate_signed_floor(
    attempt: &ActionAttempt,
    state_dir: &Path,
    protected: bool,
    daemon_err: &str,
    now: Timestamp,
) -> Option<DecisionReceipt> {
    if protected && state_dir != system_state_dir() {
        return Some(synthetic_deny_receipt(
            attempt,
            CODE_PROXY_DEGRADED,
            "protected profile prohibits custom floor state directory",
            now,
        ));
    }
    let verified = match load_verified_floor(state_dir, protected, now) {
        Ok(table) => table,
        Err(floor_err) => {
            tracing::warn!(
                error = %floor_err.detail,
                kind = ?floor_err.kind,
                protected,
                "signed floor fallback unavailable"
            );
            return Some(synthetic_deny_receipt(
                attempt,
                "proxy.fail-closed",
                &format!(
                    "daemon unreachable ({daemon_err}); signed floor unavailable: {}",
                    floor_err.kind.public_reason()
                ),
                now,
            ));
        }
    };
    let stale_tag = if matches!(verified.freshness, FloorTableFreshness::Stale { .. }) {
        "-stale"
    } else {
        ""
    };
    let fast_action = model_to_fast_action(attempt.action_class);
    let matched = strictest_floor_match(
        &verified.document.rules,
        fast_action,
        &attempt.agent_name,
        &[&attempt.target],
        EngineReach::Unavailable,
    );
    match matched {
        Some(rule) => Some(rule_to_receipt(attempt, rule, stale_tag, now)),
        None => Some(synthetic_deny_receipt(
            attempt,
            "floor.fail-closed",
            &format!("daemon unreachable ({daemon_err}); no signed floor rule matched"),
            now,
        )),
    }
}

fn load_verified_floor(
    state_dir: &Path,
    protected: bool,
    now: Timestamp,
) -> Result<grdr_wire::floor_bin::VerifiedFloorTable, FloorLoadError> {
    let dir_file = open_nofollow_dir_for_inspection(state_dir)
        .map_err(|e| FloorLoadError::new(FloorUnavailableKind::StateDirOpen, e.to_string()))?;
    verify_open_dir_trust(&dir_file, state_dir, protected)
        .map_err(|e| FloorLoadError::new(FloorUnavailableKind::StateDirTrust, e.to_string()))?;
    let floor_bytes =
        read_trusted_bounded_file(&state_dir.join("floor.bin"), MAX_FLOOR_BYTES, protected)
            .map_err(|e| FloorLoadError::new(FloorUnavailableKind::FloorRead, e))?;
    let pub_bytes =
        read_trusted_bounded_file(&state_dir.join("floor.pub"), MAX_FLOOR_PUB_BYTES, protected)
            .map_err(|e| FloorLoadError::new(FloorUnavailableKind::PubKeyRead, e))?;
    let pub_text = std::str::from_utf8(&pub_bytes).map_err(|_| {
        FloorLoadError::new(
            FloorUnavailableKind::PubKeyFormat,
            "floor.pub is not valid UTF-8",
        )
    })?;
    let (key_id, key_b64) = pub_text.trim().split_once(':').ok_or_else(|| {
        FloorLoadError::new(
            FloorUnavailableKind::PubKeyFormat,
            "floor.pub missing key_id:pubkey delimiter",
        )
    })?;
    verify_and_decode_floor_table(
        &floor_bytes,
        &[(key_id.trim(), key_b64.trim())],
        now.as_second(),
    )
    .map_err(|e| FloorLoadError::new(FloorUnavailableKind::FloorVerify, e.to_string()))
}

pub(crate) fn synthetic_deny_receipt(
    attempt: &ActionAttempt,
    rule_id: &str,
    reason: &str,
    now: Timestamp,
) -> DecisionReceipt {
    build_proxy_receipt(attempt, Verdict::Deny, Some(rule_id), reason, None, now)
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

fn rule_to_receipt(
    attempt: &ActionAttempt,
    rule: &FloorRuleRecord,
    stale_tag: &str,
    now: Timestamp,
) -> DecisionReceipt {
    let verdict = match rule.verdict {
        FastVerdict::Allow => Verdict::Allow,
        FastVerdict::StepUp => Verdict::StepUp,
        FastVerdict::Deny => Verdict::Deny,
    };
    let reason = format!(
        "daemon unreachable; verified floor{stale_tag} rule {}",
        rule.rule_id
    );
    build_proxy_receipt(attempt, verdict, Some(&rule.rule_id), &reason, None, now)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use grdr_crypto::SigningKeypair;
    use grdr_model::ControlPoint;
    use grdr_peer_os::fs_open::{
        check_no_ancestor_symlinks, create_private_dir_all, open_nofollow_dir,
        verify_open_dir_trust,
    };
    use grdr_wire::floor_bin::{FloorMatchKind, FloorTableDocument, encode_signed_floor_table};

    use super::*;

    fn sample_attempt() -> ActionAttempt {
        ActionAttempt {
            id: uuid::Uuid::now_v7().to_string(),
            session_id: "sess-floor".to_owned(),
            agent_name: "claude-code".to_owned(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Proxy,
            target: "curl https://blocked.example".to_owned(),
            timestamp: Timestamp::from_second(1_900_000_000).expect("ts"),
            ..Default::default()
        }
    }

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
    fn evaluate_signed_floor_surfaces_redacted_reason_without_leaking_paths() {
        let missing_dir = std::env::temp_dir().join(format!(
            "grdr-floor-missing-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let receipt = evaluate_signed_floor(
            &sample_attempt(),
            &missing_dir,
            false,
            "ipc timeout",
            Timestamp::from_second(1_900_000_000).expect("ts"),
        )
        .expect("must return fail-closed receipt with diagnostic reason");
        assert_eq!(receipt.verdict, Verdict::Deny);
        assert!(
            receipt
                .reason
                .contains("signed floor unavailable: state directory inaccessible"),
            "unexpected reason: {}",
            receipt.reason
        );
        let dir_text = missing_dir.to_string_lossy();
        assert!(
            !receipt.reason.contains(dir_text.as_ref()),
            "receipt reason must not leak filesystem path: {}",
            receipt.reason
        );
    }

    #[test]
    fn evaluate_signed_floor_decodes_valid_floor_table_when_readable() {
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("grdr-floor-ok-{}", uuid::Uuid::now_v7().simple()));
        grdr_peer_os::fs_open::create_private_dir_all(&dir).expect("create private dir");

        let signer = SigningKeypair::generate().expect("keypair");
        let now = Timestamp::from_second(1_900_000_000).expect("ts");
        let doc = FloorTableDocument {
            epoch: 1,
            expires_at_unix_s: now.as_second().saturating_add(3600),
            signer_key_id: signer.key_id().to_owned(),
            rules: vec![FloorRuleRecord {
                action_class: FastActionClass::Exec,
                verdict: FastVerdict::Deny,
                match_kind: FloorMatchKind::Contains,
                rule_id: "FLOOR-TEST-CURL".to_owned(),
                pattern: "blocked.example".to_owned(),
                agents: Vec::new(),
            }],
        };
        let bytes = encode_signed_floor_table(&doc, &signer).expect("encode floor");
        grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
            &dir.join("floor.bin"),
            &bytes,
        )
        .expect("write floor.bin");
        grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
            &dir.join("floor.pub"),
            format!("{}:{}\n", signer.key_id(), signer.public_key_b64()).as_bytes(),
        )
        .expect("write floor.pub");

        let receipt = evaluate_signed_floor(&sample_attempt(), &dir, false, "ipc down", now)
            .expect("evaluated receipt");
        assert_eq!(receipt.verdict, Verdict::Deny);
        assert_eq!(receipt.rule_id.as_deref(), Some("FLOOR-TEST-CURL"));

        let _ = fs::remove_dir_all(&dir);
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
            let receipt = evaluate_signed_floor(
                &attempt(class, target),
                &state.0,
                false,
                "daemon-down",
                Timestamp::UNIX_EPOCH,
            )
            .expect("a verified floor answers");
            assert_eq!(receipt.verdict, Verdict::Deny, "{target}");
            assert_eq!(receipt.rule_id.as_deref(), Some(rule_id), "{target}");
        }
        let unmatched = evaluate_signed_floor(
            &attempt(ActionClass::FileWrite, "src/main.rs"),
            &state.0,
            false,
            "daemon-down",
            Timestamp::UNIX_EPOCH,
        )
        .expect("a verified floor answers");
        assert_eq!(unmatched.rule_id.as_deref(), Some("floor.fail-closed"));
    }
}
