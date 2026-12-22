// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Signed binary floor fallback evaluator (`GRDRFLT1`) with non-symlink, size-bounded,
//! and profile-enforced ownership/DACL/mode validation (`docs/design/07`, `docs/design/11`).

use std::borrow::Cow;
use std::io::Read;
use std::path::Path;

use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, open_nofollow_dir, open_nofollow_file, verify_open_dir_trust,
    verify_open_file_trust,
};
use grdr_wire::floor_bin::{
    EngineReach, FloorTableFreshness, MAX_FLOOR_BYTES, strictest_floor_match,
    verify_and_decode_floor_table,
};
use grdr_wire::messages::{WireActionClass, WireVerdict, resolved_decision_target};

use crate::dialect::{POST_ACTION_POINT, ScannedHookInput};
use crate::offline_spool::system_state_dir;

pub(crate) const MAX_FLOOR_PUB_BYTES: usize = 512;

/// What a floor table is asked about: the agent, the control point and the resolved target.
pub(crate) struct FloorQuery<'a> {
    pub(crate) agent: &'a str,
    pub(crate) control_point: u32,
    pub(crate) action_class: FastActionClass,
    pub(crate) target: Cow<'a, str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookVerdictOutcome {
    pub verdict: WireVerdict,
    pub rule_id: String,
    pub reason: String,
    pub receipt_id: String,
    pub floor_fallback: bool,
    pub degraded_reason: String,
    pub retry_token: Option<String>,
    pub approval_request_id: Option<String>,
    pub required_grade: Option<String>,
    pub binding_code: Option<String>,
    pub modified_target: Option<String>,
    pub run_provider_ids: Vec<String>,
}

pub fn evaluate_signed_floor_fallback(
    input: &ScannedHookInput,
    state_dir: &Path,
    protected: bool,
    daemon_err: &str,
) -> HookVerdictOutcome {
    let query = FloorQuery {
        agent: input.dialect.as_agent_str(),
        control_point: input.control_point,
        action_class: input.action_class,
        target: resolve_floor_target(input),
    };
    evaluate_floor_query(&query, state_dir, protected, daemon_err)
}

pub(crate) fn evaluate_floor_query(
    input: &FloorQuery<'_>,
    state_dir: &Path,
    protected: bool,
    daemon_err: &str,
) -> HookVerdictOutcome {
    if protected && state_dir != system_state_dir() {
        return fail_closed_outcome(
            input.control_point,
            "protected profile prohibits custom floor state directory",
        );
    }
    let floor_path = state_dir.join("floor.bin");
    let pub_path = state_dir.join("floor.pub");
    if let Err(err) = validate_floor_dir_trust(state_dir, protected) {
        return fail_closed_outcome(
            input.control_point,
            &format!("daemon unreachable ({daemon_err}); unsafe floor directory: {err}"),
        );
    }

    let Ok(floor_bytes) = read_trusted_bounded_file(&floor_path, MAX_FLOOR_BYTES, protected) else {
        return fail_closed_outcome(
            input.control_point,
            &format!("daemon unreachable ({daemon_err}) and untrusted or unreadable floor table"),
        );
    };
    let Ok(pub_bytes) = read_trusted_bounded_file(&pub_path, MAX_FLOOR_PUB_BYTES, protected) else {
        return fail_closed_outcome(
            input.control_point,
            &format!("daemon unreachable ({daemon_err}) and untrusted or unreadable floor pubkey"),
        );
    };
    let Ok(pubkey_str) = std::str::from_utf8(&pub_bytes) else {
        return fail_closed_outcome(
            input.control_point,
            &format!("daemon unreachable ({daemon_err}); malformed floor pubkey"),
        );
    };

    let Ok(wall) = SystemClock::new().now_wall() else {
        return fail_closed_outcome(
            input.control_point,
            &format!("daemon unreachable ({daemon_err}); system clock unavailable"),
        );
    };
    let now_unix_s = wall.as_second();

    let pub_trimmed = pubkey_str.trim();
    let Some((key_id, key_b64)) = pub_trimmed.split_once(':') else {
        return fail_closed_outcome(
            input.control_point,
            &format!("daemon unreachable ({daemon_err}); floor pubkey must use `<key_id>:<b64>`"),
        );
    };
    let doc = match verify_and_decode_floor_table(
        &floor_bytes,
        &[(key_id.trim(), key_b64.trim())],
        now_unix_s,
    ) {
        Ok(d) => d,
        Err(err) => {
            return fail_closed_outcome(
                input.control_point,
                &format!("daemon unreachable ({daemon_err}); invalid floor table: {err}"),
            );
        }
    };

    let stale_tag = if matches!(doc.freshness, FloorTableFreshness::Stale { .. }) {
        "-stale"
    } else {
        ""
    };
    let matched = strictest_floor_match(
        &doc.document.rules,
        input.action_class,
        input.agent,
        &[input.target.as_ref()],
        EngineReach::Unavailable,
    );
    if let Some(rule) = matched {
        let prefix = crate::brand::HookBrandConfig::embedded()
            .ok()
            .map(|brand| brand.product_name.trim())
            .filter(|name| !name.is_empty())
            .map_or_else(String::new, |name| format!("{name} "));
        let wire_verdict = match rule.verdict {
            FastVerdict::Allow => WireVerdict::Allow,
            FastVerdict::StepUp => WireVerdict::Ask,
            FastVerdict::Deny => WireVerdict::Block,
        };
        // Doc 07: stateless floor fallback never mints a retry_token; daemon issues CSPRNG `rty_`.
        return HookVerdictOutcome {
            verdict: wire_verdict,
            rule_id: rule.rule_id.clone(),
            reason: format!(
                "{prefix}offline rule {} ({daemon_err}; run grdr doctor)",
                rule.rule_id
            ),
            receipt_id: String::new(),
            floor_fallback: true,
            degraded_reason: format!("daemon-unreachable-floor-hit{stale_tag}"),
            retry_token: None,
            approval_request_id: None,
            required_grade: None,
            binding_code: None,
            modified_target: None,
            run_provider_ids: Vec::new(),
        };
    }

    if input.control_point == POST_ACTION_POINT {
        HookVerdictOutcome {
            verdict: WireVerdict::Allow,
            rule_id: "FLOOR-POST-ALLOW".to_string(),
            reason: format!("post-action logged offline ({daemon_err})"),
            receipt_id: String::new(),
            floor_fallback: true,
            degraded_reason: format!("daemon-unreachable-offline{stale_tag}"),
            retry_token: None,
            approval_request_id: None,
            required_grade: None,
            binding_code: None,
            modified_target: None,
            run_provider_ids: Vec::new(),
        }
    } else {
        HookVerdictOutcome {
            verdict: WireVerdict::Allow,
            rule_id: "FLOOR-VERIFIED-ALLOW".to_string(),
            reason: format!("signed floor table active; no deny match ({daemon_err})"),
            receipt_id: String::new(),
            floor_fallback: true,
            degraded_reason: format!("daemon-unreachable-floor{stale_tag}"),
            retry_token: None,
            approval_request_id: None,
            required_grade: None,
            binding_code: None,
            modified_target: None,
            run_provider_ids: Vec::new(),
        }
    }
}

pub(crate) fn validate_floor_dir_trust(state_dir: &Path, protected: bool) -> Result<(), String> {
    let dir_file = open_nofollow_dir(state_dir).map_err(|e| e.to_string())?;
    verify_open_dir_trust(&dir_file, state_dir, protected).map_err(|e| e.to_string())
}

pub(crate) fn read_trusted_bounded_file(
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

pub(crate) fn fail_closed_outcome(control_point: u32, detail: &str) -> HookVerdictOutcome {
    if control_point == POST_ACTION_POINT {
        return HookVerdictOutcome {
            verdict: WireVerdict::Allow,
            rule_id: "HOOK-POST-AUDIT".to_string(),
            reason: detail.to_string(),
            receipt_id: String::new(),
            floor_fallback: true,
            degraded_reason: "daemon-unreachable".to_string(),
            retry_token: None,
            approval_request_id: None,
            required_grade: None,
            binding_code: None,
            modified_target: None,
            run_provider_ids: Vec::new(),
        };
    }
    HookVerdictOutcome {
        verdict: WireVerdict::Block,
        rule_id: "HOOK-FAIL-CLOSED".to_string(),
        reason: detail.to_string(),
        receipt_id: String::new(),
        floor_fallback: false,
        degraded_reason: "fail-closed".to_string(),
        retry_token: None,
        approval_request_id: None,
        required_grade: None,
        binding_code: None,
        modified_target: None,
        run_provider_ids: Vec::new(),
    }
}

fn resolve_floor_target(input: &ScannedHookInput) -> Cow<'_, str> {
    let Some(class) = WireActionClass::from_fast(input.action_class).to_model() else {
        return Cow::Borrowed(input.target.as_str());
    };
    resolved_decision_target(class, &input.target, &input.command_line, "", &input.cwd)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use grdr_crypto::SigningKeypair;
    use grdr_fastpath::{FastActionClass, FastVerdict};
    use grdr_peer_os::fs_open::{
        check_no_ancestor_symlinks, create_private_dir_all, open_nofollow_dir,
        verify_open_dir_trust,
    };
    use grdr_wire::floor_bin::{
        FloorMatchKind, FloorRuleRecord, FloorTableDocument, encode_signed_floor_table,
    };

    use super::*;
    use crate::dialect::{HookDialect, PRE_ACTION_POINT, scan_hook_json};

    static UNIT_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempStateDir(PathBuf);

    impl Drop for TempStateDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn private_test_base_dir() -> PathBuf {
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

    fn setup_signed_floor(tag: &str, rules: Vec<FloorRuleRecord>) -> TempStateDir {
        let n = UNIT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = private_test_base_dir()
            .join(format!(".grdr-hook-unit-{tag}-{}-{n}", std::process::id()));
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
        TempStateDir(dir)
    }

    fn floor_rule(
        action_class: FastActionClass,
        match_kind: FloorMatchKind,
        rule_id: &str,
        pattern: &str,
    ) -> FloorRuleRecord {
        FloorRuleRecord {
            action_class,
            verdict: FastVerdict::Deny,
            match_kind,
            rule_id: rule_id.to_owned(),
            pattern: pattern.to_owned(),
            agents: Vec::new(),
        }
    }

    #[test]
    fn relative_file_target_matches_floor_rule_when_resolved_against_matching_cwd() {
        let state = setup_signed_floor(
            "rel-match",
            vec![
                floor_rule(
                    FastActionClass::FileRead,
                    FloorMatchKind::Prefix,
                    "FLOOR-VAULT-READ",
                    "/srv/vault/",
                ),
                floor_rule(
                    FastActionClass::FileWrite,
                    FloorMatchKind::Prefix,
                    "FLOOR-WIN-ENV",
                    r"C:\Users\dev\.secrets\",
                ),
            ],
        );

        let posix_input = scan_hook_json(
            br#"{"session_id":"s-rel-1","tool_name":"Read","cwd":"/srv/app","tool_input":{"file_path":"../vault/secret.env"}}"#,
            "claude",
        )
        .expect("scan posix relative read");
        let posix_outcome =
            evaluate_signed_floor_fallback(&posix_input, &state.0, false, "daemon-down");
        assert_eq!(posix_outcome.verdict, WireVerdict::Block);
        assert_eq!(posix_outcome.rule_id, "FLOOR-VAULT-READ");
        assert!(posix_outcome.floor_fallback);

        let win_input = scan_hook_json(
            br#"{"session_id":"s-rel-2","tool_name":"Write","cwd":"C:\\Users\\dev\\repo","tool_input":{"file_path":"..\\.secrets\\api.key"}}"#,
            "claude",
        )
        .expect("scan windows relative write");
        let win_outcome =
            evaluate_signed_floor_fallback(&win_input, &state.0, false, "daemon-down");
        assert_eq!(win_outcome.verdict, WireVerdict::Block);
        assert_eq!(win_outcome.rule_id, "FLOOR-WIN-ENV");
        assert!(win_outcome.floor_fallback);
    }

    #[test]
    fn relative_file_target_does_not_false_match_with_non_matching_or_relative_cwd() {
        let state = setup_signed_floor(
            "rel-nomatch",
            vec![
                floor_rule(
                    FastActionClass::FileRead,
                    FloorMatchKind::Prefix,
                    "FLOOR-VAULT-READ",
                    "/srv/vault/",
                ),
                floor_rule(
                    FastActionClass::FileRead,
                    FloorMatchKind::Contains,
                    "FLOOR-VAULT-SEG",
                    "vault",
                ),
            ],
        );

        let other_cwd = scan_hook_json(
            br#"{"session_id":"s-nomatch-1","tool_name":"Read","cwd":"/other/app","tool_input":{"file_path":"../vault/secret.env"}}"#,
            "claude",
        )
        .expect("scan other cwd");
        let other_outcome =
            evaluate_signed_floor_fallback(&other_cwd, &state.0, false, "daemon-down");
        assert_eq!(other_outcome.verdict, WireVerdict::Block);
        assert_eq!(other_outcome.rule_id, "FLOOR-VAULT-SEG");

        let prefix_only = setup_signed_floor(
            "rel-prefix-only",
            vec![floor_rule(
                FastActionClass::FileRead,
                FloorMatchKind::Prefix,
                "FLOOR-VAULT-READ",
                "/srv/vault/",
            )],
        );
        let non_matching_cwd_outcome =
            evaluate_signed_floor_fallback(&other_cwd, &prefix_only.0, false, "daemon-down");
        assert_eq!(non_matching_cwd_outcome.verdict, WireVerdict::Allow);
        assert_eq!(non_matching_cwd_outcome.rule_id, "FLOOR-VERIFIED-ALLOW");

        let rel_cwd = scan_hook_json(
            br#"{"session_id":"s-nomatch-2","tool_name":"Read","cwd":"srv/app","tool_input":{"file_path":"../vault/secret.env"}}"#,
            "claude",
        )
        .expect("scan relative cwd");
        let rel_cwd_outcome =
            evaluate_signed_floor_fallback(&rel_cwd, &prefix_only.0, false, "daemon-down");
        assert_eq!(rel_cwd_outcome.verdict, WireVerdict::Allow);
        assert_eq!(rel_cwd_outcome.rule_id, "FLOOR-VERIFIED-ALLOW");

        let empty_cwd = scan_hook_json(
            br#"{"session_id":"s-nomatch-empty","tool_name":"Read","tool_input":{"file_path":"../vault/secret.env"}}"#,
            "claude",
        )
        .expect("scan empty cwd");
        let empty_cwd_outcome =
            evaluate_signed_floor_fallback(&empty_cwd, &prefix_only.0, false, "daemon-down");
        assert_eq!(empty_cwd_outcome.verdict, WireVerdict::Allow);
        assert_eq!(empty_cwd_outcome.rule_id, "FLOOR-VERIFIED-ALLOW");

        let canceled_traversal = scan_hook_json(
            br#"{"session_id":"s-nomatch-3","tool_name":"Read","cwd":"/srv/app","tool_input":{"file_path":"vault/../public.txt"}}"#,
            "claude",
        )
        .expect("scan canceled traversal");
        let canceled_outcome =
            evaluate_signed_floor_fallback(&canceled_traversal, &state.0, false, "daemon-down");
        assert_eq!(canceled_outcome.verdict, WireVerdict::Allow);
        assert_eq!(canceled_outcome.rule_id, "FLOOR-VERIFIED-ALLOW");
    }

    #[test]
    fn absolute_file_target_stays_unchanged_regardless_of_cwd() {
        let state = setup_signed_floor(
            "abs-target",
            vec![
                floor_rule(
                    FastActionClass::FileRead,
                    FloorMatchKind::Prefix,
                    "FLOOR-ETC-READ",
                    "/etc/",
                ),
                floor_rule(
                    FastActionClass::FileRead,
                    FloorMatchKind::Prefix,
                    "FLOOR-VAULT-READ",
                    "/srv/vault/",
                ),
            ],
        );

        let etc_with_vault_cwd = scan_hook_json(
            br#"{"session_id":"s-abs-1","tool_name":"Read","cwd":"/srv/vault","tool_input":{"file_path":"/etc/passwd"}}"#,
            "claude",
        )
        .expect("scan abs /etc/passwd");
        let etc_outcome =
            evaluate_signed_floor_fallback(&etc_with_vault_cwd, &state.0, false, "daemon-down");
        assert_eq!(etc_outcome.verdict, WireVerdict::Block);
        assert_eq!(etc_outcome.rule_id, "FLOOR-ETC-READ");

        let tmp_with_vault_cwd = scan_hook_json(
            br#"{"session_id":"s-abs-2","tool_name":"Read","cwd":"/srv/vault","tool_input":{"file_path":"/tmp/notes.txt"}}"#,
            "claude",
        )
        .expect("scan abs /tmp/notes.txt");
        let tmp_outcome =
            evaluate_signed_floor_fallback(&tmp_with_vault_cwd, &state.0, false, "daemon-down");
        assert_eq!(tmp_outcome.verdict, WireVerdict::Allow);
        assert_eq!(tmp_outcome.rule_id, "FLOOR-VERIFIED-ALLOW");
    }

    #[test]
    fn non_path_action_classes_do_not_resolve_against_cwd_and_exec_uses_command_line() {
        let state = setup_signed_floor(
            "non-path",
            vec![
                floor_rule(
                    FastActionClass::Exec,
                    FloorMatchKind::Prefix,
                    "FLOOR-EXEC-VAULT",
                    "/srv/vault/",
                ),
                floor_rule(
                    FastActionClass::Exec,
                    FloorMatchKind::Contains,
                    "FLOOR-EXEC-RM",
                    "rm -rf /",
                ),
                floor_rule(
                    FastActionClass::NetRequest,
                    FloorMatchKind::Prefix,
                    "FLOOR-NET-TEST",
                    "https://blocked.test/",
                ),
            ],
        );

        let exec_with_cwd = scan_hook_json(
            br#"{"session_id":"s-exec-1","tool_name":"Bash","cwd":"/srv/vault","tool_input":{"command":"../vault/run.sh"}}"#,
            "claude",
        )
        .expect("scan exec with cwd");
        let exec_cwd_outcome =
            evaluate_signed_floor_fallback(&exec_with_cwd, &state.0, false, "daemon-down");
        assert_eq!(exec_cwd_outcome.verdict, WireVerdict::Allow);
        assert_eq!(exec_cwd_outcome.rule_id, "FLOOR-VERIFIED-ALLOW");

        let exec_with_separate_cmdline = ScannedHookInput {
            dialect: HookDialect::from_cli_name("claude").expect("claude dialect"),
            session_id: "s-exec-2".to_owned(),
            event_name: "PreToolUse".to_owned(),
            tool_name: "Bash".to_owned(),
            target: "Bash".to_owned(),
            command_line: "rm -rf /etc".to_owned(),
            cwd: "/srv/vault".to_owned(),
            payload_sha256: String::new(),
            raw_payload: String::new(),
            search_rules: Vec::new(),
            search_hidden: false,
            action_class: FastActionClass::Exec,
            control_point: PRE_ACTION_POINT,
        };
        let cmdline_outcome = evaluate_signed_floor_fallback(
            &exec_with_separate_cmdline,
            &state.0,
            false,
            "daemon-down",
        );
        assert_eq!(cmdline_outcome.verdict, WireVerdict::Block);
        assert_eq!(cmdline_outcome.rule_id, "FLOOR-EXEC-RM");

        let net_with_cwd = scan_hook_json(
            br#"{"session_id":"s-net-1","tool_name":"WebFetch","cwd":"/srv/vault","tool_input":{"url":"https://blocked.test/secret"}}"#,
            "claude",
        )
        .expect("scan net with cwd");
        let net_outcome =
            evaluate_signed_floor_fallback(&net_with_cwd, &state.0, false, "daemon-down");
        assert_eq!(net_outcome.verdict, WireVerdict::Block);
        assert_eq!(net_outcome.rule_id, "FLOOR-NET-TEST");
    }

    #[test]
    fn floor_rows_match_windows_paths_dot_segments_split_and_quoted_flags() {
        let state = setup_signed_floor(
            "canonical",
            vec![
                floor_rule(
                    FastActionClass::FileWrite,
                    FloorMatchKind::Contains,
                    "FLOOR-CONTROL",
                    ".claude/settings.json",
                ),
                floor_rule(
                    FastActionClass::Exec,
                    FloorMatchKind::Contains,
                    "FLOOR-EXEC-RM",
                    "rm -rf /",
                ),
            ],
        );
        let exec = |command: &str| ScannedHookInput {
            dialect: HookDialect::from_cli_name("claude").expect("claude dialect"),
            session_id: "s-canonical".to_owned(),
            event_name: "PreToolUse".to_owned(),
            tool_name: "Bash".to_owned(),
            target: "Bash".to_owned(),
            command_line: command.to_owned(),
            cwd: "/work".to_owned(),
            payload_sha256: String::new(),
            raw_payload: String::new(),
            search_rules: Vec::new(),
            search_hidden: false,
            action_class: FastActionClass::Exec,
            control_point: PRE_ACTION_POINT,
        };
        for command in ["rm -r -f /", "rm '-r' \"-f\" /", "rm   -fr\t/"] {
            let outcome =
                evaluate_signed_floor_fallback(&exec(command), &state.0, false, "daemon-down");
            assert_eq!(outcome.verdict, WireVerdict::Block, "{command}");
            assert_eq!(outcome.rule_id, "FLOOR-EXEC-RM");
        }
        for payload in [
            br#"{"session_id":"s-c1","tool_name":"Write","cwd":"C:\\work","tool_input":{"file_path":"C:\\work\\.claude\\settings.json"}}"#.as_slice(),
            br#"{"session_id":"s-c2","tool_name":"Write","cwd":"/work","tool_input":{"file_path":"/work/app/../.claude/./settings.json"}}"#.as_slice(),
        ] {
            let input = scan_hook_json(payload, "claude").expect("scan write");
            let outcome = evaluate_signed_floor_fallback(&input, &state.0, false, "daemon-down");
            assert_eq!(outcome.verdict, WireVerdict::Block);
            assert_eq!(outcome.rule_id, "FLOOR-CONTROL");
        }
    }
}
