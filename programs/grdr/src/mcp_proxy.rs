// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

#[cfg(test)]
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use grdr_core::policy::{ReceiptDigestInput, compute_receipt_digest};
#[cfg(test)]
use grdr_llm_proto::{
    McpRequestKind, build_jsonrpc_denial, build_mcp_target, parse_mcp_jsonrpc_line,
};
#[cfg(test)]
use grdr_model::ControlPoint;
use grdr_model::{ActionAttempt, ActionClass, DecisionReceipt, Mode, Verdict};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_file_trust,
};
use grdr_wire::messages::{DecideVerdictFrame, EndpointServiceKind, WireActionClass, WireVerdict};
use grdr_wire::peer_auth::Profile;
use jiff::Timestamp;
use uuid::Uuid;

use crate::brand::{IpcCallError, resolve_endpoint_override};

const SAFE_PROXY_ENV_KEYS: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "XDG_RUNTIME_DIR",
    "LANG",
    "TERM",
    "RUST_LOG",
    "GRDR_DECIDE_ENDPOINT",
];

pub(crate) fn evaluate_via_daemon_or_offline(
    attempt: &ActionAttempt,
    profile: Profile,
    endpoint_override: Option<&str>,
) -> Result<(DecisionReceipt, &'static str), IpcCallError> {
    crate::check::evaluate_via_daemon_or_offline(attempt, profile, endpoint_override)
}

pub fn run_mcp_proxy(
    server_name: &str,
    agent: &str,
    session_id: &str,
    requested_profile: Option<Profile>,
    endpoint_override: Option<&str>,
    command: &[String],
) -> ExitCode {
    run_mcp_proxy_with_host_profile(
        server_name,
        agent,
        session_id,
        requested_profile,
        endpoint_override,
        command,
        crate::check::active_default_profile(),
    )
}

pub fn run_mcp_proxy_with_host_profile(
    server_name: &str,
    agent: &str,
    session_id: &str,
    requested_profile: Option<Profile>,
    endpoint_override: Option<&str>,
    command: &[String],
    host_default: Profile,
) -> ExitCode {
    let profile = match crate::check::resolve_requested_profile(requested_profile, host_default) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(4);
        }
    };
    if command.is_empty() {
        eprintln!("GRDR-CLI-0002: mcp-proxy requires a child MCP server command.");
        return ExitCode::FAILURE;
    }
    let sanitized =
        match resolve_endpoint_override(EndpointServiceKind::Decide, profile, endpoint_override) {
            Ok(val) => val,
            Err(err) => {
                let code = err.exit_status().into_exit_code();
                eprintln!("{}", err.into_message());
                return code;
            }
        };

    let Some(mcp_bin) = resolve_trusted_grdr_mcp_bin(profile == Profile::Protected) else {
        eprintln!("GRDR-CLI-0002: trusted `grdr-mcp` broker executable not found.");
        return ExitCode::FAILURE;
    };

    let args = build_grdr_mcp_args(
        server_name,
        agent,
        session_id,
        profile,
        sanitized.as_deref(),
        command,
    );
    let mut cmd = build_grdr_mcp_command(&mcp_bin, &args, profile, sanitized.as_deref());
    match cmd.status() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => status
            .code()
            .and_then(|c| u8::try_from(c).ok())
            .map_or(ExitCode::FAILURE, ExitCode::from),
        Err(err) => {
            eprintln!("GRDR-CLI-0002: failed starting `grdr-mcp` broker: {err}");
            ExitCode::FAILURE
        }
    }
}

fn build_grdr_mcp_args(
    server_name: &str,
    agent: &str,
    session_id: &str,
    profile: Profile,
    endpoint_override: Option<&str>,
    command: &[String],
) -> Vec<String> {
    let mut args = Vec::new();
    if profile == Profile::Protected {
        args.push("--protected".to_owned());
    } else if let Some(ep) = endpoint_override {
        args.push("--daemon-endpoint".to_owned());
        args.push(ep.to_owned());
    }
    args.push("--server-name".to_owned());
    args.push(server_name.to_owned());
    args.push("--agent-name".to_owned());
    args.push(agent.to_owned());
    args.push("--session-id".to_owned());
    args.push(session_id.to_owned());
    args.push("stdio".to_owned());
    args.push("--".to_owned());
    args.extend(command.iter().cloned());
    args
}

fn build_grdr_mcp_command(
    mcp_bin: &Path,
    args: &[String],
    profile: Profile,
    endpoint_override: Option<&str>,
) -> Command {
    let env_vars = SAFE_PROXY_ENV_KEYS
        .iter()
        .filter_map(|&key| std::env::var(key).ok().map(|val| (key, val)));
    build_grdr_mcp_command_from_env(mcp_bin, args, profile, endpoint_override, env_vars)
}

fn build_grdr_mcp_command_from_env<I>(
    mcp_bin: &Path,
    args: &[String],
    profile: Profile,
    endpoint_override: Option<&str>,
    env_vars: I,
) -> Command
where
    I: IntoIterator<Item = (&'static str, String)>,
{
    let mut cmd = Command::new(mcp_bin);
    cmd.env_clear();
    for (key, val) in env_vars {
        if !SAFE_PROXY_ENV_KEYS.contains(&key) {
            continue;
        }
        if key == "GRDR_DECIDE_ENDPOINT" && profile == Profile::Protected {
            continue;
        }
        if !val.trim().is_empty() {
            cmd.env(key, val);
        }
    }
    if profile != Profile::Protected
        && let Some(ep) = endpoint_override
    {
        cmd.env("GRDR_DECIDE_ENDPOINT", ep);
    }
    cmd.args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    cmd
}

fn resolve_trusted_grdr_mcp_bin(protected: bool) -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "grdr-mcp.exe"
    } else {
        "grdr-mcp"
    };
    let exe = std::env::current_exe().ok()?;
    let parent = crate::version_install::canonical_exe_bin_dir(&exe)?;
    let sibling = parent.join(bin_name);
    if sibling.is_file() && check_binary_trust(&sibling, protected) {
        return Some(sibling);
    }
    None
}

fn check_binary_trust(path: &Path, protected: bool) -> bool {
    if !path.is_absolute() || check_no_ancestor_symlinks(path).is_err() {
        return false;
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            continue;
        }
        let Ok(dir) = open_nofollow_dir(anc) else {
            return false;
        };
        if verify_open_dir_trust(&dir, anc, protected).is_err() {
            return false;
        }
    }
    let Ok(file) = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600) else {
        return false;
    };
    verify_open_file_trust(&file, protected).is_ok()
}

pub(crate) fn verdict_to_receipt(
    attempt: &ActionAttempt,
    frame: DecideVerdictFrame,
    now: Timestamp,
) -> DecisionReceipt {
    let verdict = match WireVerdict::try_from(frame.verdict).unwrap_or(WireVerdict::Block) {
        WireVerdict::Allow => Verdict::Allow,
        WireVerdict::Ask => Verdict::StepUp,
        WireVerdict::Block | WireVerdict::Unspecified => Verdict::Deny,
    };
    let rule = if frame.rule_id.is_empty() {
        "daemon.policy"
    } else {
        &frame.rule_id
    };
    let reason = if frame.reason.is_empty() {
        "daemon verdict"
    } else {
        &frame.reason
    };
    let next_step = match verdict {
        Verdict::Allow => "",
        Verdict::StepUp => "Step-up approval required",
        _ => "Blocked by daemon policy",
    };
    let receipt_id = if frame.receipt_id.is_empty() {
        format!("rcp_{}", Uuid::now_v7().simple())
    } else {
        frame.receipt_id
    };
    let digest = compute_receipt_digest(&ReceiptDigestInput {
        attempt_id: &attempt.id,
        session_id: &attempt.session_id,
        agent_name: &attempt.agent_name,
        action_class: attempt.action_class,
        target: &attempt.target,
        verdict,
        rule_id: Some(rule),
        decided_at: now,
    });
    DecisionReceipt {
        receipt_id,
        attempt_id: attempt.id.clone(),
        session_id: attempt.session_id.clone(),
        device_id: attempt.device_id.clone(),
        agent_name: attempt.agent_name.clone(),
        action_class: attempt.action_class,
        control_point: attempt.control_point,
        target: attempt.target.clone(),
        verdict,
        would_be: None,
        rule_id: Some(rule.to_owned()),
        pack_id: Some("grdr-daemon".to_owned()),
        mode_applied: Some(Mode::Block),
        grant_id: None,
        reason: reason.to_owned(),
        next_step: next_step.to_owned(),
        response_action: None,
        receipt_digest: digest,
        decided_at: now,
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    }
}

pub(crate) fn model_to_wire_action(class: ActionClass) -> WireActionClass {
    match class {
        ActionClass::Exec => WireActionClass::Exec,
        ActionClass::FileRead => WireActionClass::FileRead,
        ActionClass::FileWrite => WireActionClass::FileWrite,
        ActionClass::FileDelete => WireActionClass::FileDelete,
        ActionClass::NetConnect => WireActionClass::NetConnect,
        ActionClass::NetRequest => WireActionClass::NetRequest,
        ActionClass::LlmRequest => WireActionClass::LlmRequest,
        ActionClass::McpConnect => WireActionClass::McpConnect,
        ActionClass::McpCall => WireActionClass::McpCall,
        ActionClass::CredUse => WireActionClass::CredUse,
        ActionClass::AgentSpawn => WireActionClass::AgentSpawn,
        ActionClass::ConfigChange => WireActionClass::ConfigChange,
        ActionClass::Elevate => WireActionClass::Elevate,
        ActionClass::UiAct => WireActionClass::UiAct,
        ActionClass::DataFlow => WireActionClass::DataFlow,
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn proxy_mcp_stream<R, W, SIn, SOut, E>(
    mut client_in: R,
    mut client_out: W,
    mut server_in: SIn,
    mut server_out: SOut,
    server_name: &str,
    agent: &str,
    session_id: &str,
    mut evaluator: E,
) -> Result<(), String>
where
    R: BufRead,
    W: Write,
    SIn: Write,
    SOut: BufRead,
    E: FnMut(&ActionAttempt) -> DecisionReceipt,
{
    let mut line = String::new();
    loop {
        line.clear();
        let read = client_in
            .read_line(&mut line)
            .map_err(|e| format!("client read error: {e}"))?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed = parse_mcp_jsonrpc_line(trimmed).map_err(|e| e.to_string())?;
        let expects_reply = parsed.id.is_some();

        if let McpRequestKind::ToolsCall {
            tool_name,
            target_hint,
            ..
        } = &parsed.kind
        {
            let target = build_mcp_target(server_name, tool_name);
            let summary = match target_hint {
                Some(hint) => format!("MCP {tool_name} ({hint})"),
                None => format!("MCP {tool_name}"),
            };
            let attempt = ActionAttempt {
                id: format!("att_{}", Uuid::now_v7().simple()),
                session_id: session_id.into(),
                device_id: "dev-local".into(),
                device_name: "local".into(),
                agent_name: agent.into(),
                action_class: ActionClass::McpCall,
                control_point: ControlPoint::McpBroker,
                target,
                summary,
                timestamp: Timestamp::now(),
                ..Default::default()
            };
            let receipt = evaluator(&attempt);
            if matches!(
                receipt.verdict,
                Verdict::Deny | Verdict::StepUp | Verdict::Defer
            ) {
                let err_line =
                    build_jsonrpc_denial(parsed.id, &receipt).map_err(|e| e.to_string())?;
                writeln!(client_out, "{err_line}")
                    .map_err(|e| format!("client write error: {e}"))?;
                client_out
                    .flush()
                    .map_err(|e| format!("client flush error: {e}"))?;
                continue;
            }
        }

        writeln!(server_in, "{trimmed}").map_err(|e| format!("server write error: {e}"))?;
        server_in
            .flush()
            .map_err(|e| format!("server flush error: {e}"))?;

        if expects_reply {
            let mut reply = String::new();
            let reply_len = server_out
                .read_line(&mut reply)
                .map_err(|e| format!("server read error: {e}"))?;
            if reply_len == 0 {
                return Err("MCP server closed stdout before replying".into());
            }
            let reply_trimmed = reply.trim();
            writeln!(client_out, "{reply_trimmed}")
                .map_err(|e| format!("client write error: {e}"))?;
            client_out
                .flush()
                .map_err(|e| format!("client flush error: {e}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    use grdr_core::policy;
    use grdr_llm_proto::JSONRPC_ERR_DENIED;
    use grdr_model::{ApprovalGrade, KillSwitchState, Mode, PolicyPack, PolicyRule, RuleMatch};
    use serde_json::Value;

    #[test]
    fn mcp_proxy_delegation_validates_protected_overrides_http_and_args() {
        assert_eq!(
            run_mcp_proxy(
                "srv",
                "claude",
                "s1",
                Some(Profile::User),
                Some("http://127.0.0.1:8788"),
                &["echo".into()]
            ),
            ExitCode::from(2)
        );
        assert_eq!(
            run_mcp_proxy(
                "srv",
                "claude",
                "s1",
                Some(Profile::Protected),
                Some("pipe-x"),
                &["echo".into()]
            ),
            ExitCode::from(4)
        );
        assert_eq!(
            run_mcp_proxy_with_host_profile(
                "srv",
                "claude",
                "s1",
                Some(Profile::User),
                None,
                &["echo".into()],
                Profile::Protected,
            ),
            ExitCode::from(4)
        );
        assert_eq!(
            run_mcp_proxy_with_host_profile(
                "srv",
                "claude",
                "s1",
                None,
                Some("pipe-x"),
                &["echo".into()],
                Profile::Protected,
            ),
            ExitCode::from(4)
        );
        let args = build_grdr_mcp_args(
            "github",
            "claude-code",
            "sess-1",
            Profile::Protected,
            None,
            &["npx-srv".into(), "--flag".into()],
        );
        assert_eq!(
            args,
            vec![
                "--protected",
                "--server-name",
                "github",
                "--agent-name",
                "claude-code",
                "--session-id",
                "sess-1",
                "stdio",
                "--",
                "npx-srv",
                "--flag",
            ]
        );
    }

    #[test]
    fn mcp_proxy_blocks_denied_tools_call_and_relays_allowed_requests() {
        let client_requests = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_repo\",\"arguments\":{\"repo\":\"org/core\"}}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"get_issue\",\"arguments\":{\"id\":5}}}\n",
        );

        let mock_server_replies = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-03-26\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n",
        );

        let pack = PolicyPack {
            id: "pack-mcp-test".into(),
            name: "MCP Test".into(),
            description: "Block delete_repo".into(),
            version: "1.0.0".into(),
            channel: "test".into(),
            rules: vec![PolicyRule {
                id: "mcp.block-delete".into(),
                title: "Block MCP delete".into(),
                description: "Block destructive MCP calls".into(),
                mode: Mode::Block,
                min_grade: ApprovalGrade::G2,
                enabled: true,
                locked: true,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::McpCall],
                    target_prefixes: vec![],
                    target_contains: vec!["delete_repo".into()],
                    agents: vec![],
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "Destructive MCP tool call blocked.".into(),
                cedar: None,
            }],
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        };

        let mut client_out = Vec::new();
        let mut server_in = Vec::new();
        proxy_mcp_stream(
            Cursor::new(client_requests.as_bytes()),
            &mut client_out,
            &mut server_in,
            Cursor::new(mock_server_replies.as_bytes()),
            "github",
            "claude-code",
            "sess-mcp-1",
            |attempt| {
                policy::evaluate(
                    attempt,
                    std::slice::from_ref(&pack),
                    &[],
                    &KillSwitchState::Inactive,
                    attempt.timestamp,
                )
            },
        )
        .unwrap();

        let forwarded_to_server = String::from_utf8(server_in).unwrap();
        assert!(forwarded_to_server.contains("\"initialize\""));
        assert!(forwarded_to_server.contains("\"get_issue\""));
        assert!(!forwarded_to_server.contains("\"delete_repo\""));

        let client_lines: Vec<Value> = String::from_utf8(client_out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(client_lines.len(), 3);
        assert_eq!(client_lines[0]["id"], 1);
        assert_eq!(client_lines[1]["id"], 2);
        assert_eq!(client_lines[1]["error"]["code"], JSONRPC_ERR_DENIED);
        assert_eq!(client_lines[2]["id"], 3);
        assert!(client_lines[2]["result"].is_object());
        assert!(!check_binary_trust(Path::new("relative-mcp"), false));
    }

    #[test]
    fn mcp_proxy_forwards_decide_endpoint_only_outside_protected_profile() {
        assert!(SAFE_PROXY_ENV_KEYS.contains(&"GRDR_DECIDE_ENDPOINT"));
        let env_pairs = vec![
            ("PATH", "/usr/bin".to_owned()),
            (
                "GRDR_DECIDE_ENDPOINT",
                "/var/run/user-decide.sock".to_owned(),
            ),
        ];
        let args = build_grdr_mcp_args(
            "github",
            "claude-code",
            "sess-1",
            Profile::User,
            Some("/var/run/user-decide.sock"),
            &["npx-srv".into()],
        );
        let user_cmd = build_grdr_mcp_command_from_env(
            Path::new("grdr-mcp"),
            &args,
            Profile::User,
            Some("/var/run/cli-override.sock"),
            env_pairs.clone(),
        );
        let envs: Vec<(String, Option<String>)> = user_cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&(
            "GRDR_DECIDE_ENDPOINT".to_owned(),
            Some("/var/run/cli-override.sock".to_owned())
        )));

        let protected_cmd = build_grdr_mcp_command_from_env(
            Path::new("grdr-mcp"),
            &args,
            Profile::Protected,
            None,
            env_pairs,
        );
        assert!(
            !protected_cmd
                .get_envs()
                .any(|(k, _)| k == "GRDR_DECIDE_ENDPOINT")
        );
    }
}
