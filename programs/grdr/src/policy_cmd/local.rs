// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Policy contexts, daemon requests, and local replay history.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use grdr_core::policy::{
    ContextField, LoadedCedarPackDir, ReplayAttemptRecord, discover_policy_pack_dirs,
    load_draft_cedar_pack_from_dir,
};
use grdr_model::{ActionAttempt, DecisionReceipt, InstallProfile, Mode, PolicyPack};
use grdr_store_local::policy_revisions::{
    LocalPolicyRulesSnapshot, LocalPolicyStatusSnapshot, decode_policy_rules_json,
    decode_policy_status_json,
};
use grdr_wire::messages::{LocalCommandKind, LocalResponseFrame};
use grdr_wire::peer_auth::Profile;
use jiff::{SignedDuration, Timestamp};
use url::Url;

use crate::brand::{ipc_budget_ms, sanitize_endpoint_override};
use crate::check::active_default_profile;
use crate::cli_commands::CliModeArg;
use crate::cli_contract::{CliErrorDetail, emit_json_error};
use crate::cli_inspect::default_data_dir;
use crate::cli_ops::emit_cli_err;
use crate::cli_term::{ExitStatusCode, detect_install_profile};
use crate::enrol_state::load_enrolled_server;
use crate::enrol_tls::{OriginTrust, https_origin};
use crate::fs_safe::read_bounded_utf8;
use crate::status::{IpcCallError, query_local_command};

const MAX_HISTORY_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_WINDOW_DAYS: i64 = 365;
const MAX_WINDOW_SECS: i64 = MAX_WINDOW_DAYS * 86_400;
const RECEIPTS_IPC_LIMIT: usize = 512;
const RECEIPT_ABSENT_FIELDS: [ContextField; 8] = [
    ContextField::SessionLabels,
    ContextField::PathWorkspace,
    ContextField::CloudMeta,
    ContextField::LlmTenant,
    ContextField::McpServerPin,
    ContextField::McpToolPin,
    ContextField::McpArgs,
    ContextField::UserIdentity,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PolicyTargetContext {
    Local,
    Server { base_url: String },
}

#[derive(Debug)]
pub(crate) enum DaemonPolicyError {
    Unreachable(String),
    Refused { code: String, message: String },
    Failed(String),
}

impl PolicyTargetContext {
    pub(crate) fn label(&self) -> &str {
        match self {
            Self::Local => "local",
            Self::Server { base_url } => base_url.as_str(),
        }
    }
}

pub(crate) fn mode_from_cli(arg: CliModeArg) -> Mode {
    match arg {
        CliModeArg::Off => Mode::Off,
        CliModeArg::Watch => Mode::Watch,
        CliModeArg::Ask => Mode::Ask,
        CliModeArg::Block => Mode::Block,
    }
}

pub(crate) fn mode_str(mode: Mode) -> &'static str {
    match mode {
        Mode::Off => "off",
        Mode::Watch => "watch",
        Mode::Ask => "ask",
        Mode::Block => "block",
    }
}

pub(crate) fn resolve_policy_context(raw: Option<&str>) -> Result<PolicyTargetContext, String> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(PolicyTargetContext::Local);
    };
    if matches!(val, "local" | "user" | "device") {
        return Ok(PolicyTargetContext::Local);
    }
    let candidate = if matches!(val, "server" | "fleet") {
        resolve_enrolled_or_env_server_url()?
    } else {
        val.to_owned()
    };
    let validated = validate_policy_server_url(&candidate)?;
    Ok(PolicyTargetContext::Server {
        base_url: validated,
    })
}

fn resolve_enrolled_or_env_server_url() -> Result<String, String> {
    if let Ok(env_url) = std::env::var("GRDR_SERVER_URL") {
        let trimmed = env_url.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    load_enrolled_server(None).ok_or_else(|| {
        "server context requested but GRDR_SERVER_URL is not set and endpoint is not enrolled"
            .to_owned()
    })
}

pub(crate) fn validate_policy_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed =
        Url::parse(trimmed).map_err(|e| format!("invalid server context URL `{raw}`: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("server context URL must not embed credentials".to_owned());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("server context URL `{raw}` is missing a host"))?;
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match parsed.scheme() {
        "https" => {
            if !is_loopback {
                https_origin(trimmed, OriginTrust::PublicRoots).map_err(|e| e.to_string())?;
            }
            Ok(trimmed.to_owned())
        }
        "http" if is_loopback => Ok(trimmed.to_owned()),
        _ => Err(format!(
            "server context URL `{raw}` must use https:// (http:// is allowed only for loopback)"
        )),
    }
}

pub(crate) fn parse_window_duration(raw: &str) -> Result<(SignedDuration, u32), String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 {
        return Err(format!(
            "invalid --window `{raw}` (expected positive duration like 7d, 24h, 30m, 60s)"
        ));
    }
    let (num_part, unit) = trimmed.split_at(trimmed.len().saturating_sub(1));
    let amount: i64 = num_part.parse().map_err(|_| {
        format!("invalid --window `{raw}` (expected integer count followed by s, m, h, or d)")
    })?;
    if amount <= 0 {
        return Err(format!("--window `{raw}` must be strictly positive"));
    }
    let mult: i64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => {
            return Err(format!(
                "invalid --window unit `{unit}` in `{raw}` (use s, m, h, or d)"
            ));
        }
    };
    let secs = amount
        .checked_mul(mult)
        .ok_or_else(|| format!("--window `{raw}` overflows duration limit"))?;
    if secs > MAX_WINDOW_SECS {
        return Err(format!(
            "--window `{raw}` exceeds maximum allowed span of {MAX_WINDOW_DAYS}d"
        ));
    }
    let days = u32::try_from(secs.saturating_add(86_399).div_euclid(86_400))
        .unwrap_or(1)
        .max(1);
    Ok((SignedDuration::from_secs(secs), days))
}

pub(crate) fn send_local_policy_ipc(
    kind: LocalCommandKind,
    argument: &str,
    payload: Vec<u8>,
) -> Result<LocalResponseFrame, DaemonPolicyError> {
    let profile = active_default_profile();
    let env_override = std::env::var("GRDR_LOCAL_ENDPOINT").ok();
    let sanitized =
        sanitize_endpoint_override(env_override.as_deref()).map_err(DaemonPolicyError::Failed)?;
    if profile == Profile::Protected && sanitized.is_some() {
        return Err(DaemonPolicyError::Refused {
            code: "GRDR-CLI-0005".to_owned(),
            message: "Protected profile prohibits GRDR_LOCAL_ENDPOINT overrides.".to_owned(),
        });
    }
    let (_, timeout_ms) = ipc_budget_ms().map_err(DaemonPolicyError::Failed)?;
    match query_local_command(
        kind,
        argument,
        payload,
        profile,
        sanitized.as_deref(),
        timeout_ms,
    ) {
        Ok(resp) if resp.ok => Ok(resp),
        Ok(resp) => Err(DaemonPolicyError::Refused {
            code: resp.error_code,
            message: resp.message,
        }),
        Err(IpcCallError::Unreachable(err)) => Err(DaemonPolicyError::Unreachable(err)),
        Err(IpcCallError::Refused(err)) => Err(DaemonPolicyError::Refused {
            code: "GRDR-CLI-0005".to_owned(),
            message: err,
        }),
        Err(IpcCallError::InvalidUsage(err) | IpcCallError::FailClosed(err)) => {
            Err(DaemonPolicyError::Failed(err))
        }
    }
}

pub(crate) fn fetch_local_policy_status() -> Result<LocalPolicyStatusSnapshot, DaemonPolicyError> {
    let resp = send_local_policy_ipc(LocalCommandKind::PolicyStatus, "", Vec::new())?;
    decode_policy_status_json(&resp.payload)
        .map_err(|e| DaemonPolicyError::Failed(format!("invalid policy status payload: {e}")))
}

pub(crate) fn fetch_local_policy_rules() -> Result<LocalPolicyRulesSnapshot, DaemonPolicyError> {
    let resp = send_local_policy_ipc(LocalCommandKind::ListPolicyRules, "", Vec::new())?;
    decode_policy_rules_json(&resp.payload)
        .map_err(|e| DaemonPolicyError::Failed(format!("invalid policy rules payload: {e}")))
}

pub(crate) fn load_packs_from_draft_path(path: &Path) -> Result<Vec<LoadedCedarPackDir>, String> {
    if path.join("pack.toml").is_file() {
        let loaded = load_draft_cedar_pack_from_dir(path).map_err(|e| e.to_string())?;
        return Ok(vec![loaded]);
    }
    let dirs = discover_policy_pack_dirs(path).map_err(|e| e.to_string())?;
    if dirs.is_empty() {
        return Err(format!(
            "no policy pack (pack.toml) found under `{}`",
            path.display()
        ));
    }
    let mut out = Vec::with_capacity(dirs.len());
    for dir in dirs {
        out.push(load_draft_cedar_pack_from_dir(&dir).map_err(|e| e.to_string())?);
    }
    Ok(out)
}

pub(crate) fn load_local_replay_records(
    window: SignedDuration,
    history_override: Option<&Path>,
) -> Result<Vec<ReplayAttemptRecord>, String> {
    let now = Timestamp::now();
    let cutoff = now.checked_sub(window).unwrap_or(Timestamp::UNIX_EPOCH);
    let mut records = Vec::new();
    if let Some(history_path) = history_override {
        load_attempts_from_jsonl(history_path, &mut records)?;
    } else {
        let mut loaded_from_daemon = false;
        if let Ok(resp) = send_local_policy_ipc(LocalCommandKind::ListReceipts, "", Vec::new())
            && !resp.payload.is_empty()
            && let Ok(receipts) =
                grdr_store_local::daemon_codecs::decode_receipt_list_json(&resp.payload)
        {
            records.extend(
                receipts
                    .into_iter()
                    .take(RECEIPTS_IPC_LIMIT)
                    .map(record_from_receipt),
            );
            loaded_from_daemon = true;
        }
        if !loaded_from_daemon && detect_install_profile() != InstallProfile::Protected {
            let data_dir = default_data_dir();
            for candidate in [
                data_dir.join("receipts.wal.jsonl"),
                data_dir.join("snapshot-store").join("receipts.wal.jsonl"),
            ] {
                if candidate.is_file() {
                    let _ = load_attempts_from_jsonl(&candidate, &mut records);
                }
            }
            if records.is_empty() {
                let state_path = data_dir.join("state.json");
                if state_path.is_file()
                    && let Ok(raw) = read_bounded_utf8(&state_path, MAX_HISTORY_FILE_BYTES)
                    && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                    && let Some(arr) = val.get("receipts").and_then(|v| v.as_array())
                {
                    for item in arr {
                        if let Ok(r) = serde_json::from_value::<DecisionReceipt>(item.clone()) {
                            records.push(record_from_receipt(r));
                        }
                    }
                }
            }
        }
    }

    records.retain(|record| record.attempt.timestamp >= cutoff);
    records.sort_by_key(|record| record.attempt.timestamp);
    for (idx, record) in records.iter_mut().enumerate() {
        record.seq = u64::try_from(idx).unwrap_or(u64::MAX);
    }
    Ok(records)
}

fn load_attempts_from_jsonl(path: &Path, out: &mut Vec<ReplayAttemptRecord>) -> Result<(), String> {
    let raw = read_bounded_utf8(path, MAX_HISTORY_FILE_BYTES).map_err(|e| e.to_string())?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(attempt) = serde_json::from_str::<ActionAttempt>(trimmed) {
            out.push(ReplayAttemptRecord {
                seq: 0,
                attempt,
                absent_fields: BTreeSet::new(),
                pending_fields: BTreeSet::new(),
            });
        } else if let Ok(receipt) = serde_json::from_str::<DecisionReceipt>(trimmed) {
            out.push(record_from_receipt(receipt));
        }
    }
    Ok(())
}

fn record_from_receipt(receipt: DecisionReceipt) -> ReplayAttemptRecord {
    ReplayAttemptRecord {
        seq: 0,
        attempt: ActionAttempt {
            id: if receipt.attempt_id.is_empty() {
                receipt.receipt_id
            } else {
                receipt.attempt_id
            },
            session_id: receipt.session_id,
            device_name: receipt.device_id.clone(),
            device_id: receipt.device_id,
            agent_name: receipt.agent_name,
            action_class: receipt.action_class,
            control_point: receipt.control_point,
            target: receipt.target,
            timestamp: receipt.decided_at,
            ..Default::default()
        },
        absent_fields: RECEIPT_ABSENT_FIELDS.into_iter().collect(),
        pending_fields: BTreeSet::new(),
    }
}

pub(crate) fn daemon_err_to_exit(
    cmd: &str,
    err: DaemonPolicyError,
    context: &PolicyTargetContext,
    json: bool,
) -> ExitCode {
    match err {
        DaemonPolicyError::Unreachable(msg) => {
            if json {
                return emit_json_error(
                    cmd,
                    CliErrorDetail {
                        code: "GRDR-CLI-0005",
                        reason: "DAEMON_UNREACHABLE",
                        class: "UNAVAILABLE",
                        message: msg,
                        message_id: "DAEMON_UNREACHABLE",
                        fix: "Start grdr-daemon or verify local IPC connectivity.",
                    },
                    Some(context.label()),
                    ExitStatusCode::Unreachable,
                );
            }
            eprintln!("GRDR-CLI-0005: {msg}");
            ExitStatusCode::Unreachable.into_exit_code()
        }
        DaemonPolicyError::Refused { code, message } => {
            let exit = if code == "GRDR-DAEM-0004" || code == "GRDR-CLI-0005" {
                ExitStatusCode::Refused
            } else {
                ExitStatusCode::NegativeAnswer
            };
            emit_cli_err(
                cmd,
                CliErrorDetail {
                    code: "GRDR-CLI-0005",
                    reason: "DAEMON_REFUSED",
                    class: "REFUSED",
                    message,
                    message_id: "DAEMON_REFUSED",
                    fix: "Approve step-up confirmation or check rule lock state.",
                },
                exit,
                json,
            )
        }
        DaemonPolicyError::Failed(msg) => emit_cli_err(
            cmd,
            CliErrorDetail {
                code: "GRDR-CLI-0004",
                reason: "LOCAL_IPC_FAILED",
                class: "INTERNAL",
                message: msg,
                message_id: "LOCAL_IPC_FAILED",
                fix: "Inspect local daemon status with `grdr status`.",
            },
            ExitStatusCode::NegativeAnswer,
            json,
        ),
    }
}

pub(crate) fn find_rule_in_packs<'a>(
    packs: &'a [PolicyPack],
    rule_id: &str,
) -> Option<(&'a PolicyPack, &'a grdr_model::PolicyRule)> {
    for pack in packs {
        for rule in &pack.rules {
            if rule.id == rule_id {
                return Some((pack, rule));
            }
        }
    }
    None
}

pub(crate) fn collect_cedar_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    if path.is_file() {
        if path.extension().and_then(|e| e.to_str()) == Some("cedar") {
            return Ok(vec![path.to_path_buf()]);
        }
        return Err(format!("`{}` is not a .cedar file", path.display()));
    }
    if !path.is_dir() {
        return Err(format!("path `{}` does not exist", path.display()));
    }
    let mut files = Vec::new();
    let rules_sub = path.join("rules");
    if rules_sub.is_dir() {
        collect_cedar_in_dir(&rules_sub, &mut files)?;
    } else {
        for pack_dir in discover_policy_pack_dirs(path).map_err(|e| e.to_string())? {
            let rd = pack_dir.join("rules");
            if rd.is_dir() {
                collect_cedar_in_dir(&rd, &mut files)?;
            }
        }
        if files.is_empty() {
            collect_cedar_in_dir(path, &mut files)?;
        }
    }
    files.sort();
    Ok(files)
}

fn collect_cedar_in_dir(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("failed listing `{}`: {e}", dir.display()))?;
    for entry in entries {
        let ent = entry.map_err(|e| format!("failed reading dir entry: {e}"))?;
        let p = ent.path();
        let meta = std::fs::symlink_metadata(&p)
            .map_err(|e| format!("failed inspecting `{}`: {e}", p.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink `{}` in policy directory",
                p.display()
            ));
        }
        if meta.is_file() && p.extension().and_then(|e| e.to_str()) == Some("cedar") {
            out.push(p);
        }
    }
    Ok(())
}
