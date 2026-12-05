// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Pre-launch authorization gate using peer-verified local IPC (`grdr-daemon`)
//! or cryptographically verified signed `CompiledFloorTable` / `GRDRFLT1` floor fallback.

mod ipc;

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_core::analyze::content::redact_sensitive_text;
use grdr_model::log_safe::sanitize_log_fragment;
use grdr_model::{
    ActionAttempt, ActionClass, CompiledFloorTable, ControlPoint, DecisionReceipt,
    ProvenanceSource, TrustedKeyInfo, Verdict,
};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::WireVerdict;
use grdr_wire::peer_auth::Profile;

pub use self::ipc::decide_request_bytes;
use self::ipc::{authorize_over_peer_ipc, ensure_request_fits};
use crate::RunError;
use crate::floor_fallback::{
    default_state_dir, evaluate_in_memory_floor, evaluate_signed_floor_file,
};
use crate::planner::{ContainmentStrategy, LaunchRequestSpec};

const MAX_LOGGED_REASON_BYTES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateVerdict {
    Allow {
        source: GateDecisionSource,
    },
    Deny {
        source: GateDecisionSource,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDecisionSource {
    Daemon,
    SignedCompiledFloor { degraded: bool },
}

pub type GateFuture<'a> =
    Pin<Box<dyn Future<Output = Result<DecisionReceipt, RunError>> + Send + 'a>>;

pub trait LaunchGateClient: Send + Sync {
    fn authorize<'a>(&'a self, attempt: &'a ActionAttempt) -> GateFuture<'a>;

    fn authorize_request<'a>(
        &'a self,
        attempt: &'a ActionAttempt,
        _command_line: &'a str,
        _cwd: &'a str,
    ) -> GateFuture<'a> {
        self.authorize(attempt)
    }
}

#[derive(Debug, Clone)]
pub struct IpcGateClient {
    profile: Profile,
    socket_override: Option<String>,
    timeout: Duration,
}

impl IpcGateClient {
    pub fn new(profile: Profile, socket_override: Option<String>, timeout_ms: u64) -> Self {
        let bounded_ms = timeout_ms.clamp(50, 15_000);
        let clean_override = socket_override.filter(|s| !s.trim().is_empty());
        Self {
            profile,
            socket_override: clean_override,
            timeout: Duration::from_millis(bounded_ms),
        }
    }
}

impl LaunchGateClient for IpcGateClient {
    fn authorize<'a>(&'a self, attempt: &'a ActionAttempt) -> GateFuture<'a> {
        self.authorize_request(attempt, &attempt.target, "")
    }

    fn authorize_request<'a>(
        &'a self,
        attempt: &'a ActionAttempt,
        command_line: &'a str,
        cwd: &'a str,
    ) -> GateFuture<'a> {
        let profile = self.profile;
        let socket_override = self.socket_override.clone();
        let timeout = self.timeout;
        let attempt_owned = attempt.clone();
        let command_line_owned = command_line.to_string();
        let cwd_owned = cwd.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                authorize_over_peer_ipc(
                    &attempt_owned,
                    &command_line_owned,
                    &cwd_owned,
                    profile,
                    socket_override.as_deref(),
                    timeout,
                )
            })
            .await
            .map_err(|e| RunError::GateUnavailable(format!("ipc worker join error: {e}")))?
        })
    }
}

pub fn default_gate_timeout_ms() -> Result<u64, RunError> {
    Ok(embedded_limits()
        .map_err(|e| RunError::InvalidPlan(format!("embedded limits unavailable: {e}")))?
        .read_timeout_ms)
}

#[must_use]
pub fn launch_attempt(req: &LaunchRequestSpec, now: Timestamp) -> ActionAttempt {
    let action_class = match req.strategy {
        ContainmentStrategy::WrapTools => ActionClass::Exec,
        ContainmentStrategy::WrapAgent
        | ContainmentStrategy::Delegate
        | ContainmentStrategy::RequestOnly => ActionClass::AgentSpawn,
    };
    ActionAttempt {
        id: format!("att_{}", Uuid::now_v7().simple()),
        session_id: req.session_id.clone(),
        device_id: "dev-local".into(),
        device_name: "local-host".into(),
        agent_name: req.agent_name.clone(),
        action_class,
        control_point: ControlPoint::Sandbox,
        target: req.program.clone(),
        summary: format!(
            "grdr-run strategy={} workspace={}",
            req.strategy.as_str(),
            without_control_chars(&req.workspace_root),
        ),
        timestamp: now,
        provenance: ProvenanceSource::Mediated,
        ..Default::default()
    }
}

/// The full command line and working directory policy evaluates; nothing is trimmed or redacted.
/// A launch whose `Decide` request would exceed `endpoint.ipc.max_frame_bytes` is refused with
/// GRDR-RUN-0007 rather than cut short.
pub fn launch_command_and_cwd(
    req: &LaunchRequestSpec,
    attempt: &ActionAttempt,
) -> Result<(String, String), RunError> {
    let command_line = if req.args.is_empty() {
        req.program.clone()
    } else {
        format!("{} {}", req.program, req.args.join(" "))
    };
    let max_bytes = embedded_limits()
        .map_err(|e| RunError::InvalidPlan(format!("embedded limits unavailable: {e}")))?
        .max_frame_bytes;
    ensure_request_fits(attempt, &command_line, &req.workspace_root, max_bytes)?;
    Ok((command_line, req.workspace_root.clone()))
}

/// The summary is a description, so control characters in the workspace path never reach it.
fn without_control_chars(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).collect()
}

/// The reason a denied launch reports, redacted after evaluation so no secret reaches a log.
#[must_use]
pub fn log_safe_reason(reason: &str) -> String {
    sanitize_log_fragment(&redact_sensitive_text(reason), MAX_LOGGED_REASON_BYTES)
}

/// Floor rules match the target, so a wrapped tool is matched on its whole command line.
fn floor_attempt(attempt: &ActionAttempt, command_line: &str) -> ActionAttempt {
    let mut floor = attempt.clone();
    if floor.action_class == ActionClass::Exec {
        floor.target = command_line.to_owned();
    }
    floor
}

pub async fn authorize_launch<C: LaunchGateClient>(
    client: &C,
    req: &LaunchRequestSpec,
    floor: Option<(&CompiledFloorTable, &[TrustedKeyInfo])>,
    now: Timestamp,
) -> Result<GateVerdict, RunError> {
    authorize_launch_with_state_dir(client, req, floor, None, Profile::User, now).await
}

pub async fn authorize_launch_with_state_dir<C: LaunchGateClient>(
    client: &C,
    req: &LaunchRequestSpec,
    floor: Option<(&CompiledFloorTable, &[TrustedKeyInfo])>,
    state_dir_root: Option<&Path>,
    profile: Profile,
    now: Timestamp,
) -> Result<GateVerdict, RunError> {
    let attempt = launch_attempt(req, now);
    let (cmd_line, cwd) = launch_command_and_cwd(req, &attempt)?;
    let verdict = match client.authorize_request(&attempt, &cmd_line, &cwd).await {
        Ok(receipt) => match receipt.verdict {
            Verdict::Allow => Ok(GateVerdict::Allow {
                source: GateDecisionSource::Daemon,
            }),
            other => Ok(GateVerdict::Deny {
                source: GateDecisionSource::Daemon,
                reason: format!("verdict {other:?}: {}", receipt.reason),
            }),
        },
        Err(daemon_err @ RunError::GateUnavailable(_)) => evaluate_offline(
            &floor_attempt(&attempt, &cmd_line),
            floor,
            state_dir_root,
            profile,
            now,
            &daemon_err,
        ),
        Err(fatal_err) => Err(fatal_err),
    }?;
    Ok(match verdict {
        GateVerdict::Deny { source, reason } => GateVerdict::Deny {
            source,
            reason: log_safe_reason(&reason),
        },
        allow @ GateVerdict::Allow { .. } => allow,
    })
}

fn evaluate_offline(
    attempt: &ActionAttempt,
    floor: Option<(&CompiledFloorTable, &[TrustedKeyInfo])>,
    state_dir_root: Option<&Path>,
    profile: Profile,
    now: Timestamp,
    daemon_err: &RunError,
) -> Result<GateVerdict, RunError> {
    if let Some((table, trusted_keys)) = floor {
        return evaluate_in_memory_floor(table, trusted_keys, attempt, now);
    }
    let dir = default_state_dir(profile, state_dir_root)?;
    let outcome = evaluate_signed_floor_file(
        &dir,
        profile == Profile::Protected,
        attempt,
        now,
        &daemon_err.to_string(),
    )?;
    let source = GateDecisionSource::SignedCompiledFloor { degraded: true };
    if attempt.action_class == ActionClass::AgentSpawn {
        return Ok(GateVerdict::Deny {
            source,
            reason: "D-15: session container launch denied while grdr-daemon is offline".into(),
        });
    }
    if outcome.stale {
        return Ok(GateVerdict::Deny {
            source,
            reason: format!(
                "stale signed floor table rejected (rule `{}`): {}",
                outcome.rule_id, outcome.reason
            ),
        });
    }
    match outcome.verdict {
        WireVerdict::Allow => Ok(GateVerdict::Allow { source }),
        WireVerdict::Ask | WireVerdict::Block | WireVerdict::Unspecified => Ok(GateVerdict::Deny {
            source,
            reason: format!("rule `{}`: {}", outcome.rule_id, outcome.reason),
        }),
    }
}
