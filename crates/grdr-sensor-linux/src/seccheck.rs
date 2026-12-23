// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The node consumer of the gVisor `seccheck` remote sink. Each `runsc` sandbox
//! connects once to `seccheck_listener` and streams points for its life. [`read_point`] turns a
//! point into a [`SandboxAction`] with its text already bounded and sanitised, or says why it
//! carries no action; [`point_attempt`] then makes it an action of the node, with the pod the
//! container runtime lists as its workload. The sink is asynchronous, so everything here
//! observes and nothing decides. Nothing the sandbox names about itself (its process name, its
//! clock) identifies the action: the agent comes from the pod, and a sandbox clock outside the
//! ingest skew window is replaced by the receive time.

#![deny(clippy::arithmetic_side_effects)]

use std::time::Duration;

use jiff::Timestamp;

use grdr_model::log_safe::sanitize_log_fragment;
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource, SpanKind};

use crate::cri::CriWorkloadIdentity;
use crate::seccheck_wire::{ContextData, Exit, SeccheckPoint};

/// Bytes kept of a sandbox-supplied target and summary, before the `...` that marks a cut.
const TARGET_MAX_BYTES: usize = 512;
const SUMMARY_MAX_BYTES: usize = 256;
const O_ACCMODE: u32 = 0o3;
const O_CREAT: u32 = 0o100;
const O_TRUNC: u32 = 0o1000;
const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// The node the sandboxes run on: the device of every action, and the `node` of every workload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccheckNode {
    pub device_id: String,
    pub device_name: String,
    /// The uid of the cluster's `kube-system` namespace; empty when the operator gave none.
    pub cluster_uid: String,
    pub node: String,
}

/// What one point says, owned and bounded, before it is tied to a pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxAction {
    pub container_id: String,
    pub class: ActionClass,
    /// A short name of the point type, part of the attempt id: `exec`, `open`, `connect`.
    pub kind: &'static str,
    pub target: String,
    pub what: &'static str,
    pub thread_group_id: i32,
    pub is_exec_session: bool,
    pub time_ns: i64,
    pub failed_errno: Option<i64>,
}

/// Why a point carries no action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointRead {
    /// A point type this consumer does not read; the pod-init config should not send it.
    Ignored,
    /// A point that should carry an action but cannot be tied to a container or a target: no
    /// context, a container id that is not one path segment, no thread, or an address family
    /// that is not a network action. Counted as loss.
    Unattributed,
}

/// Where a point sits in its stream: the connection's random nonce and the point's sequence
/// number on it. Together with the point type they make the attempt id unique, whatever the
/// sandbox puts in its context.
#[derive(Debug, Clone, Copy)]
pub struct PointStamp<'a> {
    pub stream: &'a str,
    pub sequence: u64,
    pub received: Timestamp,
    /// How far the sandbox clock may be from the receive time: `server.ingest.max_skew_seconds`.
    pub max_skew: Duration,
}

/// Reads the action out of a point.
pub fn read_point(
    point: &SeccheckPoint,
    container_id_max_bytes: usize,
) -> Result<SandboxAction, PointRead> {
    let (context, class, kind, target, what, exit) = match point {
        SeccheckPoint::ContainerStart(start) => (
            start.context_data.as_ref(),
            ActionClass::Exec,
            "start",
            Some(start.args.join(" ")),
            "container start",
            None,
        ),
        SeccheckPoint::SentryExec(exec) => (
            exec.context_data.as_ref(),
            ActionClass::Exec,
            "exec",
            Some(command_line(&exec.argv, &exec.binary_path)),
            "exec",
            None,
        ),
        SeccheckPoint::Execve(exec) => (
            exec.context_data.as_ref(),
            ActionClass::Exec,
            "execve",
            Some(command_line(&exec.argv, &exec.pathname)),
            "execve",
            exec.exit.as_ref(),
        ),
        SeccheckPoint::Open(open) => (
            open.context_data.as_ref(),
            if writes(open.flags) {
                ActionClass::FileWrite
            } else {
                ActionClass::FileRead
            },
            "open",
            open.context_data
                .as_ref()
                .map(|context| absolute_path(&open.pathname, &open.fd_path, &context.cwd)),
            "open",
            open.exit.as_ref(),
        ),
        SeccheckPoint::Connect(connect) => (
            connect.context_data.as_ref(),
            ActionClass::NetConnect,
            "connect",
            socket_address(&connect.address),
            "connect",
            connect.exit.as_ref(),
        ),
        SeccheckPoint::Skipped(_) => return Err(PointRead::Ignored),
    };
    let context: &ContextData = context.ok_or(PointRead::Unattributed)?;
    let target = target.ok_or(PointRead::Unattributed)?;
    if context.thread_id == 0 {
        return Err(PointRead::Unattributed);
    }
    let container_id = valid_container_id(&context.container_id, container_id_max_bytes)
        .ok_or(PointRead::Unattributed)?;
    Ok(SandboxAction {
        container_id: container_id.to_string(),
        class,
        kind,
        target: sanitize_log_fragment(&target, TARGET_MAX_BYTES),
        what,
        thread_group_id: context.thread_group_id,
        is_exec_session: context.is_exec_session,
        time_ns: context.time_ns,
        failed_errno: exit.and_then(failed_errno),
    })
}

/// Makes `action` an action of `node`, done by the agent of the pod `identity` names.
pub fn point_attempt(
    action: &SandboxAction,
    identity: &CriWorkloadIdentity,
    node: &SeccheckNode,
    stamp: &PointStamp<'_>,
) -> ActionAttempt {
    let base_session = identity.canonical_session_id();
    // `kubectl exec` runs beside the workload's own processes; gVisor marks it so a person at a
    // shell is never folded into the agent's session.
    let session_id = if action.is_exec_session {
        format!("{base_session}:exec")
    } else {
        base_session
    };
    let (timestamp, clock) = point_time(action.time_ns, stamp);
    let outcome = action
        .failed_errno
        .map(|errno| format!(" failed errno={errno}"))
        .unwrap_or_default();
    let summary = format!(
        "gVisor {} pid={}{outcome}{clock}",
        action.what, action.thread_group_id
    );
    ActionAttempt {
        id: format!(
            "att-seccheck-{}-{}-{}",
            stamp.stream, stamp.sequence, action.kind
        ),
        session_id,
        device_id: node.device_id.clone(),
        device_name: node.device_name.clone(),
        agent_name: identity.agent_name.clone(),
        action_class: action.class,
        control_point: ControlPoint::Sensor,
        target: action.target.clone(),
        summary: sanitize_log_fragment(&summary, SUMMARY_MAX_BYTES),
        timestamp,
        span_kind: SpanKind::OsEffect,
        provenance: ProvenanceSource::Observed,
        workload: Some(Box::new(identity.workload(&node.node, &node.cluster_uid))),
        ..ActionAttempt::default()
    }
}

/// The sandbox's clock when it is within `max_skew` of the receive time, else the receive time
/// with the sandbox's value kept in the summary as evidence.
fn point_time(time_ns: i64, stamp: &PointStamp<'_>) -> (Timestamp, String) {
    let sandbox = (time_ns > 0)
        .then(|| Timestamp::from_nanosecond(i128::from(time_ns)).ok())
        .flatten();
    let within = sandbox.filter(|at| {
        let skew = at.duration_since(stamp.received).unsigned_abs();
        skew <= stamp.max_skew
    });
    match within {
        Some(at) => (at, String::new()),
        None => (stamp.received, format!(" sandbox_time_ns={time_ns}")),
    }
}

fn failed_errno(exit: &Exit) -> Option<i64> {
    (exit.result < 0).then_some(exit.errorno)
}

fn valid_container_id(raw: &str, max_bytes: usize) -> Option<&str> {
    let id = raw.trim();
    let valid = !id.is_empty()
        && id.len() <= max_bytes
        && !id
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | ':' | '\\'));
    valid.then_some(id)
}

fn command_line(argv: &[String], path: &str) -> String {
    if argv.is_empty() {
        path.to_string()
    } else {
        argv.join(" ")
    }
}

fn writes(flags: u32) -> bool {
    flags & O_ACCMODE != 0 || flags & (O_CREAT | O_TRUNC) != 0
}

/// `openat` names a path relative to its directory fd, or to the working directory when the fd
/// is `AT_FDCWD`, which gVisor reports with an empty `fd_path`.
fn absolute_path(pathname: &str, fd_path: &str, cwd: &str) -> String {
    if pathname.starts_with('/') {
        return pathname.to_string();
    }
    let base = if fd_path.is_empty() { cwd } else { fd_path };
    format!("{}/{pathname}", base.trim_end_matches('/'))
}

/// Renders a raw `sockaddr`: IPv4 and IPv6 as `address:port`, a UNIX socket as `unix:path`.
/// Other families are not network actions.
fn socket_address(raw: &[u8]) -> Option<String> {
    let family = u16::from_le_bytes(raw.get(0..2)?.try_into().ok()?);
    let port = || {
        raw.get(2..4)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u16::from_be_bytes)
    };
    match family {
        AF_INET => {
            let ip: [u8; 4] = raw.get(4..8)?.try_into().ok()?;
            Some(std::net::SocketAddr::from((ip, port()?)).to_string())
        }
        AF_INET6 => {
            let ip: [u8; 16] = raw.get(8..24)?.try_into().ok()?;
            Some(std::net::SocketAddr::from((ip, port()?)).to_string())
        }
        AF_UNIX => {
            let path = raw.get(2..)?;
            let end = path.iter().position(|b| *b == 0).unwrap_or(path.len());
            let name = String::from_utf8_lossy(path.get(..end)?);
            Some(format!("unix:{name}"))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "seccheck_tests.rs"]
mod tests;
