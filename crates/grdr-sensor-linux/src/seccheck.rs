// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The node consumer of the gVisor `seccheck` remote sink. Each `runsc` sandbox
//! connects once to `seccheck_listener` and streams points for its life; [`point_attempt`] turns
//! a point into an action of the node, with the pod attached as its workload. The sink is
//! asynchronous, so everything here observes and nothing decides.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use jiff::Timestamp;

use grdr_model::log_safe::sanitize_log_fragment;
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource, SpanKind, Workload};

use crate::cri::CriWorkloadIdentity;
use crate::seccheck_wire::{ContextData, Exit, SeccheckPoint};

const TARGET_MAX_CHARS: usize = 512;
const SUMMARY_MAX_CHARS: usize = 256;
const NAME_MAX_CHARS: usize = 64;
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
    pub cluster: String,
    pub node: String,
}

/// What one point says, before it is tied to a pod.
struct PointAction<'a> {
    context: &'a ContextData,
    class: ActionClass,
    target: String,
    what: &'static str,
    exit: Option<&'a Exit>,
}

/// Turns a point into an action of `node`. A point without context, with a container id that is
/// not a single path segment, or of a type that is not an action yields nothing. The pod comes
/// from `workloads` by container id; a container the CRI has not listed yet still carries its id.
pub fn point_attempt(
    point: &SeccheckPoint,
    workloads: &BTreeMap<String, CriWorkloadIdentity>,
    node: &SeccheckNode,
    container_id_max_bytes: usize,
) -> Option<ActionAttempt> {
    let action = point_action(point)?;
    let context = action.context;
    let container_id = valid_container_id(&context.container_id, container_id_max_bytes)?;
    let identity = workloads.get(container_id);
    let workload = identity.map_or_else(
        || Workload {
            cluster: node.cluster.clone(),
            node: node.node.clone(),
            container_id: container_id.to_string(),
            ..Workload::default()
        },
        |identity| identity.workload(&node.node),
    );
    let base_session = identity.map_or_else(
        || format!("gvisor-{}", short_id(container_id)),
        CriWorkloadIdentity::canonical_session_id,
    );
    // `kubectl exec` runs beside the workload's own processes; gVisor marks it so a person at a
    // shell is never folded into the agent's session.
    let session_id = if context.is_exec_session {
        format!("{base_session}:exec")
    } else {
        base_session
    };
    let agent_name = identity.map_or_else(
        || sanitize_log_fragment(&context.process_name, NAME_MAX_CHARS),
        |identity| identity.agent_name.clone(),
    );
    let outcome = match action.exit {
        Some(exit) if exit.result < 0 => format!(" failed errno={}", exit.errorno),
        _ => String::new(),
    };
    let summary = format!(
        "gVisor {} pid={}{outcome}",
        action.what, context.thread_group_id
    );
    Some(ActionAttempt {
        id: format!(
            "att-seccheck-{}-{}-{}",
            short_id(container_id),
            context.thread_id,
            context.time_ns
        ),
        session_id,
        device_id: node.device_id.clone(),
        device_name: node.device_name.clone(),
        agent_name,
        action_class: action.class,
        control_point: ControlPoint::Sensor,
        target: sanitize_log_fragment(&action.target, TARGET_MAX_CHARS),
        summary: sanitize_log_fragment(&summary, SUMMARY_MAX_CHARS),
        timestamp: Timestamp::from_nanosecond(i128::from(context.time_ns))
            .unwrap_or(Timestamp::UNIX_EPOCH),
        span_kind: SpanKind::OsEffect,
        provenance: ProvenanceSource::Observed,
        workload: Some(Box::new(workload)),
        ..ActionAttempt::default()
    })
}

fn point_action(point: &SeccheckPoint) -> Option<PointAction<'_>> {
    let action = match point {
        SeccheckPoint::ContainerStart(start) => PointAction {
            context: start.context_data.as_ref()?,
            class: ActionClass::Exec,
            target: start.args.join(" "),
            what: "container start",
            exit: None,
        },
        SeccheckPoint::SentryExec(exec) => PointAction {
            context: exec.context_data.as_ref()?,
            class: ActionClass::Exec,
            target: command_line(&exec.argv, &exec.binary_path),
            what: "exec",
            exit: None,
        },
        SeccheckPoint::Execve(exec) => PointAction {
            context: exec.context_data.as_ref()?,
            class: ActionClass::Exec,
            target: command_line(&exec.argv, &exec.pathname),
            what: "execve",
            exit: exec.exit.as_ref(),
        },
        SeccheckPoint::Open(open) => {
            let context = open.context_data.as_ref()?;
            PointAction {
                context,
                class: if writes(open.flags) {
                    ActionClass::FileWrite
                } else {
                    ActionClass::FileRead
                },
                target: absolute_path(&open.pathname, &open.fd_path, &context.cwd),
                what: "open",
                exit: open.exit.as_ref(),
            }
        }
        SeccheckPoint::Connect(connect) => PointAction {
            context: connect.context_data.as_ref()?,
            class: ActionClass::NetConnect,
            target: socket_address(&connect.address)?,
            what: "connect",
            exit: connect.exit.as_ref(),
        },
        SeccheckPoint::Skipped(_) => return None,
    };
    Some(action)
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

fn short_id(container_id: &str) -> String {
    container_id.chars().take(12).collect()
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
