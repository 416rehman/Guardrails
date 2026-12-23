// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Attributes OS sensor events (`SensorEvent`) and Linux `fanotify` opens to their hook-registered
//! session and user principal (`#566`) before engine evaluation and receipt persistence.

use std::path::PathBuf;

use grdr_model::{ActionAttempt, ActionClass, ControlPoint};
use grdr_ports::{SensorEvent, SensorProcessMetadata};
use grdr_wire::messages::{DecideRequestFrame, WireActionClass, WireControlPoint};
use jiff::Timestamp;

use crate::sensor_response::{ProcessContainmentTarget, SensorContainmentTarget};
use crate::session_membership::MembershipMatch;
use crate::types::{CallerPrincipal, DaemonData};

const LINUX_CGROUP_ROOT: &str = "/sys/fs/cgroup";

#[derive(Debug, Clone)]
pub(crate) struct AttributedSensorEvent {
    pub(crate) req: DecideRequestFrame,
    pub(crate) principal: CallerPrincipal,
    pub(crate) containment: Option<SensorContainmentTarget>,
}

pub(crate) fn attribute_sensor_event(
    guard: &mut DaemonData,
    event: &SensorEvent,
    hook_seq: u64,
    emitted_mono_ms: u64,
    now: Timestamp,
) -> AttributedSensorEvent {
    let matched = guard
        .session_memberships
        .resolve_for_sensor(&event.meta, now.as_second());
    let principal = resolve_sensor_principal(&event.meta, matched.as_ref());
    let session_id = matched
        .as_ref()
        .map(|m| m.session_id.clone())
        .or_else(|| {
            let existing = event.attempt.session_id.trim();
            (!existing.is_empty()).then(|| existing.to_owned())
        })
        .unwrap_or_else(|| "sensor".to_owned());

    let req = build_sensor_decide_frame(
        &event.attempt,
        &event.meta,
        &session_id,
        hook_seq,
        emitted_mono_ms,
    );
    let containment = build_containment_target(matched.as_ref(), &event.meta);
    if let Some(m) = matched.as_ref() {
        let owner_to_claim = if principal.identified() {
            &principal
        } else {
            &m.owner
        };
        crate::session_owners::claim_session(guard, &m.session_id, owner_to_claim, now);
    }
    AttributedSensorEvent {
        req,
        principal,
        containment,
    }
}

pub(crate) fn resolve_sensor_principal(
    meta: &SensorProcessMetadata,
    matched: Option<&MembershipMatch>,
) -> CallerPrincipal {
    let from_event =
        CallerPrincipal::from_sensor_meta(meta.uid, meta.windows_sid.as_deref(), meta.contained);
    if from_event.identified() {
        return from_event;
    }
    if let Some(m) = matched
        && m.owner.identified()
    {
        return m.owner.clone();
    }
    CallerPrincipal::unidentified()
}

pub(crate) fn build_containment_target(
    matched: Option<&MembershipMatch>,
    meta: &SensorProcessMetadata,
) -> Option<SensorContainmentTarget> {
    let process = matched.and_then(|m| {
        if let (Some(job_name), Some(handle)) = (&m.win_job_name, &m.win_job_handle) {
            return Some(ProcessContainmentTarget::WindowsJob {
                session_id: m.session_id.clone(),
                job_name: job_name.clone(),
                handle: std::sync::Arc::clone(handle),
            });
        }
        if let Some(dir) = &m.cgroup_dir {
            return Some(ProcessContainmentTarget::LinuxCgroupV2 {
                cgroup_dir: dir.clone(),
                cgroup_root: PathBuf::from(LINUX_CGROUP_ROOT),
            });
        }
        if !m.es_members.is_empty() {
            return Some(ProcessContainmentTarget::MacOsEsTree {
                session_id: m.session_id.clone(),
                members: m.es_members.clone(),
            });
        }
        None
    });
    let executable_path = meta
        .executable_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(PathBuf::from);
    if process.is_none() && executable_path.is_none() {
        None
    } else {
        Some(SensorContainmentTarget {
            process,
            executable_path,
        })
    }
}

pub(crate) fn attribute_fanotify_pid(
    guard: &mut DaemonData,
    pid: u32,
    fallback_session_id: &str,
    req: &mut DecideRequestFrame,
    now: Timestamp,
) -> (CallerPrincipal, Option<SensorContainmentTarget>) {
    let meta = read_fanotify_process_metadata(pid);
    let matched = guard
        .session_memberships
        .resolve_for_sensor(&meta, now.as_second());
    if let Some(m) = &matched {
        req.session_id = m.session_id.clone();
    } else if req.session_id.trim().is_empty() {
        req.session_id = fallback_session_id.to_owned();
    }
    if req.cwd.is_empty()
        && let Some(cwd) = &meta.cwd
    {
        req.cwd = cwd.clone();
    }
    let principal = resolve_sensor_principal(&meta, matched.as_ref());
    let containment = build_containment_target(matched.as_ref(), &meta);
    (principal, containment)
}

fn read_fanotify_process_metadata(pid: u32) -> SensorProcessMetadata {
    if pid == 0 {
        return SensorProcessMetadata::default();
    }
    #[cfg(target_os = "linux")]
    {
        let proc_root = std::path::Path::new("/proc");
        let status_path = proc_root.join(pid.to_string()).join("status");
        let status = std::fs::read_to_string(status_path).unwrap_or_default();
        let (_, ppid, uid) = grdr_sensor_linux::parse_proc_status(&status);
        let cwd = std::fs::read_link(proc_root.join(pid.to_string()).join("cwd"))
            .ok()
            .map(|p| p.display().to_string());
        let exe = std::fs::read_link(proc_root.join(pid.to_string()).join("exe"))
            .ok()
            .map(|p| p.display().to_string());
        SensorProcessMetadata {
            pid: Some(pid),
            ppid: (ppid != 0).then_some(ppid),
            uid: Some(uid),
            executable_path: exe,
            cwd,
            ..SensorProcessMetadata::default()
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        SensorProcessMetadata {
            pid: Some(pid),
            ..SensorProcessMetadata::default()
        }
    }
}

pub(crate) fn build_sensor_decide_frame(
    attempt: &ActionAttempt,
    meta: &SensorProcessMetadata,
    session_id: &str,
    hook_seq: u64,
    emitted_mono_ms: u64,
) -> DecideRequestFrame {
    let agent = if attempt.agent_name.is_empty() {
        "os-sensor".to_owned()
    } else {
        attempt.agent_name.clone()
    };
    let is_command = matches!(
        attempt.action_class,
        ActionClass::Exec | ActionClass::Elevate
    );
    DecideRequestFrame {
        request_id: if attempt.id.is_empty() {
            uuid::Uuid::now_v7().to_string()
        } else {
            attempt.id.clone()
        },
        hook_seq,
        agent,
        control_point: map_control_point_to_wire(attempt.control_point) as i32,
        action_class: map_action_class_to_wire(attempt.action_class) as i32,
        session_id: if session_id.is_empty() {
            "sensor".to_owned()
        } else {
            session_id.to_owned()
        },
        target: attempt.target.clone(),
        summary: attempt.summary.clone(),
        command_line: if is_command {
            attempt.target.clone()
        } else {
            String::new()
        },
        cwd: meta.cwd.clone().unwrap_or_default(),
        sha256: meta.sha256.clone().unwrap_or_default(),
        emitted_mono_ms,
        tool_name: "Sensor".to_owned(),
        raw_payload: Vec::new(),
        ..Default::default()
    }
}

const fn map_control_point_to_wire(cp: ControlPoint) -> WireControlPoint {
    match cp {
        ControlPoint::Hook => WireControlPoint::Hook,
        ControlPoint::McpBroker => WireControlPoint::McpBroker,
        ControlPoint::Proxy => WireControlPoint::Proxy,
        ControlPoint::Sandbox => WireControlPoint::Sandbox,
        ControlPoint::Sensor => WireControlPoint::Sensor,
        ControlPoint::Browser => WireControlPoint::Browser,
        ControlPoint::Gateway => WireControlPoint::Gateway,
        ControlPoint::Connector => WireControlPoint::Connector,
    }
}

const fn map_action_class_to_wire(ac: ActionClass) -> WireActionClass {
    match ac {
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
