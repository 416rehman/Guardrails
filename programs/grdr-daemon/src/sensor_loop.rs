// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Live OS sensor instantiation (`SensorPort`), periodic polling, and dispatch
//! into the daemon evaluation pipeline (`DecideRequestFrame`).

use std::path::PathBuf;

use grdr_model::{ActionAttempt, ActionClass, ControlPoint};
use grdr_os_clock::{Clock, SystemClock};
use grdr_ports::SensorPort;
use grdr_wire::messages::{DecideRequestFrame, WireActionClass, WireControlPoint};

use crate::catalogue_guard::{build_linux_harness_catalogue, catalogue_specs};
use crate::dir_guard::default_principal;
use crate::state::DaemonState;

const MAX_SENSOR_BATCH: usize = 16;

#[cfg(target_os = "linux")]
type OsSensorInner = grdr_sensor_linux::LinuxSensor<NoopLinuxSource>;

#[cfg(target_os = "macos")]
struct MacOsSensorWrap {
    sensor: grdr_sensor_macos::MacOsSensor<grdr_sensor_macos::NoopMacOsEventSource>,
    fs_watch: grdr_sensor_macos::FseventsDirectoryWatch,
    device_id: String,
    device_name: String,
}

#[cfg(target_os = "windows")]
type OsSensorInner = grdr_sensor_windows::WindowsSensor<grdr_sensor_windows::LiveWindowsEtwSource>;

#[cfg(target_os = "linux")]
struct NoopLinuxSource;

pub(crate) struct PlatformSensor {
    #[cfg(target_os = "linux")]
    inner: OsSensorInner,
    #[cfg(target_os = "macos")]
    inner: MacOsSensorWrap,
    #[cfg(target_os = "windows")]
    inner: OsSensorInner,
    hook_seq: u64,
}

#[cfg(target_os = "linux")]
impl grdr_sensor_linux::LinuxEventSource for NoopLinuxSource {
    fn poll_raw_frames(
        &mut self,
        _max_frames: usize,
    ) -> Result<Vec<grdr_sensor_linux::ebpf_decoder::RawLinuxFrame>, grdr_sensor_linux::SensorError>
    {
        Ok(Vec::new())
    }
}

impl PlatformSensor {
    pub(crate) fn initialize(device_id: &str, device_name: &str) -> Self {
        #[cfg(target_os = "linux")]
        let inner = {
            let catalogue = build_linux_harness_catalogue();
            let proc_sensor = grdr_sensor_linux::LinuxProcSensor::new(
                PathBuf::from("/proc"),
                device_id,
                device_name,
            );
            grdr_sensor_linux::LinuxSensor::new(NoopLinuxSource, catalogue, Some(proc_sensor))
        };

        #[cfg(target_os = "macos")]
        let inner = {
            let roots = collect_catalogue_watch_roots();
            MacOsSensorWrap {
                sensor: grdr_sensor_macos::MacOsSensor::new(
                    grdr_sensor_macos::NoopMacOsEventSource,
                    device_id,
                    device_name,
                ),
                fs_watch: grdr_sensor_macos::FseventsDirectoryWatch::new(roots),
                device_id: device_id.to_owned(),
                device_name: device_name.to_owned(),
            }
        };

        #[cfg(target_os = "windows")]
        let inner = {
            let mut source = grdr_sensor_windows::LiveWindowsEtwSource::with_default_descriptor();
            if let Err(err) = source.start_session() {
                tracing::debug!(error = %err, "ETW live session running in fallback/W0 mode");
            }
            grdr_sensor_windows::WindowsSensor::new(source, device_id, device_name)
        };

        Self { inner, hook_seq: 1 }
    }

    pub(crate) fn poll_attempts(&mut self) -> Vec<ActionAttempt> {
        #[cfg(target_os = "linux")]
        {
            match self.inner.poll_events(MAX_SENSOR_BATCH) {
                Ok(attempts) => attempts,
                Err(err) => {
                    tracing::debug!(error = %err, "linux sensor poll failed");
                    Vec::new()
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            let mut out = match self.inner.sensor.poll_events(MAX_SENSOR_BATCH) {
                Ok(events) => events,
                Err(err) => {
                    tracing::debug!(error = %err, "macos sensor poll failed");
                    Vec::new()
                }
            };
            if let Ok(changed) = self.inner.fs_watch.poll_changed_paths() {
                let ts = crate::state::now_wall();
                for path in changed.into_iter().take(MAX_SENSOR_BATCH) {
                    out.push(ActionAttempt {
                        id: format!("sens-mac-{}", uuid::Uuid::now_v7()),
                        session_id: "sensor-fs".to_owned(),
                        device_id: self.inner.device_id.clone(),
                        device_name: self.inner.device_name.clone(),
                        agent_name: "macos-fsevents".to_owned(),
                        action_class: ActionClass::ConfigChange,
                        control_point: ControlPoint::Sensor,
                        target: path.display().to_string(),
                        summary: "Agent configuration directory modified".to_owned(),
                        timestamp: ts,
                        ..ActionAttempt::default()
                    });
                }
            }
            out
        }

        #[cfg(target_os = "windows")]
        {
            match self.inner.poll_events(MAX_SENSOR_BATCH) {
                Ok(attempts) => attempts,
                Err(err) => {
                    tracing::debug!(error = %err, "windows sensor poll failed");
                    Vec::new()
                }
            }
        }
    }
}

pub(crate) fn poll_and_dispatch_sensors(state: &DaemonState, sensor: &mut PlatformSensor) {
    let attempts = sensor.poll_attempts();
    if attempts.is_empty() {
        return;
    }
    let clock = SystemClock::new();
    let mono_ms = clock
        .boot_uptime()
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let principal = default_principal();

    for attempt in attempts {
        sensor.hook_seq = sensor.hook_seq.saturating_add(1);
        let req = DecideRequestFrame {
            request_id: if attempt.id.is_empty() {
                uuid::Uuid::now_v7().to_string()
            } else {
                attempt.id.clone()
            },
            hook_seq: sensor.hook_seq,
            agent: if attempt.agent_name.is_empty() {
                "os-sensor".to_owned()
            } else {
                attempt.agent_name.clone()
            },
            control_point: map_control_point_to_wire(attempt.control_point) as i32,
            action_class: map_action_class_to_wire(attempt.action_class) as i32,
            session_id: if attempt.session_id.is_empty() {
                "sensor".to_owned()
            } else {
                attempt.session_id.clone()
            },
            target: attempt.target.clone(),
            summary: attempt.summary.clone(),
            command_line: if matches!(
                attempt.action_class,
                ActionClass::Exec | ActionClass::Elevate
            ) {
                attempt.target.clone()
            } else {
                String::new()
            },
            cwd: String::new(),
            sha256: String::new(),
            emitted_mono_ms: mono_ms,
            tool_name: "Sensor".to_owned(),
            raw_payload: Vec::new(),
        };
        if let Err(err) = state.decide_request(&req, Some(&principal)) {
            tracing::debug!(error = %err, "sensor event decide dispatch failed");
        }
    }
}

#[cfg(target_os = "macos")]
fn collect_catalogue_watch_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return roots;
    };
    for spec in catalogue_specs() {
        for rel in &spec.state_dirs {
            let p = home.join(rel.trim());
            if p.is_dir() && !roots.contains(&p) {
                roots.push(p);
            }
        }
    }
    roots
}

#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
fn _touch_catalogue_helpers() {
    let _ = build_linux_harness_catalogue();
    let _ = catalogue_specs();
    let _ = PathBuf::new();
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
        ControlPoint::Connector => WireControlPoint::Hook,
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
