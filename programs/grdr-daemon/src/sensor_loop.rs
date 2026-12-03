// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Live OS sensor instantiation (`SensorPort`), periodic polling, and dispatch
//! into the daemon evaluation pipeline (`DecideRequestFrame`). Every coverage gap and
//! every failure is published as a [`SensorReport`] instead of being swallowed.

#[cfg(target_os = "linux")]
use std::path::PathBuf;

use grdr_model::{ActionAttempt, ActionClass, ControlPoint};
use grdr_os_clock::{Clock, SystemClock};
use grdr_ports::SensorPort;
#[cfg(target_os = "linux")]
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{DecideRequestFrame, WireActionClass, WireControlPoint};

#[cfg(target_os = "linux")]
use crate::catalogue_guard::build_linux_harness_catalogue;
use crate::dir_guard::default_principal;
use crate::sensor_health::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};
use crate::state::DaemonState;

const MAX_SENSOR_BATCH: usize = 16;
const DISPATCH_SOURCE: &str = "sensor-dispatch";

#[cfg(target_os = "linux")]
type OsSensor = grdr_sensor_linux::LinuxProcSensor;
#[cfg(target_os = "macos")]
type OsSensor = grdr_sensor_macos::MacOsSensor<grdr_sensor_macos::MacOsTier1EventSource>;
#[cfg(target_os = "windows")]
type OsSensor = grdr_sensor_windows::WindowsSensor<grdr_sensor_windows::LiveWindowsEtwSource>;

struct OsSensorSetup {
    sensor: Option<OsSensor>,
    reports: Vec<SensorReport>,
    polled_source: &'static str,
}

pub(crate) struct PlatformSensor {
    sensor: Option<OsSensor>,
    baseline: Vec<SensorReport>,
    polled_source: &'static str,
    poll_fault: Option<SensorReason>,
    dispatch_fault: Option<SensorReason>,
    hook_seq: u64,
}

impl PlatformSensor {
    pub(crate) fn initialize(device_id: &str, device_name: &str) -> Self {
        let setup = os_sensor_setup(device_id, device_name);
        Self {
            sensor: setup.sensor,
            baseline: setup.reports,
            polled_source: setup.polled_source,
            poll_fault: None,
            dispatch_fault: None,
            hook_seq: 1,
        }
    }

    /// Coverage as it stands now: the startup baseline, with the polled source and the decision
    /// dispatch marked unavailable while they are failing.
    pub(crate) fn reports(&self) -> Vec<SensorReport> {
        let mut reports: Vec<SensorReport> = self
            .baseline
            .iter()
            .map(
                |report| match (&self.poll_fault, report.source == self.polled_source) {
                    (Some(fault), true) => SensorReport::new(
                        &report.source,
                        SensorCoverage::Unavailable(fault.clone()),
                    ),
                    _ => report.clone(),
                },
            )
            .collect();
        if let Some(fault) = &self.dispatch_fault {
            reports.push(SensorReport::new(
                DISPATCH_SOURCE,
                SensorCoverage::Unavailable(fault.clone()),
            ));
        }
        reports
    }

    fn poll_attempts(&mut self) -> Vec<ActionAttempt> {
        let Some(sensor) = self.sensor.as_mut() else {
            return Vec::new();
        };
        match sensor.poll_events(MAX_SENSOR_BATCH) {
            Ok(attempts) => {
                self.poll_fault = None;
                attempts
            }
            Err(err) => {
                tracing::warn!(error = %err, sensor = self.polled_source, "sensor poll failed");
                self.poll_fault = Some(SensorReason::with_detail(
                    SensorReasonCode::PollFailed,
                    &err.to_string(),
                ));
                Vec::new()
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn os_sensor_setup(device_id: &str, device_name: &str) -> OsSensorSetup {
    let ebpf = SensorReport::new(
        "linux-ebpf",
        SensorCoverage::Unavailable(SensorReason::new(SensorReasonCode::RingBufferNotAttached)),
    );
    let (sensor, procfs) = match embedded_limits() {
        Ok(limits) => (
            Some(
                grdr_sensor_linux::LinuxProcSensor::new(
                    PathBuf::from("/proc"),
                    device_id,
                    device_name,
                    limits.catalogue_file_max_bytes,
                )
                .with_catalogue(build_linux_harness_catalogue()),
            ),
            SensorCoverage::Reduced(SensorReason::new(SensorReasonCode::ProcfsPollOnly)),
        ),
        Err(err) => (
            None,
            SensorCoverage::Unavailable(SensorReason::with_detail(
                SensorReasonCode::LimitsUnavailable,
                &err.to_string(),
            )),
        ),
    };
    OsSensorSetup {
        sensor,
        reports: vec![ebpf, SensorReport::new("linux-procfs", procfs)],
        polled_source: "linux-procfs",
    }
}

#[cfg(target_os = "macos")]
fn os_sensor_setup(device_id: &str, device_name: &str) -> OsSensorSetup {
    OsSensorSetup {
        sensor: Some(grdr_sensor_macos::MacOsSensor::new(
            grdr_sensor_macos::MacOsTier1EventSource::live(),
            device_id,
            device_name,
        )),
        reports: vec![SensorReport::new(
            "macos-tier1",
            SensorCoverage::Reduced(SensorReason::new(
                SensorReasonCode::EndpointSecurityNotAttached,
            )),
        )],
        polled_source: "macos-tier1",
    }
}

#[cfg(target_os = "windows")]
fn os_sensor_setup(device_id: &str, device_name: &str) -> OsSensorSetup {
    use grdr_sensor_windows::{EtwSessionState, WindowsSensorError};

    let start_failed = |err: WindowsSensorError| OsSensorSetup {
        sensor: None,
        reports: vec![SensorReport::new(
            "windows-etw",
            SensorCoverage::Unavailable(SensorReason::with_detail(
                SensorReasonCode::EtwStartFailed,
                &err.to_string(),
            )),
        )],
        polled_source: "windows-etw",
    };
    let mut source = match grdr_sensor_windows::LiveWindowsEtwSource::with_default_descriptor() {
        Ok(source) => source,
        Err(err) => return start_failed(err),
    };
    let coverage = match source.start_session() {
        Ok(status) if status.session_state == EtwSessionState::Running => {
            if status.failed_providers == 0 {
                SensorCoverage::Full
            } else {
                SensorCoverage::Reduced(SensorReason::with_detail(
                    SensorReasonCode::EtwProvidersFailed,
                    &status.failed_providers.to_string(),
                ))
            }
        }
        Ok(status) if status.session_state == EtwSessionState::DegradedUnprivilegedW0 => {
            SensorCoverage::Reduced(SensorReason::with_detail(
                SensorReasonCode::EtwSessionDegraded,
                &status.detail,
            ))
        }
        Ok(status) => SensorCoverage::Unavailable(SensorReason::with_detail(
            SensorReasonCode::EtwSessionNotRunning,
            &status.detail,
        )),
        Err(err) => SensorCoverage::Unavailable(SensorReason::with_detail(
            SensorReasonCode::EtwStartFailed,
            &err.to_string(),
        )),
    };
    let sensor = match grdr_sensor_windows::WindowsSensor::new(source, device_id, device_name) {
        Ok(sensor) => sensor,
        Err(err) => return start_failed(err),
    };
    OsSensorSetup {
        sensor: Some(sensor),
        reports: vec![SensorReport::new("windows-etw", coverage)],
        polled_source: "windows-etw",
    }
}

pub(crate) fn poll_and_dispatch_sensors(state: &DaemonState, sensor: &mut PlatformSensor) {
    let attempts = sensor.poll_attempts();
    let mut first_dispatch_error = None;
    if !attempts.is_empty() {
        let mono_ms = SystemClock::new()
            .boot_uptime()
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let principal = default_principal();
        for attempt in attempts {
            sensor.hook_seq = sensor.hook_seq.saturating_add(1);
            let req = decide_frame(&attempt, sensor.hook_seq, mono_ms);
            if let Err(err) = state.decide_request_with_origin(
                &req,
                Some(&principal),
                crate::types::DecisionOrigin::BuiltInSensor,
            ) {
                tracing::warn!(error = %err, "sensor event decide dispatch failed");
                first_dispatch_error.get_or_insert_with(|| {
                    SensorReason::with_detail(SensorReasonCode::DispatchFailed, &err)
                });
            }
        }
        sensor.dispatch_fault = first_dispatch_error;
    }
    state.publish_sensor_reports(sensor.reports());
}

fn decide_frame(
    attempt: &ActionAttempt,
    hook_seq: u64,
    emitted_mono_ms: u64,
) -> DecideRequestFrame {
    let or_default = |value: &str, default: &str| {
        if value.is_empty() {
            default.to_owned()
        } else {
            value.to_owned()
        }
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
        agent: or_default(&attempt.agent_name, "os-sensor"),
        control_point: map_control_point_to_wire(attempt.control_point) as i32,
        action_class: map_action_class_to_wire(attempt.action_class) as i32,
        session_id: or_default(&attempt.session_id, "sensor"),
        target: attempt.target.clone(),
        summary: attempt.summary.clone(),
        command_line: if is_command {
            attempt.target.clone()
        } else {
            String::new()
        },
        cwd: String::new(),
        sha256: String::new(),
        emitted_mono_ms,
        tool_name: "Sensor".to_owned(),
        raw_payload: Vec::new(),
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
