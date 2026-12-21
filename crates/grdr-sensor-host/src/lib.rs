// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Host OS sensor composition outside the daemon runtime (`Observe` and `Mediate` modes).

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

pub mod config;
pub mod coverage;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_fronts;
#[cfg(target_os = "linux")]
mod linux_pods;
#[cfg(target_os = "linux")]
mod linux_seccheck;
#[cfg(target_os = "linux")]
mod linux_seccheck_stream;
#[cfg(target_os = "linux")]
mod linux_sync;
#[cfg(target_os = "linux")]
mod linux_workloads;
#[cfg(target_os = "windows")]
mod windows_wsl;

use grdr_model::ActionAttempt;
#[cfg(not(target_os = "linux"))]
use grdr_ports::SensorPort;

pub use config::{
    DEFAULT_CGROUP_ROOT, DEFAULT_PIN_ROOT, DEFAULT_PROC_ROOT, DnsFrontConfig, FindingsSink,
    KERNEL_OBJECT_KEY_ID, LinuxKernelConfig, LinuxNodeConfig, LinuxPodConfig, LinuxSensorConfig,
    NoopFindingsSink, OpenDecider, OpenDecisionRequest, SeccheckFrontConfig, SensorHostConfig,
    SensorHostLimits, SensorMode, WindowsEtwConfig, WindowsEtwOverride, WindowsSensorConfig,
    WindowsWslConfig, select_kernel_object_key,
};
pub use coverage::{
    SensorCoverage, SensorReason, SensorReasonCode, SensorReport, degraded_reason, unrecorded_gaps,
};

#[cfg(target_os = "macos")]
type OsSensor = grdr_sensor_macos::MacOsSensor<grdr_sensor_macos::MacOsTier1EventSource>;
#[cfg(target_os = "windows")]
type OsSensor = grdr_sensor_windows::WindowsSensor<grdr_sensor_windows::LiveWindowsEtwSource>;

#[cfg(target_os = "linux")]
type HostSensor = linux::LinuxOsSensor;
#[cfg(not(target_os = "linux"))]
type HostSensor = OsSensor;

#[cfg(not(target_os = "linux"))]
struct OsSensorSetup {
    sensor: Option<OsSensor>,
    reports: Vec<SensorReport>,
    polled_source: &'static str,
}

pub struct SensorHost {
    sensor: Option<HostSensor>,
    baseline: Vec<SensorReport>,
    polled_source: &'static str,
    poll_fault: Option<SensorReason>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    findings_sink: Box<dyn FindingsSink>,
    #[cfg(target_os = "windows")]
    wsl: windows_wsl::WslGuests,
}

impl SensorHost {
    #[must_use]
    pub fn start(config: SensorHostConfig) -> Self {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        let mut config = config;
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        let findings_sink =
            std::mem::replace(&mut config.findings_sink, Box::new(NoopFindingsSink));
        #[cfg(target_os = "linux")]
        let setup = linux::linux_setup(&config);
        #[cfg(not(target_os = "linux"))]
        let setup = os_sensor_setup(&config);
        #[cfg(target_os = "windows")]
        let wsl = windows_wsl::WslGuests::start(&config);
        Self {
            sensor: setup.sensor,
            baseline: setup.reports,
            polled_source: setup.polled_source,
            poll_fault: None,
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            findings_sink,
            #[cfg(target_os = "windows")]
            wsl,
        }
    }

    /// Events of the host sensor, and on Windows up to `max_events` more from WSL2 guests.
    pub fn poll(&mut self, max_events: usize) -> Vec<ActionAttempt> {
        #[cfg(target_os = "windows")]
        {
            let mut attempts = self.poll_os_sensor(max_events);
            attempts.extend(self.wsl.drain(max_events));
            attempts
        }
        #[cfg(not(target_os = "windows"))]
        self.poll_os_sensor(max_events)
    }

    fn poll_os_sensor(&mut self, max_events: usize) -> Vec<ActionAttempt> {
        let Some(sensor) = self.sensor.as_mut() else {
            return Vec::new();
        };
        #[cfg(target_os = "linux")]
        let polled = sensor.poll_with_sink(max_events, &mut *self.findings_sink);
        #[cfg(target_os = "macos")]
        let polled = sensor.poll_events(max_events);
        #[cfg(target_os = "windows")]
        let polled = {
            let result = sensor.poll_events(max_events);
            let findings = sensor.drain_tamper_findings();
            if !findings.is_empty() {
                self.findings_sink.record_findings(&findings);
            }
            result
        };
        match polled {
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

    #[must_use]
    pub fn reports(&self) -> Vec<SensorReport> {
        let reports: Vec<SensorReport> = self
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
        #[cfg(target_os = "linux")]
        let reports = {
            let mut reports = reports;
            reports.extend(
                self.sensor
                    .iter()
                    .flat_map(linux::LinuxOsSensor::runtime_reports),
            );
            reports
        };
        #[cfg(target_os = "windows")]
        let reports = {
            let mut reports = reports;
            reports.extend(self.wsl.reports());
            reports
        };
        reports
    }
}

#[cfg(target_os = "macos")]
fn os_sensor_setup(config: &SensorHostConfig) -> OsSensorSetup {
    OsSensorSetup {
        sensor: Some(grdr_sensor_macos::MacOsSensor::new(
            grdr_sensor_macos::MacOsTier1EventSource::live(),
            &config.device_id,
            &config.device_name,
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
fn os_sensor_setup(config: &SensorHostConfig) -> OsSensorSetup {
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
    let mut source = match config
        .windows
        .etw
        .resolve_descriptor()
        .and_then(grdr_sensor_windows::LiveWindowsEtwSource::new)
    {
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
    let sensor = match grdr_sensor_windows::WindowsSensor::new(
        source,
        &config.device_id,
        &config.device_name,
    ) {
        Ok(sensor) => sensor,
        Err(err) => return start_failed(err),
    };
    OsSensorSetup {
        sensor: Some(sensor),
        reports: vec![SensorReport::new("windows-etw", coverage)],
        polled_source: "windows-etw",
    }
}
