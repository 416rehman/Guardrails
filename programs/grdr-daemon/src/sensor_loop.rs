// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Live OS sensor instantiation (`SensorPort`), periodic polling, and dispatch
//! into the daemon evaluation pipeline (`DecideRequestFrame`). Every coverage gap and
//! every failure is published as a [`SensorReport`] instead of being swallowed. The sensor runs
//! on its own thread: a batch of decisions can take seconds, and child supervision must still
//! send the heartbeats the engine and the updater exit without.

use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use grdr_model::{ActionAttempt, ActionClass, ControlPoint};
use grdr_os_clock::{Clock, SystemClock};
use grdr_ports::SensorPort;
use grdr_wire::messages::{DecideRequestFrame, WireActionClass, WireControlPoint};

use crate::sensor_health::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};
use crate::state::DaemonState;

const MAX_SENSOR_BATCH: usize = 16;
const SENSOR_POLL_PERIOD: Duration = Duration::from_secs(1);
const DISPATCH_SOURCE: &str = "sensor-dispatch";

#[cfg(target_os = "linux")]
type OsSensor = crate::node_sensor::LinuxOsSensor;
#[cfg(target_os = "macos")]
type OsSensor = grdr_sensor_macos::MacOsSensor<grdr_sensor_macos::MacOsTier1EventSource>;
#[cfg(target_os = "windows")]
type OsSensor = grdr_sensor_windows::WindowsSensor<grdr_sensor_windows::LiveWindowsEtwSource>;

pub(crate) struct OsSensorSetup {
    pub(crate) sensor: Option<OsSensor>,
    pub(crate) reports: Vec<SensorReport>,
    pub(crate) polled_source: &'static str,
}

/// The thread that polls the OS sensor and dispatches its events.
pub(crate) enum SensorThread {
    Running {
        stop: Sender<()>,
        thread: JoinHandle<()>,
    },
    FailedToStart(String),
}

pub(crate) struct PlatformSensor {
    sensor: Option<OsSensor>,
    baseline: Vec<SensorReport>,
    polled_source: &'static str,
    poll_fault: Option<SensorReason>,
    dispatch_fault: Option<SensorReason>,
    hook_seq: u64,
}

impl SensorThread {
    pub(crate) fn start(device_id: String, device_name: String, state: DaemonState) -> Self {
        Self::spawn(SENSOR_POLL_PERIOD, move || {
            let mut sensor = PlatformSensor::initialize(&device_id, &device_name, &state);
            move || poll_and_dispatch_sensors(&state, &mut sensor)
        })
    }

    /// Runs the poll that `make_poll` builds on a new thread, once every `period` until stopped.
    fn spawn<F, P>(period: Duration, make_poll: F) -> Self
    where
        F: FnOnce() -> P + Send + 'static,
        P: FnMut(),
    {
        let (stop, stopped) = mpsc::channel::<()>();
        let spawned = std::thread::Builder::new()
            .name("sensor".to_owned())
            .spawn(move || {
                let mut poll = make_poll();
                loop {
                    poll();
                    if !matches!(stopped.recv_timeout(period), Err(RecvTimeoutError::Timeout)) {
                        break;
                    }
                }
            });
        match spawned {
            Ok(thread) => Self::Running { stop, thread },
            Err(err) => Self::FailedToStart(err.to_string()),
        }
    }

    /// Why the sensor no longer runs, when it stopped without being asked to.
    pub(crate) fn failure(&self) -> Option<String> {
        match self {
            Self::FailedToStart(err) => Some(format!("start the sensor thread: {err}")),
            Self::Running { thread, .. } if thread.is_finished() => {
                Some("the sensor thread exited".to_owned())
            }
            Self::Running { .. } => None,
        }
    }

    /// Stops the sensor around `shutdown`: no new batch starts while it runs, and the batch in
    /// progress is waited for after it. Stop the engine in `shutdown`, so the rest of that batch is
    /// answered from the floor at once instead of waiting on the engine.
    pub(crate) fn stop_after<T>(self, shutdown: impl FnOnce() -> T) -> T {
        let thread = match self {
            // Dropping the sender wakes the thread, which then starts no new batch.
            Self::Running { stop, thread } => {
                drop(stop);
                Some(thread)
            }
            Self::FailedToStart(_) => None,
        };
        let result = shutdown();
        if let Some(thread) = thread
            && thread.join().is_err()
        {
            tracing::warn!("GRDR-DAEM-0002: the sensor thread panicked");
        }
        result
    }
}

impl PlatformSensor {
    fn initialize(device_id: &str, device_name: &str, state: &DaemonState) -> Self {
        let setup = os_sensor_setup(device_id, device_name, state);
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
        #[cfg(target_os = "linux")]
        reports.extend(self.sensor.iter().flat_map(OsSensor::runtime_reports));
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
fn os_sensor_setup(device_id: &str, device_name: &str, state: &DaemonState) -> OsSensorSetup {
    crate::node_sensor::linux_setup(device_id, device_name, state)
}

#[cfg(target_os = "macos")]
fn os_sensor_setup(device_id: &str, device_name: &str, _state: &DaemonState) -> OsSensorSetup {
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
fn os_sensor_setup(device_id: &str, device_name: &str, state: &DaemonState) -> OsSensorSetup {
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
    let mut source = match windows_etw_descriptor(state)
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

#[cfg(target_os = "windows")]
fn windows_etw_descriptor(
    state: &DaemonState,
) -> Result<grdr_sensor_windows::EtwSessionDescriptor, grdr_sensor_windows::WindowsSensorError> {
    let (data_dir, keys) = {
        let data = state.inner.lock().map_err(|_| {
            grdr_sensor_windows::WindowsSensorError::Etw(
                "cannot read Windows event-source settings".into(),
            )
        })?;
        (data.data_dir.clone(), data.operator_pinned_keys.clone())
    };
    windows_etw_descriptor_from(&data_dir, &keys)
}

#[cfg(any(target_os = "windows", test))]
fn windows_etw_descriptor_from(
    data_dir: &std::path::Path,
    keys: &[grdr_model::TrustedKeyInfo],
) -> Result<grdr_sensor_windows::EtwSessionDescriptor, grdr_sensor_windows::WindowsSensorError> {
    use std::io::ErrorKind;

    use grdr_sensor_windows::{EtwSessionDescriptor, WindowsSensorError};

    use crate::engine_snapshot::{read_verified_private_text, verify_private_dir_if_exists};

    let manifest = data_dir.join("etw-sources.json");
    let signature = data_dir.join("etw-sources.sig");
    let is_absent = |path: &std::path::Path| match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(true),
        Err(_) => Err(WindowsSensorError::Etw(
            "cannot inspect event-source files".into(),
        )),
    };
    if is_absent(&manifest)? && is_absent(&signature)? {
        return grdr_sensor_windows::default_etw_session_descriptor();
    }
    verify_private_dir_if_exists(data_dir).map_err(WindowsSensorError::Etw)?;
    let limits = grdr_wire::limits::embedded_limits()
        .map_err(|_| WindowsSensorError::Etw("cannot read event-source file limit".into()))?;
    let max_bytes = u64::try_from(limits.max_frame_bytes).unwrap_or(u64::MAX);
    let raw = read_verified_private_text(&manifest, max_bytes).map_err(WindowsSensorError::Etw)?;
    let sig = read_verified_private_text(&signature, max_bytes).map_err(WindowsSensorError::Etw)?;
    EtwSessionDescriptor::from_signed_manifest(&raw, &sig, keys)
}

fn poll_and_dispatch_sensors(state: &DaemonState, sensor: &mut PlatformSensor) {
    let attempts = sensor.poll_attempts();
    let mut first_dispatch_error = None;
    if !attempts.is_empty() {
        let mono_ms = SystemClock::new()
            .boot_uptime()
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        for attempt in attempts {
            sensor.hook_seq = sensor.hook_seq.saturating_add(1);
            let req = decide_frame(&attempt, sensor.hook_seq, mono_ms);
            if let Err(err) = state.decide_sensor_request(&req) {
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Instant;

    use super::*;

    const PERIOD: Duration = Duration::from_millis(20);

    fn wait_until(condition: impl Fn() -> bool) -> bool {
        let started = Instant::now();
        while !condition() {
            if started.elapsed() > Duration::from_secs(5) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }

    #[test]
    fn the_sensor_thread_polls_until_stopped_and_stops_promptly() {
        let polls = Arc::new(AtomicU32::new(0));
        let counted = Arc::clone(&polls);
        let sensor = SensorThread::spawn(Duration::from_secs(60), move || {
            move || {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        assert!(wait_until(|| polls.load(Ordering::SeqCst) == 1));
        assert_eq!(sensor.failure(), None);
        let started = Instant::now();
        sensor.stop_after(|| ());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "stop must not wait a poll period"
        );
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_stopped_sensor_thread_starts_no_new_batch() {
        let polls = Arc::new(AtomicU32::new(0));
        let counted = Arc::clone(&polls);
        let (release, released) = mpsc::sync_channel::<()>(0);
        let sensor = SensorThread::spawn(PERIOD, move || {
            move || {
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = released.recv_timeout(Duration::from_secs(5));
            }
        });
        assert!(wait_until(|| polls.load(Ordering::SeqCst) == 1));
        sensor.stop_after(|| release.send(()).expect("release the batch in progress"));
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_sensor_thread_that_exits_is_reported() {
        let sensor = SensorThread::spawn(PERIOD, || || panic!("sensor poll failed"));
        assert!(wait_until(|| sensor.failure().is_some()));
        assert_eq!(
            sensor.failure().as_deref(),
            Some("the sensor thread exited")
        );
        sensor.stop_after(|| ());
    }

    #[test]
    fn windows_etw_descriptor_defaults_when_absent_and_verifies_signed_override() {
        use grdr_crypto::SigningKeypair;
        use grdr_model::{KeyPurpose, TrustedKeyInfo};
        use grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir;

        let root = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-etw-desc-{}", uuid::Uuid::now_v7().simple()));
        let data_dir = root.join("data");
        crate::dir_guard::ensure_dir_secure(
            &data_dir,
            false,
            crate::dir_guard::DirTrust::UserOwned,
        )
        .expect("private data dir");

        let default = windows_etw_descriptor_from(&data_dir, &[]).expect("defaults when absent");
        assert_eq!(
            default,
            grdr_sensor_windows::default_etw_session_descriptor().expect("embedded default")
        );

        let raw_manifest = include_str!("../../../contracts/interface/brand/etw-sources.json");
        let mut parsed: serde_json::Value =
            serde_json::from_str(raw_manifest).expect("embedded etw manifest json");
        parsed["providers"]
            .as_array_mut()
            .expect("providers array")
            .push(serde_json::json!({
                "provider_name": "Daemon Test Source",
                "provider_guid": "0707fd2e-664e-4779-a3a3-82e443c1d90b",
                "decoder_id": "kernel_file",
                "grade": "observed_user",
                "agent_lineage_only": false,
                "carries_claimed_pid": true,
                "keywords": {
                    "TEST_KW": "0x400"
                }
            }));
        let custom_json = parsed.to_string();
        let signer = SigningKeypair::from_seed([77; 32]);
        let sig = signer.sign_bytes("grdr.collector.etw.v1", custom_json.as_bytes());
        let valid_key = TrustedKeyInfo::new(
            "ops-etw",
            signer.public_key_b64(),
            &[KeyPurpose::EtwSources],
        );
        let wrong_purpose_key = TrustedKeyInfo::new(
            "ops-policy",
            signer.public_key_b64(),
            &[KeyPurpose::PolicyBundle],
        );

        let manifest_path = data_dir.join("etw-sources.json");
        let sig_path = data_dir.join("etw-sources.sig");
        atomic_write_private_in_verified_dir(&manifest_path, custom_json.as_bytes())
            .expect("write manifest");
        assert!(
            windows_etw_descriptor_from(&data_dir, std::slice::from_ref(&valid_key)).is_err(),
            "manifest without signature must fail"
        );

        atomic_write_private_in_verified_dir(&sig_path, sig.as_bytes()).expect("write sig");
        assert!(
            windows_etw_descriptor_from(&data_dir, &[wrong_purpose_key]).is_err(),
            "key without etw-sources purpose must fail"
        );
        let loaded = windows_etw_descriptor_from(&data_dir, &[valid_key])
            .expect("valid signed override loads");
        assert_eq!(
            loaded.providers().len(),
            default.providers().len().saturating_add(1)
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
