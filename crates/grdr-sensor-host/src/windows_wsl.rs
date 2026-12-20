// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Hosts the WSL2 guests of this machine: the events their Linux sensors send join the sensor
//! poll, and every guest is a coverage source keyed by VM and session that reads as a gap until
//! its heartbeat arrives and its sensors report healthy.

use grdr_model::ActionAttempt;
use grdr_model::log_safe::sanitize_log_fragment;
use grdr_sensor_windows::{
    DeviceStamp, WslGuestCoverage, WslGuestGap, WslGuestHealth, WslGuestHost, WslHostStart,
};

use crate::config::{SensorHostConfig, WindowsWslConfig};
use crate::coverage::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};

const HOST_SOURCE: &str = "wsl-guest-host";
const GUEST_SOURCE_PREFIX: &str = "wsl-guest:";
const VM_LABEL_MAX_BYTES: usize = 40;
const GUEST_LABEL_MAX_BYTES: usize = 64;
const DETAIL_MAX_BYTES: usize = 128;

/// Whether this host serves WSL2 guests, as a state rather than flags.
pub(crate) enum WslGuests {
    NotServing,
    Serving(WslGuestHost),
    StartFailed(SensorReason),
}

impl WslGuests {
    pub(crate) fn start(config: &SensorHostConfig) -> Self {
        if config.windows.wsl == WindowsWslConfig::Off {
            return Self::NotServing;
        }
        let device = DeviceStamp {
            device_id: config.device_id.clone(),
            device_name: config.device_name.clone(),
        };
        match WslGuestHost::start(device) {
            Ok(WslHostStart::Running(host)) => Self::Serving(host),
            Ok(WslHostStart::NoGuestsPossible) => Self::NotServing,
            Err(err) => Self::StartFailed(SensorReason::with_detail(
                SensorReasonCode::WslHostStartFailed,
                &err.to_string(),
            )),
        }
    }

    pub(crate) fn drain(&self, max_events: usize) -> Vec<ActionAttempt> {
        match self {
            Self::Serving(host) => host.drain_events(max_events),
            Self::NotServing | Self::StartFailed(_) => Vec::new(),
        }
    }

    pub(crate) fn reports(&self) -> Vec<SensorReport> {
        match self {
            Self::NotServing => Vec::new(),
            Self::StartFailed(reason) => vec![SensorReport::new(
                HOST_SOURCE,
                SensorCoverage::Unavailable(reason.clone()),
            )],
            Self::Serving(host) => {
                let mut reports: Vec<SensorReport> =
                    host.coverage().iter().map(guest_report).collect();
                let (refused, last_reason) = host.refusals();
                if refused > 0 {
                    let detail = last_reason
                        .as_deref()
                        .map_or_else(String::new, |r| sanitize_log_fragment(r, DETAIL_MAX_BYTES));
                    reports.push(SensorReport::new(
                        HOST_SOURCE,
                        SensorCoverage::Reduced(SensorReason::with_detail(
                            SensorReasonCode::WslGuestRefused,
                            &format!("{refused} refused: {detail}"),
                        )),
                    ));
                }
                reports
            }
        }
    }
}

fn guest_report(guest: &WslGuestCoverage) -> SensorReport {
    let vm = guest.vm_id.as_deref().map_or_else(
        || "pending".to_owned(),
        |id| sanitize_log_fragment(id, VM_LABEL_MAX_BYTES),
    );
    let distro = sanitize_log_fragment(&guest.guest, GUEST_LABEL_MAX_BYTES);
    let source = format!("{GUEST_SOURCE_PREFIX}{vm}:{}:{distro}", guest.session_id);
    SensorReport::new(&source, guest_coverage(&guest.health))
}

fn guest_coverage(health: &WslGuestHealth) -> SensorCoverage {
    match health {
        WslGuestHealth::Streaming => SensorCoverage::Full,
        WslGuestHealth::Degraded {
            host_dropped,
            guest_dropped,
            reason,
        } => {
            let safe = sanitize_log_fragment(reason, DETAIL_MAX_BYTES);
            SensorCoverage::Reduced(SensorReason::with_detail(
                SensorReasonCode::WslGuestEventsDropped,
                &format!("host_dropped={host_dropped},guest_dropped={guest_dropped},reason={safe}"),
            ))
        }
        WslGuestHealth::Missing(gap) => SensorCoverage::Unavailable(missing(gap)),
    }
}

fn missing(gap: &WslGuestGap) -> SensorReason {
    let safe = sanitize_log_fragment(&gap.to_string(), DETAIL_MAX_BYTES);
    SensorReason::with_detail(SensorReasonCode::WslGuestMissing, &safe)
}

#[cfg(test)]
mod tests {
    use grdr_sensor_windows::StreamEnd;

    use super::*;

    fn coverage_of(vm_id: Option<&str>, session_id: u32, health: WslGuestHealth) -> SensorReport {
        guest_report(&WslGuestCoverage {
            vm_id: vm_id.map(str::to_owned),
            session_id,
            guest: "Ubuntu".to_string(),
            health,
        })
    }

    #[test]
    fn a_streaming_guest_is_covered_and_keyed_by_vm_and_session() {
        let report = coverage_of(Some("vm-a"), 7, WslGuestHealth::Streaming);
        assert_eq!(report.source, "wsl-guest:vm-a:7:Ubuntu");
        assert_eq!(report.coverage, SensorCoverage::Full);

        let other = coverage_of(Some("vm-b"), 8, WslGuestHealth::Streaming);
        assert_ne!(report.source, other.source);
    }

    #[test]
    fn every_way_a_guest_goes_quiet_is_an_unavailable_wsl_guest_missing() {
        for gap in [
            WslGuestGap::AwaitingEnrolment,
            WslGuestGap::AwaitingHeartbeat,
            WslGuestGap::HeartbeatLost,
            WslGuestGap::GuestSensorUnavailable("procfs denied".into()),
            WslGuestGap::Ended(StreamEnd::GuestClosed),
        ] {
            let report = coverage_of(Some("vm-a"), 7, WslGuestHealth::Missing(gap));
            let SensorCoverage::Unavailable(reason) = report.coverage else {
                panic!("a missing guest must be unavailable");
            };
            assert_eq!(reason.code, SensorReasonCode::WslGuestMissing);
            assert!(!reason.detail.is_empty());
        }
    }

    #[test]
    fn dropped_events_and_reduced_guest_sensors_reduce_coverage() {
        let SensorCoverage::Reduced(reason) = coverage_of(
            Some("vm-a"),
            7,
            WslGuestHealth::Degraded {
                host_dropped: 3,
                guest_dropped: 2,
                reason: "slow".into(),
            },
        )
        .coverage
        else {
            panic!("degraded guest must reduce coverage");
        };
        assert_eq!(reason.code, SensorReasonCode::WslGuestEventsDropped);
        assert!(reason.detail.contains("host_dropped=3"));
        assert!(reason.detail.contains("guest_dropped=2"));
    }

    #[test]
    fn a_hostile_distribution_name_cannot_forge_a_report_source() {
        let report = guest_report(&WslGuestCoverage {
            vm_id: Some("vm-a".into()),
            session_id: 7,
            guest: "x\nwindows-etw".to_string(),
            health: WslGuestHealth::Streaming,
        });
        assert!(report.source.starts_with("wsl-guest:vm-a:7:"));
        assert!(!report.source.contains('\n'));
    }

    #[test]
    fn a_host_that_does_not_serve_guests_reports_nothing() {
        let config = SensorHostConfig::observe("dev", "host");
        let guests = WslGuests::start(&config);
        assert!(guests.reports().is_empty());
        assert!(guests.drain(8).is_empty());
    }
}
