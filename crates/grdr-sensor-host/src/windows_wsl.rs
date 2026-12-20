// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Hosts the WSL2 guests of this machine: the events their Linux sensors send join the sensor
//! poll, and every guest is a coverage source that reads as a gap until its heartbeat arrives.

use grdr_model::ActionAttempt;
use grdr_model::log_safe::sanitize_log_fragment;
use grdr_sensor_windows::{
    DeviceStamp, WslGuestCoverage, WslGuestGap, WslGuestHealth, WslGuestHost, WslHostStart,
};

use crate::config::{SensorHostConfig, WindowsWslConfig};
use crate::coverage::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};

const HOST_SOURCE: &str = "wsl-guest-host";
const GUEST_SOURCE_PREFIX: &str = "wsl-guest:";
const GUEST_LABEL_MAX_BYTES: usize = 64;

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
            Self::Serving(host) => host.coverage().iter().map(guest_report).collect(),
        }
    }
}

fn guest_report(guest: &WslGuestCoverage) -> SensorReport {
    let source = format!(
        "{GUEST_SOURCE_PREFIX}{}",
        sanitize_log_fragment(&guest.guest, GUEST_LABEL_MAX_BYTES)
    );
    SensorReport::new(&source, guest_coverage(&guest.health))
}

fn guest_coverage(health: &WslGuestHealth) -> SensorCoverage {
    match health {
        WslGuestHealth::Streaming => SensorCoverage::Full,
        WslGuestHealth::EventsDropped(count) => SensorCoverage::Reduced(SensorReason::with_detail(
            SensorReasonCode::WslGuestEventsDropped,
            &count.to_string(),
        )),
        WslGuestHealth::Missing(gap) => SensorCoverage::Unavailable(missing(gap)),
    }
}

fn missing(gap: &WslGuestGap) -> SensorReason {
    SensorReason::with_detail(SensorReasonCode::WslGuestMissing, &gap.to_string())
}

#[cfg(test)]
mod tests {
    use grdr_sensor_windows::StreamEnd;

    use super::*;

    fn coverage_of(health: WslGuestHealth) -> SensorReport {
        guest_report(&WslGuestCoverage {
            guest: "Ubuntu".to_string(),
            health,
        })
    }

    #[test]
    fn a_streaming_guest_is_covered_and_named_by_its_distribution() {
        let report = coverage_of(WslGuestHealth::Streaming);
        assert_eq!(report.source, "wsl-guest:Ubuntu");
        assert_eq!(report.coverage, SensorCoverage::Full);
    }

    #[test]
    fn every_way_a_guest_goes_quiet_is_an_unavailable_wsl_guest_missing() {
        for gap in [
            WslGuestGap::AwaitingEnrolment,
            WslGuestGap::AwaitingHeartbeat,
            WslGuestGap::HeartbeatLost,
            WslGuestGap::Ended(StreamEnd::GuestClosed),
        ] {
            let report = coverage_of(WslGuestHealth::Missing(gap));
            let SensorCoverage::Unavailable(reason) = report.coverage else {
                panic!("a missing guest must be unavailable");
            };
            assert_eq!(reason.code, SensorReasonCode::WslGuestMissing);
            assert!(!reason.detail.is_empty());
        }
    }

    #[test]
    fn dropped_events_reduce_the_coverage_with_their_count() {
        let SensorCoverage::Reduced(reason) =
            coverage_of(WslGuestHealth::EventsDropped(3)).coverage
        else {
            panic!("dropped events must reduce coverage");
        };
        assert_eq!(reason.code, SensorReasonCode::WslGuestEventsDropped);
        assert_eq!(reason.detail, "3");
    }

    #[test]
    fn a_hostile_distribution_name_cannot_forge_a_report_source() {
        let report = guest_report(&WslGuestCoverage {
            guest: "x\nwindows-etw".to_string(),
            health: WslGuestHealth::Streaming,
        });
        assert!(report.source.starts_with(GUEST_SOURCE_PREFIX));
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
