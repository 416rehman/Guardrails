// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// A telemetry lane that carries sequence numbers to the server (`Local` never uploads).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryLane {
    Decision,
    Spine,
    Bulk,
    Evidence,
}

/// Why a device says a range of records is missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    SpoolShedding,
    RecorderExpired,
    CollectorLoss,
    ClockJump,
    SpoolFull,
    Reinstall,
    Other(String),
}

/// Whether a missing range is still a mystery or the device explained it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryGapState {
    Open,
    Explained(GapReason),
}

/// A range of records the server never received from one device lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryGapSummary {
    pub epoch: u64,
    pub lane: TelemetryLane,
    pub start_seq: u64,
    pub end_seq: u64,
    pub state: TelemetryGapState,
    pub detected_at: Timestamp,
}

/// How complete a device's telemetry is, as the server sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTelemetry {
    /// Highest sequence number every reported lane of the newest epoch has received or had explained.
    pub complete_through: Option<u64>,
    pub gaps: Vec<TelemetryGapSummary>,
}

impl TelemetryLane {
    /// The lane's wire name, as the spool and the Console say it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::Spine => "spine",
            Self::Bulk => "bulk",
            Self::Evidence => "evidence",
        }
    }
}

impl TelemetryGapSummary {
    #[must_use]
    pub fn is_open(&self) -> bool {
        matches!(self.state, TelemetryGapState::Open)
    }
}

impl DeviceTelemetry {
    /// Ranges still waiting for an explanation or for the records to arrive.
    #[must_use]
    pub fn open_gap_count(&self) -> u32 {
        let open = self.gaps.iter().filter(|gap| gap.is_open()).count();
        u32::try_from(open).unwrap_or(u32::MAX)
    }
}
