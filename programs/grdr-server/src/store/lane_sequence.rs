// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Durable per-device sequence streams: the high-water mark and gaps of every (epoch, lane).

use grdr_model::{CodedError, DeviceTelemetry, TelemetryLane, error::CODE_CONFLICT};
use grdr_schema::limits::ServerIngestLimits;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::AppState;
use super::device_credentials::storage_error;
use super::kv::{Expect, KvError};
use super::lane_stream::{
    AppliedStream, Disposition, ExplicitGap, GapQuotaExceeded, LaneStream, SeqRange, StreamOutcome,
};

pub(crate) const CODE_INGEST_STREAM_QUOTA: &str = "GRDR-INGEST-0001";
const LANE_STREAMS_NS: &str = "lane_streams";

/// Every stream a device has used, bounded by `server.ingest.max_streams_per_device`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct DeviceStreams {
    streams: Vec<LaneStream>,
}

/// One device's streams between a read and its commit, with the version they were read at.
pub(super) struct StagedStreams {
    device_id: String,
    prior_version: Option<u64>,
    committed_version: Option<u64>,
    prior: DeviceStreams,
    next: DeviceStreams,
}

impl DeviceStreams {
    fn stream_mut(
        &mut self,
        epoch: u64,
        lane: TelemetryLane,
        now: Timestamp,
        limits: &ServerIngestLimits,
    ) -> Result<&mut LaneStream, CodedError> {
        let position = match self
            .streams
            .iter()
            .position(|s| s.epoch == epoch && s.lane == lane)
        {
            Some(position) => position,
            None => {
                self.make_room(limits.max_streams_per_device)?;
                self.streams.push(LaneStream::new(epoch, lane, now));
                self.streams.len().saturating_sub(1)
            }
        };
        self.streams.get_mut(position).ok_or_else(quota_error)
    }

    /// Evicts the stalest stream with nothing missing; a device whose every stream still has a
    /// gap keeps them all and the new stream is refused.
    fn make_room(&mut self, max_streams: usize) -> Result<(), CodedError> {
        while self.streams.len() >= max_streams {
            let stalest = self
                .streams
                .iter()
                .enumerate()
                .filter(|(_, s)| !s.has_open_gap())
                .min_by_key(|(_, s)| s.updated_at)
                .map(|(position, _)| position)
                .ok_or_else(quota_error)?;
            self.streams.remove(stalest);
        }
        Ok(())
    }

    /// How complete the device's telemetry is across every reported lane of its newest epoch.
    /// Open gaps in older epochs withhold `complete_through` so it cannot skip past missing data.
    /// Lanes that have not reported in the newest epoch do not hold back `complete_through`.
    pub(super) fn telemetry(&self) -> DeviceTelemetry {
        let newest = self.streams.iter().map(|s| s.epoch).max();
        let complete_through = newest.and_then(|epoch| {
            let older_has_open_gap = self
                .streams
                .iter()
                .any(|s| s.epoch < epoch && s.has_open_gap());
            if older_has_open_gap {
                return None;
            }
            self.streams
                .iter()
                .filter(|s| s.epoch == epoch)
                .map(LaneStream::acked_through)
                .min()
        });
        let mut ordered: Vec<&LaneStream> = self.streams.iter().collect();
        ordered.sort_by_key(|s| (std::cmp::Reverse(s.epoch), s.lane));
        DeviceTelemetry {
            complete_through,
            gaps: ordered
                .into_iter()
                .flat_map(LaneStream::summaries)
                .collect(),
        }
    }
}

fn quota_error() -> CodedError {
    CodedError::new(
        CODE_INGEST_STREAM_QUOTA,
        "This device has too many telemetry streams or gaps to track another.",
        "Have the device explain its missing ranges with gap records, then retry.",
    )
}

fn stream_kv_error(error: KvError) -> CodedError {
    match error {
        KvError::Mismatch { .. } => CodedError::new(
            CODE_CONFLICT,
            "Telemetry stream update conflicted with another write.",
            "Retry the batch.",
        ),
        other => storage_error(other),
    }
}

impl AppState {
    pub(super) fn load_lane_streams(&self, device_id: &str) -> Result<StagedStreams, CodedError> {
        let existing = self
            .kv
            .get::<DeviceStreams>(LANE_STREAMS_NS, device_id)
            .map_err(stream_kv_error)?;
        let (prior_version, prior) = existing.map_or_else(
            || (None, DeviceStreams::default()),
            |record| (Some(record.version), record.value),
        );
        Ok(StagedStreams {
            device_id: device_id.to_owned(),
            prior_version,
            committed_version: None,
            next: prior.clone(),
            prior,
        })
    }
}

impl StagedStreams {
    pub(super) fn apply(
        &mut self,
        epoch: u64,
        lane: TelemetryLane,
        window: SeqRange,
        gaps: &[ExplicitGap],
        now: Timestamp,
        limits: &ServerIngestLimits,
    ) -> Result<AppliedStream, CodedError> {
        let stream = self.next.stream_mut(epoch, lane, now, limits)?;
        stream
            .apply(window, gaps, now, limits.max_gaps_per_stream)
            .map_err(|GapQuotaExceeded| quota_error())
    }

    /// The watermarks of a stream without changing it; zero for a stream never seen.
    pub(super) fn peek(&self, epoch: u64, lane: TelemetryLane) -> StreamOutcome {
        self.next
            .streams
            .iter()
            .find(|s| s.epoch == epoch && s.lane == lane)
            .map_or_else(
                || {
                    LaneStream::new(epoch, lane, Timestamp::UNIX_EPOCH)
                        .outcome(Disposition::Accepted)
                },
                |stream| stream.outcome(Disposition::Accepted),
            )
    }

    pub(super) fn telemetry(&self) -> DeviceTelemetry {
        self.next.telemetry()
    }

    pub(super) fn changed(&self) -> bool {
        self.next != self.prior
    }

    pub(super) fn commit(&mut self, app: &AppState) -> Result<(), CodedError> {
        if !self.changed() {
            return Ok(());
        }
        let expect = match self.prior_version {
            Some(version) => Expect::Version(version),
            None => Expect::Absent,
        };
        let version = app
            .kv
            .put(LANE_STREAMS_NS, &self.device_id, expect, &self.next)
            .map_err(stream_kv_error)?;
        self.committed_version = Some(version);
        Ok(())
    }

    pub(super) fn rollback(&self, app: &AppState) {
        let Some(version) = self.committed_version else {
            return;
        };
        if let Err(err) = app.kv.put(
            LANE_STREAMS_NS,
            &self.device_id,
            Expect::Version(version),
            &self.prior,
        ) {
            let coded = stream_kv_error(err);
            tracing::error!(code = %coded.code, device_id = %self.device_id, version, "failed to roll back lane streams");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> ServerIngestLimits {
        grdr_schema::limits::load_embedded_limits()
            .unwrap()
            .server
            .ingest
    }

    #[test]
    fn older_epoch_open_gap_holds_back_complete_through() {
        let now = Timestamp::from_second(100).unwrap();
        let cfg = limits();
        let mut streams = StagedStreams {
            device_id: "dev-1".into(),
            prior_version: None,
            committed_version: None,
            prior: DeviceStreams::default(),
            next: DeviceStreams::default(),
        };
        streams
            .apply(
                1,
                TelemetryLane::Spine,
                SeqRange::new(1, 1).unwrap(),
                &[],
                now,
                &cfg,
            )
            .unwrap();
        streams
            .apply(
                1,
                TelemetryLane::Spine,
                SeqRange::new(3, 3).unwrap(),
                &[],
                now,
                &cfg,
            )
            .unwrap();
        streams
            .apply(
                2,
                TelemetryLane::Spine,
                SeqRange::new(1, 5).unwrap(),
                &[],
                now,
                &cfg,
            )
            .unwrap();
        let held = streams.telemetry();
        assert_eq!(held.complete_through, None);
        assert_eq!(held.open_gap_count(), 1);

        streams
            .apply(
                1,
                TelemetryLane::Spine,
                SeqRange::new(2, 2).unwrap(),
                &[],
                now,
                &cfg,
            )
            .unwrap();
        let released = streams.telemetry();
        assert_eq!(released.complete_through, Some(5));
        assert_eq!(released.open_gap_count(), 0);
    }
}
