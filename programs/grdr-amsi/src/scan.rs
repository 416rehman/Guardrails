// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use grdr_sensor_windows::{PipeAccess, VerifiedPipeClient};
use grdr_windows_wire::amsi_frame::{
    AMSI_VERDICT_DETECTED, AmsiChunkPosition, chunk_position, encode_scan_header,
    plan_stream_chunks,
};

use crate::config::AmsiConfig;

pub(crate) const AMSI_RESULT_NOT_DETECTED: i32 = 1;
pub(crate) const AMSI_RESULT_DETECTED: i32 = 32_768;

/// Content the host hands the provider, read at an offset.
pub(crate) trait ContentSource {
    fn size(&self) -> Option<u64>;
    /// Fills `buf` from `offset` and returns the bytes read.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Option<usize>;
}

/// Sends one chunk of a content stream to the daemon and returns its raw verdict word.
pub(crate) trait ChunkSink {
    fn send(&mut self, pid: u32, chunk: &[u8], position: AmsiChunkPosition) -> Option<u32>;
}

/// How much of one content buffer is streamed and how much neighbouring chunks share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StreamBudget {
    pub max_stream_bytes: usize,
    pub overlap_bytes: usize,
}

/// One daemon connection per scanned buffer, opened at the first chunk.
pub(crate) struct PipeForwarder<'a> {
    pub config: &'a AmsiConfig,
    client: Option<VerifiedPipeClient>,
}

impl<'a> PipeForwarder<'a> {
    pub(crate) fn new(config: &'a AmsiConfig) -> Self {
        Self {
            config,
            client: None,
        }
    }

    fn connected(&mut self) -> Option<&VerifiedPipeClient> {
        if self.client.is_none() {
            self.client = VerifiedPipeClient::connect(
                &self.config.pipe_name,
                &self.config.daemon_service,
                PipeAccess::ReadWrite,
                self.config.client_timeout_ms,
            )
            .ok();
        }
        self.client.as_ref()
    }
}

impl ChunkSink for PipeForwarder<'_> {
    fn send(&mut self, pid: u32, chunk: &[u8], position: AmsiChunkPosition) -> Option<u32> {
        let len = u32::try_from(chunk.len()).ok()?;
        let client = self.connected()?;
        if !client.write_all(&encode_scan_header(pid, len, position)) || !client.write_all(chunk) {
            return None;
        }
        let mut reply = [0u8; 4];
        client
            .read_exact(&mut reply)
            .then(|| u32::from_le_bytes(reply))
    }
}

/// Streams the content in overlapping chunks and maps the daemon's replies to an AMSI
/// result. The first explicit detection blocks; anything else, including an unreadable
/// stream or a missing reply, is "not detected" so the provider fails open.
pub(crate) fn scan_content(
    source: &dyn ContentSource,
    sink: &mut dyn ChunkSink,
    pid: u32,
    budget: StreamBudget,
) -> i32 {
    let Some(total) = source.size().and_then(|size| usize::try_from(size).ok()) else {
        return AMSI_RESULT_NOT_DETECTED;
    };
    let Ok(plan) = plan_stream_chunks(total, budget.max_stream_bytes, budget.overlap_bytes) else {
        return AMSI_RESULT_NOT_DETECTED;
    };
    let count = plan.chunks.len();
    let mut buf = Vec::new();
    for (index, range) in plan.chunks.into_iter().enumerate() {
        buf.resize(range.len(), 0);
        let Some(offset) = u64::try_from(range.start).ok() else {
            return AMSI_RESULT_NOT_DETECTED;
        };
        let read = source.read_at(offset, &mut buf).unwrap_or(0);
        if read == 0 {
            return AMSI_RESULT_NOT_DETECTED;
        }
        let short = read < range.len();
        buf.truncate(read);
        let position = if short {
            AmsiChunkPosition::FinalTruncated
        } else {
            chunk_position(index, count, plan.truncated)
        };
        match sink.send(pid, &buf, position) {
            Some(AMSI_VERDICT_DETECTED) => return AMSI_RESULT_DETECTED,
            Some(_) if !position.is_final() => {}
            _ => return AMSI_RESULT_NOT_DETECTED,
        }
    }
    AMSI_RESULT_NOT_DETECTED
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_windows_wire::amsi_frame::{AMSI_MAX_PAYLOAD_BYTES, AMSI_VERDICT_ALLOW};

    struct Memory(Vec<u8>);

    impl ContentSource for Memory {
        fn size(&self) -> Option<u64> {
            u64::try_from(self.0.len()).ok()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Option<usize> {
            let start = usize::try_from(offset).ok()?;
            let rest = self.0.get(start..)?;
            let n = rest.len().min(buf.len());
            buf[..n].copy_from_slice(&rest[..n]);
            Some(n)
        }
    }

    /// Detects `needle` like the daemon would and records every frame it saw.
    struct Daemon {
        needle: &'static [u8],
        frames: Vec<(usize, AmsiChunkPosition)>,
        reply: Option<u32>,
    }

    impl ChunkSink for Daemon {
        fn send(&mut self, _pid: u32, chunk: &[u8], position: AmsiChunkPosition) -> Option<u32> {
            self.frames.push((chunk.len(), position));
            if chunk.windows(self.needle.len()).any(|w| w == self.needle) {
                return Some(AMSI_VERDICT_DETECTED);
            }
            self.reply
        }
    }

    fn daemon(reply: Option<u32>) -> Daemon {
        Daemon {
            needle: b"Invoke-Evil",
            frames: Vec::new(),
            reply,
        }
    }

    const BUDGET: StreamBudget = StreamBudget {
        max_stream_bytes: 16 * 1024 * 1024,
        overlap_bytes: 4096,
    };

    #[test]
    fn content_past_256_kib_is_scanned_in_chunks_and_detected() {
        let mut content = vec![b' '; AMSI_MAX_PAYLOAD_BYTES + 64 * 1024];
        let at = AMSI_MAX_PAYLOAD_BYTES + 1000;
        content[at..at + 11].copy_from_slice(b"Invoke-Evil");
        let mut sink = daemon(Some(AMSI_VERDICT_ALLOW));
        assert_eq!(
            scan_content(&Memory(content), &mut sink, 7, BUDGET),
            AMSI_RESULT_DETECTED
        );
        assert_eq!(sink.frames.len(), 2);
        assert_eq!(
            sink.frames[0],
            (AMSI_MAX_PAYLOAD_BYTES, AmsiChunkPosition::More)
        );
        assert_eq!(sink.frames[1].1, AmsiChunkPosition::Final);
    }

    #[test]
    fn a_match_across_a_chunk_boundary_is_still_detected() {
        let mut content = vec![b' '; AMSI_MAX_PAYLOAD_BYTES * 2];
        let at = AMSI_MAX_PAYLOAD_BYTES - 5;
        content[at..at + 11].copy_from_slice(b"Invoke-Evil");
        let mut sink = daemon(Some(AMSI_VERDICT_ALLOW));
        assert_eq!(
            scan_content(&Memory(content), &mut sink, 7, BUDGET),
            AMSI_RESULT_DETECTED
        );
    }

    #[test]
    fn content_over_the_budget_is_marked_truncated_and_fails_open() {
        let content = vec![b' '; AMSI_MAX_PAYLOAD_BYTES * 3];
        let mut sink = daemon(Some(AMSI_VERDICT_ALLOW));
        let budget = StreamBudget {
            max_stream_bytes: AMSI_MAX_PAYLOAD_BYTES,
            overlap_bytes: 4096,
        };
        assert_eq!(
            scan_content(&Memory(content), &mut sink, 7, budget),
            AMSI_RESULT_NOT_DETECTED
        );
        assert_eq!(
            sink.frames,
            vec![(AMSI_MAX_PAYLOAD_BYTES, AmsiChunkPosition::FinalTruncated)]
        );
    }

    #[test]
    fn only_an_explicit_detection_blocks() {
        for reply in [Some(0), Some(77), None] {
            let mut sink = daemon(reply);
            assert_eq!(
                scan_content(&Memory(b"benign".to_vec()), &mut sink, 7, BUDGET),
                AMSI_RESULT_NOT_DETECTED
            );
        }
        let mut sink = daemon(None);
        assert_eq!(
            scan_content(&Memory(Vec::new()), &mut sink, 7, BUDGET),
            AMSI_RESULT_NOT_DETECTED
        );
        assert!(sink.frames.is_empty(), "empty content sends nothing");
    }

    #[test]
    fn a_dropped_connection_stops_the_stream() {
        let content = vec![b' '; AMSI_MAX_PAYLOAD_BYTES * 3];
        let mut sink = daemon(None);
        assert_eq!(
            scan_content(&Memory(content), &mut sink, 7, BUDGET),
            AMSI_RESULT_NOT_DETECTED
        );
        assert_eq!(sink.frames.len(), 1);
    }

    #[test]
    fn missing_daemon_pipe_fails_open_without_a_fault() {
        let config = crate::config::AmsiConfig {
            product_name: "Test".into(),
            display_name: "Test".into(),
            pipe_name: r"\\.\pipe\grdr-amsi-no-daemon-test".into(),
            lineage_map_name: r"Global\Test".into(),
            daemon_service: "grdr-test-service-that-does-not-exist".into(),
            client_timeout_ms: 20,
            fault_trip_count: 3,
            fault_window_100ns: 1,
            stream: BUDGET,
            lineage_slots: 16,
        };
        let mut forwarder = PipeForwarder::new(&config);
        assert_eq!(
            forwarder.send(1, b"content", AmsiChunkPosition::Final),
            None
        );
        assert_eq!(
            scan_content(&Memory(b"content".to_vec()), &mut forwarder, 1, BUDGET),
            AMSI_RESULT_NOT_DETECTED
        );
    }
}
