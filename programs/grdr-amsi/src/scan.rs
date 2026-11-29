// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use grdr_sensor_windows::{PipeAccess, VerifiedPipeClient};
use grdr_windows_wire::amsi_frame::{
    AMSI_MAX_PAYLOAD_BYTES, AMSI_VERDICT_DETECTED, encode_scan_header,
};

use crate::config::AmsiConfig;

pub(crate) const AMSI_RESULT_NOT_DETECTED: i32 = 1;
pub(crate) const AMSI_RESULT_DETECTED: i32 = 32_768;

/// Sends scanned content to the daemon and returns its raw verdict word.
pub(crate) trait Forwarder {
    fn forward(&self, pid: u32, content: &[u8]) -> Option<u32>;
}

pub(crate) struct PipeForwarder<'a> {
    pub config: &'a AmsiConfig,
}

impl Forwarder for PipeForwarder<'_> {
    fn forward(&self, pid: u32, content: &[u8]) -> Option<u32> {
        let len = u32::try_from(content.len()).ok()?;
        let client = VerifiedPipeClient::connect(
            &self.config.pipe_name,
            &self.config.daemon_service,
            PipeAccess::ReadWrite,
            self.config.client_timeout_ms,
        )
        .ok()?;
        if !client.write_all(&encode_scan_header(pid, len)) || !client.write_all(content) {
            return None;
        }
        let mut reply = [0u8; 4];
        client
            .read_exact(&mut reply)
            .then(|| u32::from_le_bytes(reply))
    }
}

pub(crate) fn content_size_in_bounds(size: u64) -> Option<usize> {
    let size = usize::try_from(size).ok()?;
    (size > 0 && size <= AMSI_MAX_PAYLOAD_BYTES).then_some(size)
}

/// Maps the daemon reply to an AMSI result. Anything but an explicit detection, including a
/// missing reply, is "not detected" so the provider fails open.
pub(crate) fn verdict_for(forwarder: &dyn Forwarder, pid: u32, content: &[u8]) -> i32 {
    match forwarder.forward(pid, content) {
        Some(AMSI_VERDICT_DETECTED) => AMSI_RESULT_DETECTED,
        _ => AMSI_RESULT_NOT_DETECTED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Canned(Option<u32>);

    impl Forwarder for Canned {
        fn forward(&self, _pid: u32, _content: &[u8]) -> Option<u32> {
            self.0
        }
    }

    #[test]
    fn only_an_explicit_detection_blocks() {
        assert_eq!(verdict_for(&Canned(Some(1)), 7, b"x"), AMSI_RESULT_DETECTED);
        assert_eq!(
            verdict_for(&Canned(Some(0)), 7, b"x"),
            AMSI_RESULT_NOT_DETECTED
        );
        assert_eq!(
            verdict_for(&Canned(Some(77)), 7, b"x"),
            AMSI_RESULT_NOT_DETECTED
        );
        assert_eq!(
            verdict_for(&Canned(None), 7, b"x"),
            AMSI_RESULT_NOT_DETECTED
        );
    }

    #[test]
    fn content_size_is_bounded() {
        assert_eq!(content_size_in_bounds(0), None);
        assert_eq!(content_size_in_bounds(1), Some(1));
        let max = u64::try_from(AMSI_MAX_PAYLOAD_BYTES).expect("fits");
        assert_eq!(content_size_in_bounds(max), Some(AMSI_MAX_PAYLOAD_BYTES));
        assert_eq!(content_size_in_bounds(max + 1), None);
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
        };
        let forwarder = PipeForwarder { config: &config };
        assert_eq!(forwarder.forward(1, b"content"), None);
        assert_eq!(
            verdict_for(&forwarder, 1, b"content"),
            AMSI_RESULT_NOT_DETECTED
        );
    }
}
