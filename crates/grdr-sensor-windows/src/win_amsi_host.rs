// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use grdr_windows_wire::amsi_frame::parse_header;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_model::{Finding, FindingClass, FindingLifecycle, FindingSeverity};

use crate::WindowsSensorError;
use crate::brand_config::load_windows_brand_config;

pub use grdr_windows_wire::amsi_frame::{
    AMSI_FAULT_MAGIC, AMSI_FORWARD_MAGIC, AMSI_HEADER_BYTES, AMSI_MAX_PAYLOAD_BYTES,
    AMSI_VERDICT_ALLOW, AMSI_VERDICT_DETECTED, AmsiChunkPosition, AmsiFrameHeader,
};
pub use grdr_windows_wire::amsi_lineage::ProcessInstance;

#[cfg(windows)]
pub use crate::win_amsi_lineage::AmsiLineageWriter;
#[cfg(windows)]
pub use crate::win_amsi_sys::AmsiPipeServer;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmsiForwardRequest {
    pub pid: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmsiTamperState {
    pub self_unregistered: bool,
    pub crash_count_24h: u32,
    pub detail: String,
}

pub fn parse_amsi_header(header: &[u8]) -> Result<AmsiFrameHeader, WindowsSensorError> {
    parse_header(header).map_err(|err| WindowsSensorError::Sysmon(err.to_string()))
}

pub fn probe_amsi_tamper_state() -> AmsiTamperState {
    #[cfg(windows)]
    {
        match load_windows_brand_config() {
            Ok(brand) => crate::win_amsi_lineage::read_amsi_tamper_registry(&brand.product_name),
            Err(err) => AmsiTamperState {
                self_unregistered: false,
                crash_count_24h: 0,
                detail: format!("brand manifest error: {err}"),
            },
        }
    }
    #[cfg(not(windows))]
    {
        AmsiTamperState {
            self_unregistered: false,
            crash_count_24h: 0,
            detail: "AMSI tamper registry probe unavailable on non-Windows host".to_string(),
        }
    }
}

pub fn tamper_state_to_finding(
    state: &AmsiTamperState,
    device_id: &str,
    device_name: &str,
    session_id: &str,
) -> Option<Finding> {
    if !state.self_unregistered {
        return None;
    }
    let target = load_windows_brand_config()
        .map(|b| b.amsi_display_name)
        .unwrap_or_else(|_| "amsi-provider".to_string());
    Some(Finding {
        organisation: None,
        id: format!("fnd-amsi-unreg-{}", Timestamp::now().as_second()),
        title: "AMSI provider self-unregistered after repeated host faults".to_string(),
        class: FindingClass::Tamper,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        device_id: device_id.to_string(),
        device_name: device_name.to_string(),
        session_id: session_id.to_string(),
        agent_name: String::new(),
        rule_id: Some("windows.amsi.crash_self_unregister".to_string()),
        summary: state.detail.clone(),
        target,
        detected_at: Timestamp::now(),
    })
}

pub fn amsi_fault_report_finding(
    reporting_pid: u32,
    device_id: &str,
    device_name: &str,
    session_id: &str,
) -> Finding {
    let detected_at = Timestamp::now();
    Finding {
        organisation: None,
        id: format!(
            "fnd-amsi-fault-{reporting_pid}-{}",
            detected_at.as_nanosecond()
        ),
        title: "AMSI provider fault reported by an unprivileged host".to_string(),
        class: FindingClass::Tamper,
        finding_class_other: None,
        severity: FindingSeverity::Medium,
        lifecycle: FindingLifecycle::Open,
        device_id: device_id.to_string(),
        device_name: device_name.to_string(),
        session_id: session_id.to_string(),
        agent_name: String::new(),
        rule_id: Some("windows.amsi.provider_fault".to_string()),
        summary: format!(
            "AMSI provider reported an internal fault in process {reporting_pid}; the crash counter could not be persisted from that host"
        ),
        target: load_windows_brand_config()
            .map(|b| b.amsi_display_name)
            .unwrap_or_else(|_| "amsi-provider".to_string()),
        detected_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_amsi_forward_header_and_rejects_oversized_or_bad_magic() {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&AMSI_FORWARD_MAGIC.to_le_bytes());
        hdr.extend_from_slice(&4242u32.to_le_bytes());
        hdr.extend_from_slice(&1024u32.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            parse_amsi_header(&hdr).unwrap(),
            AmsiFrameHeader::Scan {
                pid: 4242,
                content_bytes: 1024,
                position: AmsiChunkPosition::Final,
            }
        );

        hdr[0] = 0;
        assert!(parse_amsi_header(&hdr).is_err());

        let mut too_big = Vec::new();
        too_big.extend_from_slice(&AMSI_FORWARD_MAGIC.to_le_bytes());
        too_big.extend_from_slice(&4242u32.to_le_bytes());
        too_big.extend_from_slice(&512_000u32.to_le_bytes());
        too_big.extend_from_slice(&0u32.to_le_bytes());
        assert!(parse_amsi_header(&too_big).is_err());

        let fault = amsi_fault_report_finding(7, "dev-1", "win", "sess-1");
        assert_eq!(fault.class, FindingClass::Tamper);

        let finding = tamper_state_to_finding(
            &AmsiTamperState {
                self_unregistered: true,
                crash_count_24h: 3,
                detail: "3 crashes in 24h".into(),
            },
            "dev-1",
            "win",
            "sess-1",
        );
        assert!(matches!(finding, Some(f) if f.class == FindingClass::Tamper));
    }

    #[cfg(windows)]
    #[test]
    fn lineage_writer_keys_on_process_instance_and_rejects_squatting() {
        let map_name = format!(r"Local\GrdrUnitAmsiMap_{}", std::process::id());
        let mut writer = AmsiLineageWriter::create_named(&map_name).expect("local table");
        assert!(AmsiLineageWriter::create_named(&map_name).is_err());
        let low = ProcessInstance {
            pid: 4,
            creation_time_100ns: 7,
        };
        let high = ProcessInstance {
            pid: 65_540,
            creation_time_100ns: 7,
        };
        assert!(!writer.is_active(low));
        writer.mark_active(high).expect("mark");
        assert!(writer.is_active(high));
        assert!(!writer.is_active(low), "65_540 must not alias 4");
        assert!(writer.mark_ended(high));
        assert!(!writer.is_active(high));
    }
}
