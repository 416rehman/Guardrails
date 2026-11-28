// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_model::{Finding, FindingClass, FindingLifecycle, FindingSeverity};

use crate::WindowsSensorError;
use crate::brand_config::load_windows_brand_config;

pub const AMSI_FORWARD_MAGIC: u32 = 0x4752_414D;
pub const AMSI_LINEAGE_BITMAP_BITS: usize = 65_536;
pub const AMSI_LINEAGE_BITMAP_BYTES: usize = AMSI_LINEAGE_BITMAP_BITS / 8;
pub const AMSI_MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const AMSI_HEADER_BYTES: usize = 12;
pub const AMSI_VERDICT_ALLOW: u32 = 0;
pub const AMSI_VERDICT_DETECTED: u32 = 1;

#[cfg(windows)]
pub use crate::win_amsi_bitmap::AmsiLineageBitmapWriter;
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

pub fn parse_amsi_header(header: &[u8]) -> Result<(u32, usize), WindowsSensorError> {
    let magic = read_u32_le(header, 0)
        .ok_or_else(|| WindowsSensorError::Sysmon("AMSI forward header truncated".to_string()))?;
    if magic != AMSI_FORWARD_MAGIC {
        return Err(WindowsSensorError::Sysmon(format!(
            "invalid AMSI forward magic 0x{magic:08x}"
        )));
    }
    let pid = read_u32_le(header, 4)
        .ok_or_else(|| WindowsSensorError::Sysmon("AMSI forward header truncated".to_string()))?;
    let raw_len = read_u32_le(header, 8)
        .ok_or_else(|| WindowsSensorError::Sysmon("AMSI forward header truncated".to_string()))?;
    let content_bytes = usize::try_from(raw_len)
        .map_err(|_| WindowsSensorError::Sysmon("invalid AMSI content length".to_string()))?;
    if content_bytes == 0 || content_bytes > AMSI_MAX_PAYLOAD_BYTES {
        return Err(WindowsSensorError::Sysmon(format!(
            "AMSI payload length {content_bytes} out of bounds"
        )));
    }
    Ok((pid, content_bytes))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.saturating_add(4))?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

pub fn probe_amsi_tamper_state() -> AmsiTamperState {
    #[cfg(windows)]
    {
        match load_windows_brand_config() {
            Ok(brand) => crate::win_amsi_bitmap::read_amsi_tamper_registry(&brand.product_name),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_amsi_forward_header_and_rejects_oversized_or_bad_magic() {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&AMSI_FORWARD_MAGIC.to_le_bytes());
        hdr.extend_from_slice(&4242u32.to_le_bytes());
        hdr.extend_from_slice(&1024u32.to_le_bytes());
        assert_eq!(parse_amsi_header(&hdr).unwrap(), (4242, 1024));

        hdr[0] = 0;
        assert!(parse_amsi_header(&hdr).is_err());

        let mut too_big = Vec::new();
        too_big.extend_from_slice(&AMSI_FORWARD_MAGIC.to_le_bytes());
        too_big.extend_from_slice(&4242u32.to_le_bytes());
        too_big.extend_from_slice(&512_000u32.to_le_bytes());
        assert!(parse_amsi_header(&too_big).is_err());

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
    fn bitmap_writer_refcounts_collisions_and_rejects_squatting() {
        let map_name = format!("Local\\GrdrUnitAmsiMap_{}", std::process::id());
        let mut writer = AmsiLineageBitmapWriter::create_named(&map_name).expect("local bitmap");
        assert!(AmsiLineageBitmapWriter::create_named(&map_name).is_err());
        assert!(!writer.is_pid_active(4321));
        writer.set_pid_active(4321, true);
        writer.set_pid_active(4321 + 65_536, true);
        assert!(writer.is_pid_active(4321));
        writer.set_pid_active(4321, false);
        assert!(writer.is_pid_active(4321));
        writer.set_pid_active(4321 + 65_536, false);
        assert!(!writer.is_pid_active(4321));
    }
}
