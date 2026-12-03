// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use grdr_fastpath::{FastActionClass, FastVerdict, FloorRuleRef, evaluate_floor_entries};

use crate::WindowsSensorError;
use crate::sensor_limits::windows_sensor_limits;

pub const DRIVER_PROTOCOL_MAGIC: [u8; 8] = *b"GRDRWM01";
pub const DRIVER_PROTOCOL_VERSION: u32 = 1;
pub const MAX_DRIVER_PAYLOAD_LEN: u32 = 64 * 1024;
pub const MAX_EARLY_BUGCHECKS: u32 = 2;
pub const DRIVER_ACTIVITY_MONITOR_ALTITUDE_MIN: u32 = 360_000;
pub const DRIVER_ACTIVITY_MONITOR_ALTITUDE_MAX: u32 = 389_999;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverConnectionState {
    Disconnected,
    Connected,
    DriverAbsent,
    AccessDenied,
    Faulted,
}

#[derive(Debug)]
pub struct LiveOptionalDriverSeam {
    connection_state: DriverConnectionState,
    #[cfg(windows)]
    port: Option<crate::win_driver_sys::WinMinifilterPort>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverProtocolHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub message_kind: u32,
    pub payload_len: u32,
    pub reply_deadline_ms: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverAttachmentKind {
    UserModeOnly,
    OptionalKernelDriver,
    WespPartner,
    HostEdrEmbedded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverFloorVerdict {
    Matched {
        rule_id: String,
        verdict: FastVerdict,
    },
    NoFloorHit,
}

pub trait WindowsDriverBackend: Send + Sync {
    fn attachment_kind(&self) -> DriverAttachmentKind;
    fn reply_deadline_ms(&self) -> Result<u64, WindowsSensorError>;
    fn evaluate_kernel_floor(
        &self,
        floor: &[FloorRuleRef<'_>],
        action: FastActionClass,
        agent: &str,
        target: &str,
    ) -> Result<DriverFloorVerdict, WindowsSensorError>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FallbackUserModeDriverSeam;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriverBootGuard {
    early_bugchecks: u32,
    driver_disabled: bool,
}

impl DriverProtocolHeader {
    pub fn new(message_kind: u32, payload_len: u32) -> Result<Self, WindowsSensorError> {
        Ok(Self {
            magic: DRIVER_PROTOCOL_MAGIC,
            version: DRIVER_PROTOCOL_VERSION,
            message_kind,
            payload_len,
            reply_deadline_ms: windows_sensor_limits()?.driver_reply_deadline_ms,
        })
    }

    pub const fn zeroed() -> Self {
        Self {
            magic: [0; 8],
            version: 0,
            message_kind: 0,
            payload_len: 0,
            reply_deadline_ms: 0,
        }
    }

    pub fn validate(&self) -> Result<(), WindowsSensorError> {
        if self.magic != DRIVER_PROTOCOL_MAGIC {
            return Err(WindowsSensorError::Driver(
                "invalid Windows driver protocol magic".into(),
            ));
        }
        if self.version != DRIVER_PROTOCOL_VERSION {
            return Err(WindowsSensorError::Driver(format!(
                "unsupported Windows driver protocol version {}",
                self.version
            )));
        }
        if self.message_kind == 0 {
            return Err(WindowsSensorError::Driver(
                "driver message_kind must be non-zero".into(),
            ));
        }
        if self.payload_len > MAX_DRIVER_PAYLOAD_LEN {
            return Err(WindowsSensorError::Driver(format!(
                "driver payload_len {} exceeds cap {}",
                self.payload_len, MAX_DRIVER_PAYLOAD_LEN
            )));
        }
        let max_deadline_ms = windows_sensor_limits()?.driver_reply_deadline_max_ms;
        if self.reply_deadline_ms == 0 || self.reply_deadline_ms > max_deadline_ms {
            return Err(WindowsSensorError::Driver(format!(
                "driver reply_deadline_ms {} must be in 1..={max_deadline_ms}",
                self.reply_deadline_ms
            )));
        }
        Ok(())
    }
}

impl WindowsDriverBackend for FallbackUserModeDriverSeam {
    fn attachment_kind(&self) -> DriverAttachmentKind {
        DriverAttachmentKind::UserModeOnly
    }

    fn reply_deadline_ms(&self) -> Result<u64, WindowsSensorError> {
        Ok(u64::from(windows_sensor_limits()?.driver_reply_deadline_ms))
    }

    fn evaluate_kernel_floor(
        &self,
        floor: &[FloorRuleRef<'_>],
        action: FastActionClass,
        agent: &str,
        target: &str,
    ) -> Result<DriverFloorVerdict, WindowsSensorError> {
        match evaluate_floor_entries(floor, action, agent, target) {
            Some(hit) => Ok(DriverFloorVerdict::Matched {
                rule_id: hit.rule_id.to_string(),
                verdict: hit.verdict,
            }),
            None => Ok(DriverFloorVerdict::NoFloorHit),
        }
    }
}

impl DriverBootGuard {
    pub fn is_driver_disabled(&self) -> bool {
        self.driver_disabled
    }

    pub fn record_early_bugcheck(&mut self) -> bool {
        self.early_bugchecks = self.early_bugchecks.saturating_add(1);
        if self.early_bugchecks >= MAX_EARLY_BUGCHECKS {
            self.driver_disabled = true;
        }
        self.driver_disabled
    }

    pub fn clear_on_healthy_uptime(&mut self) {
        self.early_bugchecks = 0;
        self.driver_disabled = false;
    }
}

pub fn validate_driver_altitude(altitude: &str) -> Result<u32, WindowsSensorError> {
    let val = altitude.trim().parse::<u32>().map_err(|_| {
        WindowsSensorError::Driver(format!("invalid minifilter altitude `{altitude}`"))
    })?;
    if !(DRIVER_ACTIVITY_MONITOR_ALTITUDE_MIN..=DRIVER_ACTIVITY_MONITOR_ALTITUDE_MAX).contains(&val)
    {
        return Err(WindowsSensorError::Driver(format!(
            "altitude {val} falls outside Activity Monitor band {DRIVER_ACTIVITY_MONITOR_ALTITUDE_MIN}..={DRIVER_ACTIVITY_MONITOR_ALTITUDE_MAX}"
        )));
    }
    Ok(val)
}

impl LiveOptionalDriverSeam {
    pub fn connect_default() -> Result<Self, WindowsSensorError> {
        let ns = crate::brand_config::load_windows_brand_config()?.namespace;
        let port_name = format!(r"\{}DriverPort", capitalize_port_ns(&ns));
        Self::connect(&port_name)
    }

    pub fn connect(port_name: &str) -> Result<Self, WindowsSensorError> {
        #[cfg(windows)]
        {
            let (port, connection_state) =
                crate::win_driver_sys::connect_minifilter_port(port_name)?;
            Ok(Self {
                connection_state,
                port,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = port_name;
            Ok(Self {
                connection_state: DriverConnectionState::DriverAbsent,
            })
        }
    }

    pub const fn connection_state(&self) -> DriverConnectionState {
        self.connection_state
    }

    pub fn port_name(&self) -> Option<&str> {
        #[cfg(windows)]
        {
            self.port.as_ref().map(|port| port.port_name())
        }
        #[cfg(not(windows))]
        {
            None
        }
    }
}

impl WindowsDriverBackend for LiveOptionalDriverSeam {
    fn attachment_kind(&self) -> DriverAttachmentKind {
        if self.connection_state == DriverConnectionState::Connected {
            DriverAttachmentKind::OptionalKernelDriver
        } else {
            DriverAttachmentKind::UserModeOnly
        }
    }

    fn reply_deadline_ms(&self) -> Result<u64, WindowsSensorError> {
        Ok(u64::from(windows_sensor_limits()?.driver_reply_deadline_ms))
    }

    fn evaluate_kernel_floor(
        &self,
        floor: &[FloorRuleRef<'_>],
        action: FastActionClass,
        agent: &str,
        target: &str,
    ) -> Result<DriverFloorVerdict, WindowsSensorError> {
        #[cfg(windows)]
        if let Some(port) = &self.port
            && let Ok(verdict @ DriverFloorVerdict::Matched { .. }) =
                port.evaluate_remote_floor(action, agent, target)
        {
            return Ok(verdict);
        }
        FallbackUserModeDriverSeam.evaluate_kernel_floor(floor, action, agent, target)
    }
}

fn capitalize_port_ns(raw: &str) -> String {
    let mut chars = raw.chars();
    match chars.next() {
        Some(first) => {
            let mut out = first.to_uppercase().to_string();
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_driver_seam_validates_altitude_and_gracefully_handles_absent_driver() {
        let cfg = crate::brand_config::load_windows_brand_config().expect("brand config");
        assert!(validate_driver_altitude(&cfg.driver_altitude).is_ok());
        assert!(validate_driver_altitude("325900").is_err());

        let seam = LiveOptionalDriverSeam::connect_default().expect("non-fatal port connect");
        assert!(matches!(
            seam.connection_state(),
            DriverConnectionState::Connected
                | DriverConnectionState::DriverAbsent
                | DriverConnectionState::AccessDenied
        ));
    }

    #[test]
    fn driver_seam_validates_header_evaluates_floor_and_disables_after_two_bugchecks() {
        let mut hdr = DriverProtocolHeader::new(1, 0).expect("header");
        assert!(hdr.validate().is_ok());
        hdr.magic = *b"BADMAGIC";
        assert!(hdr.validate().is_err());

        let zero_deadline = DriverProtocolHeader {
            reply_deadline_ms: 0,
            ..DriverProtocolHeader::new(1, 0).expect("header")
        };
        assert!(zero_deadline.validate().is_err());

        let max_deadline = windows_sensor_limits()
            .expect("limits")
            .driver_reply_deadline_max_ms;
        let huge_deadline = DriverProtocolHeader {
            reply_deadline_ms: max_deadline + 1,
            ..DriverProtocolHeader::new(1, 0).expect("header")
        };
        assert!(huge_deadline.validate().is_err());

        let huge_payload = DriverProtocolHeader {
            payload_len: MAX_DRIVER_PAYLOAD_LEN + 1,
            ..DriverProtocolHeader::new(1, 0).expect("header")
        };
        assert!(huge_payload.validate().is_err());

        let seam = FallbackUserModeDriverSeam;
        assert_eq!(seam.attachment_kind(), DriverAttachmentKind::UserModeOnly);
        assert_eq!(
            seam.reply_deadline_ms().expect("deadline"),
            u64::from(
                windows_sensor_limits()
                    .expect("limits")
                    .driver_reply_deadline_ms
            )
        );

        let rules = [FloorRuleRef {
            rule_id: "floor.cred",
            action_mask: FastActionClass::FileRead.bit(),
            prefixes: &[],
            contains: &[".ssh/"],
            agents: &[],
            verdict: FastVerdict::Deny,
        }];
        let verdict = seam
            .evaluate_kernel_floor(
                &rules,
                FastActionClass::FileRead,
                "claude-code",
                r"C:\Users\dev\.ssh\id_rsa",
            )
            .unwrap();
        assert_eq!(
            verdict,
            DriverFloorVerdict::Matched {
                rule_id: "floor.cred".into(),
                verdict: FastVerdict::Deny,
            }
        );

        let mut guard = DriverBootGuard::default();
        assert!(!guard.record_early_bugcheck());
        assert!(guard.record_early_bugcheck());
        assert!(guard.is_driver_disabled());
    }
}
