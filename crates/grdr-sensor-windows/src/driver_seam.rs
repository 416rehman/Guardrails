// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use grdr_fastpath::{FastActionClass, FastVerdict, FloorRuleRef, evaluate_floor_entries};
pub use grdr_windows_wire::driver_engine::{
    BootGuardPhase, BootLoadAction, DriverBootGuardState, IpcFaultPolicy,
};
pub use grdr_windows_wire::driver_wire::{
    DRIVER_ACTIVITY_MONITOR_ALTITUDE_MAX, DRIVER_ACTIVITY_MONITOR_ALTITUDE_MIN,
    DRIVER_FLOOR_PATTERN_MAX_BYTES, DRIVER_FLOOR_PATTERNS_CAP, DRIVER_FLOOR_TABLE_MAGIC,
    DRIVER_FLOOR_TABLE_VERSION, DRIVER_MAX_PAYLOAD_LEN, DRIVER_PROTOCOL_MAGIC,
    DRIVER_PROTOCOL_VERSION, DRIVER_TRACKED_PIDS_CAP, DriverEventMessage, DriverFileSetInfoOp,
    DriverMessageKind, DriverProcessKey, DriverProtocolHeader, DriverTrackedPidOp,
    DriverVerdictReply, DriverWireVerdict, FloorPatternWire, FloorTableSyncMessage,
    TrackedPidSyncMessage, validate_driver_altitude_str,
};

use crate::WindowsSensorError;
use crate::sensor_limits::windows_sensor_limits;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverBootGuard {
    state: DriverBootGuardState,
}

pub fn new_driver_header(
    kind: DriverMessageKind,
    payload_len: u32,
) -> Result<DriverProtocolHeader, WindowsSensorError> {
    let limits = windows_sensor_limits()?;
    let hdr =
        DriverProtocolHeader::new(kind.as_u32(), payload_len, limits.driver_reply_deadline_ms);
    validate_driver_header(&hdr)?;
    Ok(hdr)
}

pub fn validate_driver_header(
    header: &DriverProtocolHeader,
) -> Result<DriverMessageKind, WindowsSensorError> {
    let limits = windows_sensor_limits()?;
    header
        .validate_with_bounds(
            limits.driver_max_payload_bytes,
            limits.driver_reply_deadline_max_ms,
        )
        .map_err(|err| WindowsSensorError::Driver(err.to_string()))
}

pub fn validate_driver_altitude(altitude: &str) -> Result<u32, WindowsSensorError> {
    validate_driver_altitude_str(altitude).map_err(|_| {
        WindowsSensorError::Driver(format!(
            "altitude `{altitude}` falls outside Activity Monitor band {DRIVER_ACTIVITY_MONITOR_ALTITUDE_MIN}..={DRIVER_ACTIVITY_MONITOR_ALTITUDE_MAX}"
        ))
    })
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
    pub fn on_driver_load(
        persisted_count: u32,
    ) -> Result<(Self, BootLoadAction), WindowsSensorError> {
        let limits = windows_sensor_limits()?;
        let (state, action) = DriverBootGuardState::on_driver_load(
            persisted_count,
            limits.driver_max_early_bugchecks,
            limits.driver_clean_uptime_reset_s,
        );
        Ok((Self { state }, action))
    }

    pub const fn phase(&self) -> BootGuardPhase {
        self.state.phase()
    }

    pub const fn is_driver_disabled(&self) -> bool {
        self.state.is_disabled()
    }

    pub const fn early_bugchecks(&self) -> u32 {
        self.state.early_bugchecks()
    }

    pub fn complete_clean_uptime_work_item(&mut self) -> Option<u32> {
        self.state.complete_clean_uptime_work_item()
    }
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

    pub fn sync_tracked_process(
        &self,
        key: DriverProcessKey,
        op: DriverTrackedPidOp,
    ) -> Result<(), WindowsSensorError> {
        #[cfg(windows)]
        if let Some(port) = &self.port {
            return port.sync_tracked_process(key, op);
        }
        let _ = (key, op);
        Err(WindowsSensorError::Driver(
            "optional kernel driver port is not connected".to_string(),
        ))
    }

    pub fn sync_floor_table(
        &self,
        generation: u32,
        patterns: &[FloorPatternWire],
    ) -> Result<(), WindowsSensorError> {
        #[cfg(windows)]
        if let Some(port) = &self.port {
            return port.sync_floor_table(generation, patterns);
        }
        let _ = (generation, patterns);
        Err(WindowsSensorError::Driver(
            "optional kernel driver port is not connected".to_string(),
        ))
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
    use grdr_windows_wire::driver_wire::{
        DRIVER_ACTION_CONFIG_CHANGE, DRIVER_ACTION_EXEC, DRIVER_ACTION_FILE_DELETE,
        DRIVER_ACTION_FILE_READ, DRIVER_ACTION_FILE_WRITE, DRIVER_ACTION_NET_CONNECT,
        DRIVER_TRACKED_PID_SYNC_BYTES, DRIVER_VERDICT_REPLY_BYTES,
    };

    use super::*;

    #[test]
    fn shared_wire_constants_match_contracts_limits_and_fastpath_action_bits() {
        let limits = windows_sensor_limits().expect("windows sensor limits");
        assert_eq!(DRIVER_TRACKED_PIDS_CAP, limits.driver_tracked_pids_max);
        assert_eq!(DRIVER_FLOOR_PATTERNS_CAP, limits.driver_floor_patterns_max);
        assert_eq!(
            DRIVER_FLOOR_PATTERN_MAX_BYTES,
            limits.driver_floor_pattern_max_chars
        );
        assert_eq!(DRIVER_MAX_PAYLOAD_LEN, limits.driver_max_payload_bytes);

        assert_eq!(DRIVER_ACTION_EXEC, FastActionClass::Exec.bit());
        assert_eq!(DRIVER_ACTION_FILE_READ, FastActionClass::FileRead.bit());
        assert_eq!(DRIVER_ACTION_FILE_WRITE, FastActionClass::FileWrite.bit());
        assert_eq!(DRIVER_ACTION_FILE_DELETE, FastActionClass::FileDelete.bit());
        assert_eq!(DRIVER_ACTION_NET_CONNECT, FastActionClass::NetConnect.bit());
        assert_eq!(
            DRIVER_ACTION_CONFIG_CHANGE,
            FastActionClass::ConfigChange.bit()
        );
    }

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
    fn driver_seam_validates_headers_all_message_kinds_and_clean_uptime_boot_guard() {
        let limits = windows_sensor_limits().expect("limits");
        for kind in [
            DriverMessageKind::ProcessCreate,
            DriverMessageKind::FilePreCreate,
            DriverMessageKind::WfpConnect,
            DriverMessageKind::FloorVerdict,
            DriverMessageKind::FileSetInfo,
            DriverMessageKind::TrackedPidSync,
            DriverMessageKind::FloorTableSync,
        ] {
            let hdr = new_driver_header(kind, 8).expect("header");
            assert_eq!(validate_driver_header(&hdr).expect("valid"), kind);
        }

        let mut bad_magic = new_driver_header(DriverMessageKind::ProcessCreate, 0).expect("hdr");
        bad_magic.magic = *b"BADMAGIC";
        assert!(validate_driver_header(&bad_magic).is_err());

        let bad_kind = DriverProtocolHeader::new(99, 0, limits.driver_reply_deadline_ms);
        assert!(validate_driver_header(&bad_kind).is_err());

        let zero_deadline =
            DriverProtocolHeader::new(DriverMessageKind::ProcessCreate.as_u32(), 0, 0);
        assert!(validate_driver_header(&zero_deadline).is_err());

        let huge_deadline = DriverProtocolHeader::new(
            DriverMessageKind::ProcessCreate.as_u32(),
            0,
            limits.driver_reply_deadline_max_ms.saturating_add(1),
        );
        assert!(validate_driver_header(&huge_deadline).is_err());

        let huge_payload = DriverProtocolHeader::new(
            DriverMessageKind::ProcessCreate.as_u32(),
            limits.driver_max_payload_bytes.saturating_add(1),
            limits.driver_reply_deadline_ms,
        );
        assert!(validate_driver_header(&huge_payload).is_err());

        let pid_sync = TrackedPidSyncMessage::new(
            limits.driver_reply_deadline_ms,
            DriverProcessKey::new(4200, 133_500_000_000_000_001),
            DriverTrackedPidOp::Add,
            0,
        );
        let mut sync_buf = [0u8; DRIVER_TRACKED_PID_SYNC_BYTES];
        let n = pid_sync.encode_le(&mut sync_buf).expect("encode sync");
        let decoded_sync =
            TrackedPidSyncMessage::decode_le(&sync_buf[..n], limits.driver_reply_deadline_max_ms)
                .expect("decode sync");
        assert_eq!(decoded_sync, pid_sync);

        let reply = DriverVerdictReply::new(
            DriverMessageKind::FileSetInfo,
            limits.driver_reply_deadline_ms,
            DriverWireVerdict::Deny,
            0,
        );
        let mut reply_buf = [0u8; DRIVER_VERDICT_REPLY_BYTES];
        let rn = reply.encode_le(&mut reply_buf).expect("encode reply");
        let decoded_reply = DriverVerdictReply::decode_le(&reply_buf[..rn]).expect("decode reply");
        assert_eq!(
            decoded_reply.validate_reply(
                DriverMessageKind::FileSetInfo,
                limits.driver_reply_deadline_max_ms,
                5,
            ),
            Ok(DriverWireVerdict::Deny)
        );

        let seam = FallbackUserModeDriverSeam;
        assert_eq!(seam.attachment_kind(), DriverAttachmentKind::UserModeOnly);
        assert_eq!(
            seam.reply_deadline_ms().expect("deadline"),
            u64::from(limits.driver_reply_deadline_ms)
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
            .expect("floor eval");
        assert_eq!(
            verdict,
            DriverFloorVerdict::Matched {
                rule_id: "floor.cred".into(),
                verdict: FastVerdict::Deny,
            }
        );

        let (mut guard1, act1) = DriverBootGuard::on_driver_load(0).expect("boot 1");
        assert_eq!(
            act1,
            BootLoadAction::PersistAndArmCleanUptimeTimer {
                next_count: 1,
                delay_secs: limits.driver_clean_uptime_reset_s,
            }
        );
        assert_eq!(guard1.phase(), BootGuardPhase::AwaitingCleanUptime);
        assert!(!guard1.is_driver_disabled());
        assert_eq!(guard1.complete_clean_uptime_work_item(), Some(0));
        assert_eq!(guard1.phase(), BootGuardPhase::Healthy);

        let (guard_disabled, act_disabled) =
            DriverBootGuard::on_driver_load(limits.driver_max_early_bugchecks).expect("boot cap");
        assert_eq!(act_disabled, BootLoadAction::RefuseLoadDisabled);
        assert!(guard_disabled.is_driver_disabled());
    }
}
