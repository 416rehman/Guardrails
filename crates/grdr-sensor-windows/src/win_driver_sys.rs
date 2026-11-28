// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::InstallableFileSystems::{
    FilterConnectCommunicationPort, FilterSendMessage,
};

use grdr_fastpath::{FastActionClass, FastVerdict};

use crate::WindowsSensorError;
use crate::driver_seam::{
    DRIVER_PROTOCOL_MAGIC, DRIVER_PROTOCOL_VERSION, DRIVER_REPLY_DEADLINE_MS,
    DriverConnectionState, DriverFloorVerdict, DriverProtocolHeader,
};

const MSG_KIND_FLOOR_EVAL: u32 = 4;
const VERDICT_ALLOW_CODE: u32 = 0;
const VERDICT_DENY_CODE: u32 = 1;
const VERDICT_ASK_CODE: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct DriverVerdictReplyWire {
    header: DriverProtocolHeader,
    verdict: u32,
    flags: u32,
}

#[derive(Debug)]
pub(crate) struct WinMinifilterPort {
    port_name: String,
    handle: OwnedHandle,
}

pub(crate) fn connect_minifilter_port(
    port_name: &str,
) -> Result<(Option<WinMinifilterPort>, DriverConnectionState), WindowsSensorError> {
    if port_name.trim().is_empty() || port_name.chars().any(|c| c == '\0') {
        return Err(WindowsSensorError::Driver(
            "minifilter port name must be non-empty and NUL-free".to_string(),
        ));
    }
    let wide: Vec<u16> = port_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut raw_port: HANDLE = null_mut();
    #[allow(
        unsafe_code,
        reason = "Connect user-mode sensor to optional kernel minifilter port via fltlib."
    )]
    // SAFETY: wide is NUL-terminated UTF-16 and raw_port receives valid HANDLE on S_OK.
    let hr = unsafe {
        FilterConnectCommunicationPort(wide.as_ptr(), 0, null(), 0, null(), &mut raw_port)
    };
    if hr != 0 || raw_port.is_null() || raw_port == INVALID_HANDLE_VALUE {
        let code = u32::from_ne_bytes(hr.to_ne_bytes()) & 0xFFFF;
        if code == ERROR_ACCESS_DENIED {
            return Ok((None, DriverConnectionState::AccessDenied));
        }
        if code == ERROR_FILE_NOT_FOUND || hr as u32 == 0x8007_0002 {
            return Ok((None, DriverConnectionState::DriverAbsent));
        }
        return Ok((None, DriverConnectionState::Faulted));
    }
    #[allow(unsafe_code, reason = "Wrap fltlib port HANDLE in RAII OwnedHandle.")]
    // SAFETY: raw_port was verified non-null on S_OK from FilterConnectCommunicationPort.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw_port as RawHandle) };
    Ok((
        Some(WinMinifilterPort {
            port_name: port_name.to_string(),
            handle,
        }),
        DriverConnectionState::Connected,
    ))
}

impl WinMinifilterPort {
    pub(crate) fn port_name(&self) -> &str {
        &self.port_name
    }

    pub(crate) fn evaluate_remote_floor(
        &self,
        action: FastActionClass,
        agent: &str,
        target: &str,
    ) -> Result<DriverFloorVerdict, WindowsSensorError> {
        let agent_bytes = agent.as_bytes();
        let target_bytes = target.as_bytes();
        let agent_len_u16 = u16::try_from(agent_bytes.len()).map_err(|_| {
            WindowsSensorError::Driver("driver floor agent exceeds 65535 bytes".to_string())
        })?;
        let target_len_u16 = u16::try_from(target_bytes.len()).map_err(|_| {
            WindowsSensorError::Driver("driver floor target exceeds 65535 bytes".to_string())
        })?;
        let body_len = 8usize
            .saturating_add(agent_bytes.len())
            .saturating_add(target_bytes.len());
        let payload_len = u32::try_from(body_len)
            .map_err(|_| WindowsSensorError::Driver("driver message overflow".to_string()))?;
        let hdr = DriverProtocolHeader {
            magic: DRIVER_PROTOCOL_MAGIC,
            version: DRIVER_PROTOCOL_VERSION,
            message_kind: MSG_KIND_FLOOR_EVAL,
            payload_len,
            reply_deadline_ms: u32::try_from(DRIVER_REPLY_DEADLINE_MS).unwrap_or(50),
        };
        hdr.validate()?;

        let mut msg = Vec::with_capacity(
            std::mem::size_of::<DriverProtocolHeader>().saturating_add(body_len),
        );
        msg.extend_from_slice(&hdr.magic);
        msg.extend_from_slice(&hdr.version.to_le_bytes());
        msg.extend_from_slice(&hdr.message_kind.to_le_bytes());
        msg.extend_from_slice(&hdr.payload_len.to_le_bytes());
        msg.extend_from_slice(&hdr.reply_deadline_ms.to_le_bytes());
        msg.extend_from_slice(&action.bit().to_le_bytes());
        msg.extend_from_slice(&agent_len_u16.to_le_bytes());
        msg.extend_from_slice(&target_len_u16.to_le_bytes());
        msg.extend_from_slice(agent_bytes);
        msg.extend_from_slice(target_bytes);

        let mut reply = DriverVerdictReplyWire {
            header: DriverProtocolHeader::default(),
            verdict: VERDICT_ALLOW_CODE,
            flags: 0,
        };
        let mut returned: u32 = 0;
        let in_len = u32::try_from(msg.len()).map_err(|_| {
            WindowsSensorError::Driver("driver message length overflow".to_string())
        })?;
        let out_len = u32::try_from(std::mem::size_of::<DriverVerdictReplyWire>()).unwrap_or(32);

        #[allow(
            unsafe_code,
            reason = "Send fixed-header floor evaluation request over fltlib communication port."
        )]
        // SAFETY: handle is open fltlib port; msg and reply point to contiguous initialized buffers.
        let hr = unsafe {
            FilterSendMessage(
                self.handle.as_raw_handle() as HANDLE,
                msg.as_ptr().cast(),
                in_len,
                (&mut reply as *mut DriverVerdictReplyWire).cast(),
                out_len,
                &mut returned,
            )
        };
        if hr != 0 {
            return Err(WindowsSensorError::Driver(format!(
                "FilterSendMessage failed on `{}` (0x{hr:08x})",
                self.port_name
            )));
        }
        if usize::try_from(returned).ok() != Some(std::mem::size_of::<DriverVerdictReplyWire>())
            || reply.header.magic != DRIVER_PROTOCOL_MAGIC
            || reply.header.version != DRIVER_PROTOCOL_VERSION
            || reply.header.message_kind != MSG_KIND_FLOOR_EVAL
        {
            return Err(WindowsSensorError::Driver(format!(
                "invalid DriverVerdictReplyWire header or length {returned} from `{}`",
                self.port_name
            )));
        }
        match reply.verdict {
            VERDICT_ALLOW_CODE => Ok(DriverFloorVerdict::NoFloorHit),
            VERDICT_DENY_CODE => Ok(DriverFloorVerdict::Matched {
                rule_id: "driver.kernel_floor".to_string(),
                verdict: FastVerdict::Deny,
            }),
            VERDICT_ASK_CODE => Ok(DriverFloorVerdict::Matched {
                rule_id: "driver.kernel_floor".to_string(),
                verdict: FastVerdict::StepUp,
            }),
            other => Err(WindowsSensorError::Driver(format!(
                "unsupported driver floor verdict code {other} from `{}`",
                self.port_name
            ))),
        }
    }
}
