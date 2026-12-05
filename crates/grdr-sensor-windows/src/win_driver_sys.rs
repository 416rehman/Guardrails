// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::{null, null_mut};
use std::time::Instant;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::InstallableFileSystems::{
    FilterConnectCommunicationPort, FilterSendMessage,
};

use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_windows_wire::driver_wire::{
    DRIVER_FLOOR_EVAL_FIXED_BODY_BYTES, DRIVER_PROTOCOL_HEADER_BYTES,
    DRIVER_TRACKED_PID_SYNC_BYTES, DRIVER_VERDICT_REPLY_BYTES, DriverMessageKind, DriverProcessKey,
    DriverTrackedPidOp, DriverVerdictReply, DriverWireVerdict, FloorPatternWire,
    FloorTableSyncMessage, TrackedPidSyncMessage, encode_floor_eval_request,
};

use crate::WindowsSensorError;
use crate::driver_seam::{DriverConnectionState, DriverFloorVerdict};
use crate::sensor_limits::windows_sensor_limits;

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
        let limits = windows_sensor_limits()?;
        let total = DRIVER_PROTOCOL_HEADER_BYTES
            .saturating_add(DRIVER_FLOOR_EVAL_FIXED_BODY_BYTES)
            .saturating_add(agent.len())
            .saturating_add(target.len());
        let mut msg = vec![0u8; total];
        let written = encode_floor_eval_request(
            limits.driver_reply_deadline_ms,
            action.bit(),
            agent,
            target,
            &mut msg,
        )
        .map_err(|err| WindowsSensorError::Driver(err.to_string()))?;
        let slice = msg
            .get(..written)
            .ok_or_else(|| WindowsSensorError::Driver("encoded floor eval slice".to_string()))?;
        let verdict = self.send_checked(slice, DriverMessageKind::FloorVerdict)?;
        match verdict {
            DriverWireVerdict::Allow => Ok(DriverFloorVerdict::NoFloorHit),
            DriverWireVerdict::Deny => Ok(DriverFloorVerdict::Matched {
                rule_id: "driver.kernel_floor".to_string(),
                verdict: FastVerdict::Deny,
            }),
            DriverWireVerdict::Ask => Ok(DriverFloorVerdict::Matched {
                rule_id: "driver.kernel_floor".to_string(),
                verdict: FastVerdict::StepUp,
            }),
        }
    }

    pub(crate) fn sync_tracked_process(
        &self,
        key: DriverProcessKey,
        op: DriverTrackedPidOp,
    ) -> Result<(), WindowsSensorError> {
        let limits = windows_sensor_limits()?;
        let msg = TrackedPidSyncMessage::new(limits.driver_reply_deadline_ms, key, op, 0);
        let mut buf = [0u8; DRIVER_TRACKED_PID_SYNC_BYTES];
        let written = msg
            .encode_le(&mut buf)
            .map_err(|err| WindowsSensorError::Driver(err.to_string()))?;
        let slice = buf
            .get(..written)
            .ok_or_else(|| WindowsSensorError::Driver("tracked pid sync slice".to_string()))?;
        let verdict = self.send_checked(slice, DriverMessageKind::TrackedPidSync)?;
        if verdict != DriverWireVerdict::Allow {
            return Err(WindowsSensorError::Driver(format!(
                "kernel driver rejected tracked-process sync on `{}`",
                self.port_name
            )));
        }
        Ok(())
    }

    pub(crate) fn sync_floor_table(
        &self,
        generation: u32,
        patterns: &[FloorPatternWire],
    ) -> Result<(), WindowsSensorError> {
        let limits = windows_sensor_limits()?;
        let msg = FloorTableSyncMessage::from_patterns(
            limits.driver_reply_deadline_ms,
            generation,
            patterns,
        )
        .map_err(|err| WindowsSensorError::Driver(err.to_string()))?;
        let mut buf = vec![0u8; msg.encoded_len()];
        let written = msg
            .encode_le(&mut buf)
            .map_err(|err| WindowsSensorError::Driver(err.to_string()))?;
        let slice = buf
            .get(..written)
            .ok_or_else(|| WindowsSensorError::Driver("floor table sync slice".to_string()))?;
        let verdict = self.send_checked(slice, DriverMessageKind::FloorTableSync)?;
        if verdict != DriverWireVerdict::Allow {
            return Err(WindowsSensorError::Driver(format!(
                "kernel driver rejected floor-table sync generation {generation} on `{}`",
                self.port_name
            )));
        }
        Ok(())
    }

    fn send_checked(
        &self,
        payload: &[u8],
        expected_kind: DriverMessageKind,
    ) -> Result<DriverWireVerdict, WindowsSensorError> {
        let limits = windows_sensor_limits()?;
        let in_len = u32::try_from(payload.len()).map_err(|_| {
            WindowsSensorError::Driver("driver message length overflow".to_string())
        })?;
        let mut reply_buf = [0u8; DRIVER_VERDICT_REPLY_BYTES];
        let out_len = u32::try_from(reply_buf.len()).unwrap_or(32);
        let mut returned: u32 = 0;
        let started = Instant::now();

        #[allow(
            unsafe_code,
            reason = "Send fixed-header request over fltlib communication port and read bounded reply."
        )]
        // SAFETY: handle is open fltlib port; payload and reply_buf point to contiguous buffers.
        let hr = unsafe {
            FilterSendMessage(
                self.handle.as_raw_handle() as HANDLE,
                payload.as_ptr().cast(),
                in_len,
                reply_buf.as_mut_ptr().cast(),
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
        let elapsed_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        let returned_len = usize::try_from(returned).map_err(|_| {
            WindowsSensorError::Driver(format!(
                "invalid reply byte count {returned} from `{}`",
                self.port_name
            ))
        })?;
        let reply_slice = reply_buf.get(..returned_len).ok_or_else(|| {
            WindowsSensorError::Driver(format!(
                "reply byte count {returned} exceeded reply buffer on `{}`",
                self.port_name
            ))
        })?;
        let reply = DriverVerdictReply::decode_le(reply_slice).map_err(|err| {
            WindowsSensorError::Driver(format!(
                "malformed driver reply from `{}`: {err}",
                self.port_name
            ))
        })?;
        reply
            .validate_reply(
                expected_kind,
                limits.driver_reply_deadline_max_ms,
                elapsed_ms,
            )
            .map_err(|err| {
                WindowsSensorError::Driver(format!(
                    "rejected driver reply from `{}`: {err}",
                    self.port_name
                ))
            })
    }
}
