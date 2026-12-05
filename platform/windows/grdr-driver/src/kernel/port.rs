// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! SYSTEM-only FltMgr communication port (`\<Namespace>DriverPort`): single LocalSystem client,
//! rundown-protected `FltSendMessage` with deadline validation, and daemon control message
//! dispatch (`TRACKED_PID_SYNC`, `FLOOR_TABLE_SYNC`, `FLOOR_VERDICT`).

use core::mem::{MaybeUninit, size_of};
use core::ptr::{NonNull, null_mut};

use grdr_windows_wire::driver_engine::DaemonReplyOutcome;
use grdr_windows_wire::driver_wire::{
    DRIVER_VERDICT_REPLY_BYTES, DriverEventMessage, DriverMessageKind, DriverVerdictReply,
};
use wdk_sys::{
    ACL, LARGE_INTEGER, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, OBJECT_ATTRIBUTES,
    PVOID, SECURITY_DESCRIPTOR, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL,
    STATUS_CONNECTION_ACTIVE, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_PORT_DISCONNECTED, STATUS_SUCCESS, ULONG, UNICODE_STRING,
};

use crate::config::{PORT_NAME_UTF16, REPLY_DEADLINE_MAX_MS, REPLY_DEADLINE_MS};
use crate::core_state::ConnectReject;
use crate::kernel::ffi::{
    ACL_REVISION, ExAcquireFastMutex, ExAcquireRundownProtection, ExAllocatePool2, ExFreePool,
    ExFreePoolWithTag, ExReInitializeRundownProtection, ExReleaseFastMutex,
    ExReleaseRundownProtection, ExWaitForRundownProtectionRelease, FLT_PORT_ALL_ACCESS,
    FltCloseClientPort, FltCloseCommunicationPort, FltCreateCommunicationPort, FltSendMessage,
    GRDR_POOL_TAG, KeQueryInterruptTime, PFLT_PORT, POOL_FLAG_PAGED, PsDereferencePrimaryToken,
    PsGetCurrentProcess, PsGetCurrentProcessId, PsReferencePrimaryToken, RtlAddAccessAllowedAce,
    RtlCreateAcl, RtlCreateSecurityDescriptor, RtlEqualSid, RtlLengthSid,
    RtlSetDaclSecurityDescriptor, SECURITY_DESCRIPTOR_REVISION, SeExports, SeQueryInformationToken,
    TOKEN_USER_CLASS, TokenUserMinimal, nt_success,
};
use crate::kernel::runtime;

#[allow(
    unsafe_code,
    reason = "Create LocalSystem-only FltMgr communication port allowing one daemon client."
)]
pub(crate) unsafe fn create_server_port() -> NTSTATUS {
    // SAFETY: Builds paged LocalSystem-only DACL, creates port with max_connections = 1, frees DACL.
    unsafe {
        let mut sd: SECURITY_DESCRIPTOR = core::mem::zeroed();
        let mut dacl: *mut ACL = null_mut();
        let status = build_system_only_sd(&mut sd, &mut dacl);
        if !nt_success(status) {
            return status;
        }
        let chars = PORT_NAME_UTF16.len().saturating_sub(1);
        let mut port_name = UNICODE_STRING {
            Length: u16::try_from(chars.saturating_mul(2)).unwrap_or(0),
            MaximumLength: u16::try_from(PORT_NAME_UTF16.len().saturating_mul(2)).unwrap_or(0),
            Buffer: PORT_NAME_UTF16.as_ptr().cast_mut(),
        };
        let mut oa: OBJECT_ATTRIBUTES = core::mem::zeroed();
        oa.Length = u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(48);
        oa.ObjectName = &mut port_name;
        oa.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
        oa.SecurityDescriptor = (&mut sd as *mut SECURITY_DESCRIPTOR).cast();

        let rt = runtime();
        let port_status = FltCreateCommunicationPort(
            rt.filter_handle,
            &mut rt.server_port,
            &mut oa,
            null_mut(),
            Some(connect_notify),
            Some(disconnect_notify),
            Some(message_notify),
            1,
        );
        if !dacl.is_null() {
            ExFreePoolWithTag(dacl.cast(), GRDR_POOL_TAG);
        }
        port_status
    }
}

#[allow(unsafe_code, reason = "Close FltMgr server port during driver unload.")]
pub(crate) unsafe fn close_server_port() {
    // SAFETY: Called once during GrdrFilterUnload after disconnecting client port.
    unsafe {
        disconnect_notify(null_mut());
        let rt = runtime();
        if !rt.server_port.is_null() {
            FltCloseCommunicationPort(rt.server_port);
            rt.server_port = null_mut();
        }
    }
}

#[allow(
    unsafe_code,
    reason = "Send bounded DriverEventMessage to connected daemon under EX_RUNDOWN_REF."
)]
pub(crate) unsafe fn send_event_sync(
    msg: &DriverEventMessage,
    expected_kind: DriverMessageKind,
) -> DaemonReplyOutcome {
    // SAFETY: Acquires rundown protection around FltSendMessage and validates reply layout/deadline.
    unsafe {
        let rt = runtime();
        if ExAcquireRundownProtection(&mut rt.client_rundown) == 0 {
            return DaemonReplyOutcome::Disconnected;
        }
        let mut local_port = rt.client_port;
        if local_port.is_null() {
            ExReleaseRundownProtection(&mut rt.client_rundown);
            return DaemonReplyOutcome::Disconnected;
        }

        let mut send_buf = [0u8; 1200];
        let Ok(send_len) = msg.encode_le(&mut send_buf) else {
            ExReleaseRundownProtection(&mut rt.client_rundown);
            return DaemonReplyOutcome::TimeoutOrMalformed;
        };
        let mut reply_buf = [0u8; DRIVER_VERDICT_REPLY_BYTES];
        let mut reply_len = u32::try_from(reply_buf.len()).unwrap_or(32);
        let mut timeout: LARGE_INTEGER = core::mem::zeroed();
        timeout.QuadPart = i64::from(REPLY_DEADLINE_MS)
            .saturating_mul(10_000)
            .saturating_neg();

        let started_100ns = KeQueryInterruptTime();
        let status = FltSendMessage(
            rt.filter_handle,
            &mut local_port,
            send_buf.as_mut_ptr().cast(),
            u32::try_from(send_len).unwrap_or(0),
            reply_buf.as_mut_ptr().cast(),
            &mut reply_len,
            &timeout,
        );
        let finished_100ns = KeQueryInterruptTime();
        ExReleaseRundownProtection(&mut rt.client_rundown);

        if status == STATUS_PORT_DISCONNECTED {
            return DaemonReplyOutcome::Disconnected;
        }
        if !nt_success(status) {
            return DaemonReplyOutcome::TimeoutOrMalformed;
        }
        let elapsed_ms = u32::try_from(finished_100ns.saturating_sub(started_100ns) / 10_000)
            .unwrap_or(u32::MAX);
        let len_usize = usize::try_from(reply_len).unwrap_or(0);
        let Some(slice) = reply_buf.get(..len_usize) else {
            return DaemonReplyOutcome::TimeoutOrMalformed;
        };
        let Ok(reply) = DriverVerdictReply::decode_le(slice) else {
            return DaemonReplyOutcome::TimeoutOrMalformed;
        };
        match reply.validate_reply(expected_kind, REPLY_DEADLINE_MAX_MS, elapsed_ms) {
            Ok(verdict) => DaemonReplyOutcome::Verdict(verdict),
            Err(_) => DaemonReplyOutcome::TimeoutOrMalformed,
        }
    }
}

#[allow(
    unsafe_code,
    reason = "Build SYSTEM-only SECURITY_DESCRIPTOR granting FLT_PORT_ALL_ACCESS to LocalSystem."
)]
unsafe fn build_system_only_sd(
    sd_out: *mut SECURITY_DESCRIPTOR,
    dacl_out: *mut *mut ACL,
) -> NTSTATUS {
    // SAFETY: Checks SeExports and LocalSystem SID pointers before creating ACL in paged pool.
    unsafe {
        *dacl_out = null_mut();
        if SeExports.is_null() || (*SeExports).se_local_system_sid.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let sid = (*SeExports).se_local_system_sid;
        let status = RtlCreateSecurityDescriptor(sd_out, SECURITY_DESCRIPTOR_REVISION);
        if !nt_success(status) {
            return status;
        }
        let sid_len = RtlLengthSid(sid);
        let acl_len = u32::try_from(size_of::<ACL>())
            .unwrap_or(8)
            .saturating_add(12)
            .saturating_add(sid_len);
        let dacl = ExAllocatePool2(
            POOL_FLAG_PAGED,
            usize::try_from(acl_len).unwrap_or(0),
            GRDR_POOL_TAG,
        )
        .cast::<ACL>();
        if dacl.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let s1 = RtlCreateAcl(dacl, acl_len, ACL_REVISION);
        if !nt_success(s1) {
            ExFreePoolWithTag(dacl.cast(), GRDR_POOL_TAG);
            return s1;
        }
        let s2 = RtlAddAccessAllowedAce(dacl, ACL_REVISION, FLT_PORT_ALL_ACCESS, sid);
        if !nt_success(s2) {
            ExFreePoolWithTag(dacl.cast(), GRDR_POOL_TAG);
            return s2;
        }
        let s3 = RtlSetDaclSecurityDescriptor(sd_out, 1, dacl, 0);
        if !nt_success(s3) {
            ExFreePoolWithTag(dacl.cast(), GRDR_POOL_TAG);
            return s3;
        }
        *dacl_out = dacl;
        STATUS_SUCCESS
    }
}

#[allow(
    unsafe_code,
    reason = "Verify communication port caller holds the LocalSystem primary token SID."
)]
unsafe fn caller_is_local_system() -> bool {
    // SAFETY: References and dereferences primary token, freeing SeQueryInformationToken pool buffer.
    unsafe {
        if SeExports.is_null() || (*SeExports).se_local_system_sid.is_null() {
            return false;
        }
        let token = PsReferencePrimaryToken(PsGetCurrentProcess());
        if token.is_null() {
            return false;
        }
        let mut token_user_raw = MaybeUninit::<PVOID>::uninit();
        let status = SeQueryInformationToken(token, TOKEN_USER_CLASS, token_user_raw.as_mut_ptr());
        let token_user = if nt_success(status) {
            NonNull::new(token_user_raw.assume_init().cast::<TokenUserMinimal>())
        } else {
            None
        };
        let is_system = match token_user {
            Some(user) => {
                let eq = RtlEqualSid(user.as_ref().sid, (*SeExports).se_local_system_sid) != 0;
                ExFreePool(user.as_ptr().cast());
                eq
            }
            None => false,
        };
        PsDereferencePrimaryToken(token);
        is_system
    }
}

#[allow(
    unsafe_code,
    reason = "FltMgr connect callback enforces single LocalSystem daemon session."
)]
unsafe extern "system" fn connect_notify(
    client_port: PFLT_PORT,
    _server_port_cookie: PVOID,
    _connection_context: PVOID,
    _size_of_context: ULONG,
    connection_cookie: *mut PVOID,
) -> NTSTATUS {
    // SAFETY: Serializes connection registration with connect_lock and verifies LocalSystem SID.
    unsafe {
        if !connection_cookie.is_null() {
            *connection_cookie = null_mut();
        }
        let is_system = caller_is_local_system();
        let daemon_pid = u32::try_from(PsGetCurrentProcessId() as usize).unwrap_or(0);
        let rt = runtime();
        ExAcquireFastMutex(&mut rt.connect_lock);
        if !rt.client_port.is_null() {
            ExReleaseFastMutex(&mut rt.connect_lock);
            return STATUS_CONNECTION_ACTIVE;
        }
        let connect_res =
            rt.with_core_exclusive(|core| core.on_client_connect(is_system, daemon_pid));
        match connect_res {
            Ok(()) => {
                ExReInitializeRundownProtection(&mut rt.client_rundown);
                rt.client_port = client_port;
                ExReleaseFastMutex(&mut rt.connect_lock);
                STATUS_SUCCESS
            }
            Err(ConnectReject::NotLocalSystem) => {
                ExReleaseFastMutex(&mut rt.connect_lock);
                STATUS_ACCESS_DENIED
            }
            Err(ConnectReject::AlreadyConnected) => {
                ExReleaseFastMutex(&mut rt.connect_lock);
                STATUS_CONNECTION_ACTIVE
            }
            Err(ConnectReject::InvalidDaemonPid | ConnectReject::DriverInactive) => {
                ExReleaseFastMutex(&mut rt.connect_lock);
                STATUS_INVALID_PARAMETER
            }
        }
    }
}

#[allow(
    unsafe_code,
    reason = "FltMgr disconnect callback waits for in-flight sends via EX_RUNDOWN_REF."
)]
unsafe extern "system" fn disconnect_notify(_connection_cookie: PVOID) {
    // SAFETY: Drains rundown protection before calling FltCloseClientPort.
    unsafe {
        let rt = runtime();
        ExAcquireFastMutex(&mut rt.connect_lock);
        let mut port = rt.client_port;
        rt.client_port = null_mut();
        ExWaitForRundownProtectionRelease(&mut rt.client_rundown);
        if !port.is_null() {
            FltCloseClientPort(rt.filter_handle, &mut port);
        }
        rt.with_core_exclusive(|core| core.on_client_disconnect());
        ExReleaseFastMutex(&mut rt.connect_lock);
    }
}

#[allow(
    unsafe_code,
    reason = "FltMgr message callback dispatches daemon sync and floor requests safely."
)]
unsafe extern "system" fn message_notify(
    _port_cookie: PVOID,
    input_buffer: PVOID,
    input_buffer_length: ULONG,
    output_buffer: PVOID,
    output_buffer_length: ULONG,
    return_output_buffer_length: *mut ULONG,
) -> NTSTATUS {
    // SAFETY: Validates non-null input/output buffers and lengths before slicing.
    unsafe {
        if !return_output_buffer_length.is_null() {
            *return_output_buffer_length = 0;
        }
        if input_buffer.is_null() || input_buffer_length == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let in_len = usize::try_from(input_buffer_length).unwrap_or(0);
        let input = core::slice::from_raw_parts(input_buffer.cast::<u8>(), in_len);
        let reply = match runtime().with_core_exclusive(|core| core.handle_daemon_message(input)) {
            Ok(reply) => reply,
            Err(_) => return STATUS_INVALID_PARAMETER,
        };
        if output_buffer.is_null()
            || usize::try_from(output_buffer_length).unwrap_or(0) < DRIVER_VERDICT_REPLY_BYTES
        {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let out_slice =
            core::slice::from_raw_parts_mut(output_buffer.cast::<u8>(), DRIVER_VERDICT_REPLY_BYTES);
        match reply.encode_le(out_slice) {
            Ok(written) => {
                if !return_output_buffer_length.is_null() {
                    *return_output_buffer_length = u32::try_from(written).unwrap_or(0);
                }
                STATUS_SUCCESS
            }
            Err(_) => STATUS_INVALID_PARAMETER,
        }
    }
}
