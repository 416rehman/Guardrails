// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Kernel-mode hook callbacks: `IRP_MJ_CREATE`, `IRP_MJ_SET_INFORMATION` (rename/delete/link),
//! `PsSetCreateProcessNotifyRoutineEx2` (create veto + exit cleanup), and WFP connect-v4
//! callout (hard block clearing `FWPS_RIGHT_ACTION_WRITE`).

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr::{NonNull, null_mut};

use grdr_windows_wire::driver_engine::HookDecision;
use grdr_windows_wire::driver_wire::{
    DRIVER_ACTION_ALL_FILES, DRIVER_ACTION_EXEC, DRIVER_ACTION_FILE_DELETE,
    DRIVER_ACTION_FILE_WRITE, DRIVER_ACTION_NET_CONNECT, DriverEventMessage, DriverFileSetInfoOp,
    DriverMessageKind, DriverProcessKey,
};
use wdk_sys::{GUID, HANDLE, NTSTATUS, PEPROCESS, PVOID, STATUS_ACCESS_DENIED, STATUS_SUCCESS};

use crate::config::REPLY_DEADLINE_MS;
use crate::core_state::WfpActionDecision;
use crate::kernel::ffi::{
    FILE_DISPOSITION_INFORMATION, FILE_DISPOSITION_INFORMATION_EX, FILE_LINK_INFORMATION,
    FILE_LINK_INFORMATION_EX, FILE_RENAME_INFORMATION, FILE_RENAME_INFORMATION_EX,
    FLT_FILE_NAME_NORMALIZED, FLT_FILE_NAME_QUERY_DEFAULT, FLT_PREOP_COMPLETE,
    FLT_PREOP_SUCCESS_NO_CALLBACK, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWPS_RIGHT_ACTION_WRITE,
    FileRenameOrLinkInfoHeader, FltCallbackData, FltFileNameInformation, FltGetFileNameInformation,
    FltGetRequestorProcess, FltGetRequestorProcessId, FltParseFileNameInformation,
    FltRelatedObjects, FltReleaseFileNameInformation, FwpsClassifyOut0, PsCreateNotifyInfo,
    PsGetCurrentProcess, PsGetCurrentProcessId, PsGetProcessCreateTimeQuadPart, nt_success,
};
use crate::kernel::port::send_event_sync;
use crate::kernel::runtime;

#[allow(
    unsafe_code,
    reason = "FltMgr IRP_MJ_CREATE pre-operation callback enforcing tracked-process floor and daemon verdicts."
)]
pub(crate) unsafe extern "system" fn pre_create_callback(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    completion_context: *mut PVOID,
) -> i32 {
    // SAFETY: Checks null pointers, skips kernel-mode requests and untracked host processes first.
    unsafe {
        if !completion_context.is_null() {
            *completion_context = null_mut();
        }
        if data.is_null() || (*data).requestor_mode == 0 {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        let actor = requestor_process_key(data);
        if !runtime().is_tracked_process(actor) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }

        let mut path_buf = [0u16; 260];
        let path_len = resolve_file_path(data, flt_objects, &mut path_buf);
        let target = path_buf.get(..path_len).unwrap_or(&[]);

        let query_daemon = runtime().with_core_shared(|core| core.should_query_daemon(actor));
        let daemon_reply = if query_daemon {
            let mut msg = DriverEventMessage::new(
                DriverMessageKind::FilePreCreate,
                REPLY_DEADLINE_MS,
                actor,
                actor.pid,
                DRIVER_ACTION_ALL_FILES,
                DriverFileSetInfoOp::None,
            );
            msg.set_primary_path_utf16(target);
            Some(send_event_sync(&msg, DriverMessageKind::FilePreCreate))
        } else {
            None
        };

        let decision = runtime().with_core_shared(|core| {
            core.evaluate_file_pre_create(actor, DRIVER_ACTION_ALL_FILES, target, daemon_reply)
        });
        if decision == HookDecision::Deny {
            (*data).io_status.__bindgen_anon_1.Status = STATUS_ACCESS_DENIED;
            (*data).io_status.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        FLT_PREOP_SUCCESS_NO_CALLBACK
    }
}

#[allow(
    unsafe_code,
    reason = "FltMgr IRP_MJ_SET_INFORMATION callback guarding rename, delete and hard-link paths."
)]
pub(crate) unsafe extern "system" fn pre_set_info_callback(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    completion_context: *mut PVOID,
) -> i32 {
    // SAFETY: Validates pointers and inspects source + destination paths only for tracked processes.
    unsafe {
        if !completion_context.is_null() {
            *completion_context = null_mut();
        }
        if data.is_null() || (*data).requestor_mode == 0 || (*data).iopb.is_null() {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        let raw_class = (*(*data).iopb).parameters.get(1).copied().unwrap_or(0);
        let info_class = u32::try_from(raw_class & 0xFFFF_FFFF).unwrap_or(0);
        let op = match info_class {
            FILE_RENAME_INFORMATION | FILE_RENAME_INFORMATION_EX => DriverFileSetInfoOp::Rename,
            FILE_DISPOSITION_INFORMATION | FILE_DISPOSITION_INFORMATION_EX => {
                DriverFileSetInfoOp::Delete
            }
            FILE_LINK_INFORMATION | FILE_LINK_INFORMATION_EX => DriverFileSetInfoOp::HardLink,
            _ => return FLT_PREOP_SUCCESS_NO_CALLBACK,
        };

        let actor = requestor_process_key(data);
        if !runtime().is_tracked_process(actor) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }

        let mut src_buf = [0u16; 260];
        let src_len = resolve_file_path(data, flt_objects, &mut src_buf);
        let source = src_buf.get(..src_len).unwrap_or(&[]);

        let mut dst_buf = [0u16; 260];
        let dst_len = if matches!(
            op,
            DriverFileSetInfoOp::Rename | DriverFileSetInfoOp::HardLink
        ) {
            extract_set_info_destination(data, &mut dst_buf)
        } else {
            0
        };
        let dest = dst_buf.get(..dst_len).unwrap_or(&[]);

        let action_mask = match op {
            DriverFileSetInfoOp::Delete => DRIVER_ACTION_FILE_DELETE,
            DriverFileSetInfoOp::Rename => DRIVER_ACTION_FILE_WRITE | DRIVER_ACTION_FILE_DELETE,
            DriverFileSetInfoOp::HardLink => DRIVER_ACTION_FILE_WRITE,
            DriverFileSetInfoOp::None => return FLT_PREOP_SUCCESS_NO_CALLBACK,
        };
        let query_daemon = runtime().with_core_shared(|core| core.should_query_daemon(actor));
        let daemon_reply = if query_daemon {
            let mut msg = DriverEventMessage::new(
                DriverMessageKind::FileSetInfo,
                REPLY_DEADLINE_MS,
                actor,
                actor.pid,
                action_mask,
                op,
            );
            msg.set_primary_path_utf16(source);
            msg.set_secondary_path_utf16(dest);
            Some(send_event_sync(&msg, DriverMessageKind::FileSetInfo))
        } else {
            None
        };

        let decision = runtime().with_core_shared(|core| {
            core.evaluate_file_set_info(actor, op, source, dest, daemon_reply)
        });
        if decision == HookDecision::Deny {
            (*data).io_status.__bindgen_anon_1.Status = STATUS_ACCESS_DENIED;
            (*data).io_status.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        FLT_PREOP_SUCCESS_NO_CALLBACK
    }
}

#[allow(
    unsafe_code,
    reason = "PsSetCreateProcessNotifyRoutineEx2 callback handles process creation veto and exit cleanup."
)]
pub(crate) unsafe extern "system" fn process_notify_ex2(
    process: PEPROCESS,
    process_id: HANDLE,
    create_info: *mut PsCreateNotifyInfo,
) {
    // SAFETY: Handles exit cleanup on null create_info; checks tracked actor on creation.
    unsafe {
        let target_pid = u32::try_from(process_id as usize).unwrap_or(0);
        if create_info.is_null() {
            let create_time = process_create_time_100ns(process);
            let exiting = DriverProcessKey::new(target_pid, create_time);
            runtime().remove_tracked_process(exiting);
            return;
        }

        let actor_pid = u32::try_from(PsGetCurrentProcessId() as usize).unwrap_or(0);
        let actor_time = process_create_time_100ns(PsGetCurrentProcess());
        let actor = DriverProcessKey::new(actor_pid, actor_time);
        if !runtime().is_tracked_process(actor) {
            return;
        }

        let mut img_buf = [0u16; 260];
        let img_len = copy_unicode_string((*create_info).image_file_name, &mut img_buf);
        let image = img_buf.get(..img_len).unwrap_or(&[]);

        let query_daemon = runtime().with_core_shared(|core| core.should_query_daemon(actor));
        let daemon_reply = if query_daemon {
            let mut msg = DriverEventMessage::new(
                DriverMessageKind::ProcessCreate,
                REPLY_DEADLINE_MS,
                actor,
                target_pid,
                DRIVER_ACTION_EXEC,
                DriverFileSetInfoOp::None,
            );
            msg.set_primary_path_utf16(image);
            Some(send_event_sync(&msg, DriverMessageKind::ProcessCreate))
        } else {
            None
        };

        let decision = runtime()
            .with_core_shared(|core| core.evaluate_process_create(actor, image, daemon_reply));
        if decision == HookDecision::Deny {
            (*create_info).creation_status = STATUS_ACCESS_DENIED;
        }
    }
}

#[allow(
    unsafe_code,
    reason = "WFP connect-v4 classify callback enforces hard block by clearing FWPS_RIGHT_ACTION_WRITE."
)]
pub(crate) unsafe extern "system" fn wfp_connect_classify(
    _in_fixed_values: *const c_void,
    _in_meta_values: *const c_void,
    _layer_data: *mut c_void,
    _classify_context: *const c_void,
    _filter: *const c_void,
    _flow_context: u64,
    classify_out: *mut FwpsClassifyOut0,
) {
    // SAFETY: Validates classify_out pointer; clears FWPS_RIGHT_ACTION_WRITE on hard block.
    unsafe {
        if classify_out.is_null() {
            return;
        }
        let actor_pid = u32::try_from(PsGetCurrentProcessId() as usize).unwrap_or(0);
        let actor_time = process_create_time_100ns(PsGetCurrentProcess());
        let actor = DriverProcessKey::new(actor_pid, actor_time);
        if !runtime().is_tracked_process(actor) {
            (*classify_out).action_type = FWP_ACTION_PERMIT;
            return;
        }

        let query_daemon = runtime().with_core_shared(|core| core.should_query_daemon(actor));
        let daemon_reply = if query_daemon {
            let msg = DriverEventMessage::new(
                DriverMessageKind::WfpConnect,
                REPLY_DEADLINE_MS,
                actor,
                actor.pid,
                DRIVER_ACTION_NET_CONNECT,
                DriverFileSetInfoOp::None,
            );
            Some(send_event_sync(&msg, DriverMessageKind::WfpConnect))
        } else {
            None
        };

        match runtime().with_core_shared(|core| core.evaluate_wfp_connect(actor, daemon_reply)) {
            WfpActionDecision::BlockHard => {
                (*classify_out).action_type = FWP_ACTION_BLOCK;
                (*classify_out).rights &= !FWPS_RIGHT_ACTION_WRITE;
            }
            WfpActionDecision::Permit => {
                (*classify_out).action_type = FWP_ACTION_PERMIT;
            }
        }
    }
}

#[allow(
    unsafe_code,
    reason = "WFP callout notify callback required by FwpsCalloutRegister1."
)]
pub(crate) unsafe extern "system" fn wfp_callout_notify(
    _notify_type: u32,
    _filter_key: *const GUID,
    _filter: *mut c_void,
) -> NTSTATUS {
    STATUS_SUCCESS
}

#[allow(
    unsafe_code,
    reason = "Query requestor PID and creation timestamp for FltCallbackData."
)]
unsafe fn requestor_process_key(data: *mut FltCallbackData) -> DriverProcessKey {
    // SAFETY: FltGetRequestorProcessId and FltGetRequestorProcess accept valid FltCallbackData.
    unsafe {
        let pid = FltGetRequestorProcessId(data);
        let proc = FltGetRequestorProcess(data);
        let create_time = process_create_time_100ns(proc);
        DriverProcessKey::new(pid, create_time)
    }
}

#[allow(
    unsafe_code,
    reason = "Read process creation time in 100ns intervals from EPROCESS."
)]
unsafe fn process_create_time_100ns(process: PEPROCESS) -> u64 {
    if process.is_null() {
        return 0;
    }
    // SAFETY: process pointer is non-null kernel EPROCESS owned by the callback frame.
    let quad = unsafe { PsGetProcessCreateTimeQuadPart(process) };
    u64::try_from(quad).unwrap_or(0)
}

#[allow(
    unsafe_code,
    reason = "Query normalized file name via FltGetFileNameInformation with FileObject fallback."
)]
unsafe fn resolve_file_path(
    data: *mut FltCallbackData,
    flt_objects: *const FltRelatedObjects,
    out: &mut [u16; 260],
) -> usize {
    // SAFETY: Releases FltFileNameInformation on success; falls back to FileObject.FileName.
    unsafe {
        let mut name_info_raw = MaybeUninit::<*mut FltFileNameInformation>::uninit();
        let status = FltGetFileNameInformation(
            data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            name_info_raw.as_mut_ptr(),
        );
        let name_info = if nt_success(status) {
            NonNull::new(name_info_raw.assume_init())
        } else {
            None
        };
        if let Some(mut name_info) = name_info {
            let _ = FltParseFileNameInformation(name_info.as_ptr());
            let len = copy_unicode_string(&mut name_info.as_mut().name, out);
            FltReleaseFileNameInformation(name_info.as_ptr());
            return len;
        }
        if !flt_objects.is_null() && !(*flt_objects).file_object.is_null() {
            let fo = (*flt_objects).file_object;
            return copy_unicode_string(&mut (*fo).file_name, out);
        }
        0
    }
}

#[allow(
    unsafe_code,
    reason = "Extract destination UTF-16 path from FILE_RENAME_INFORMATION or FILE_LINK_INFORMATION."
)]
unsafe fn extract_set_info_destination(data: *mut FltCallbackData, out: &mut [u16; 260]) -> usize {
    // SAFETY: Checks InfoBuffer pointer and Length before reading destination UTF-16 slice.
    unsafe {
        if (*data).iopb.is_null() {
            return 0;
        }
        let buf_len = (*(*data).iopb).parameters.first().copied().unwrap_or(0);
        let raw_ptr = (*(*data).iopb).parameters.get(5).copied().unwrap_or(0);
        let info_ptr = raw_ptr as *const FileRenameOrLinkInfoHeader;
        let header_min = core::mem::size_of::<FileRenameOrLinkInfoHeader>();
        if info_ptr.is_null() || buf_len < header_min {
            return 0;
        }
        let name_bytes = usize::try_from((*info_ptr).file_name_length).unwrap_or(0);
        let available =
            buf_len.saturating_sub(core::mem::offset_of!(FileRenameOrLinkInfoHeader, file_name));
        let capped_bytes = name_bytes.min(available) & !1usize;
        let units = (capped_bytes / 2).min(259);
        let src = core::slice::from_raw_parts((*info_ptr).file_name.as_ptr(), units);
        if let Some(dst) = out.get_mut(..units) {
            dst.copy_from_slice(src);
            return units;
        }
        0
    }
}

#[allow(
    unsafe_code,
    reason = "Copy kernel UNICODE_STRING into bounded UTF-16 stack buffer."
)]
unsafe fn copy_unicode_string(src: *mut wdk_sys::UNICODE_STRING, out: &mut [u16; 260]) -> usize {
    if src.is_null() {
        return 0;
    }
    // SAFETY: Validates non-null Buffer and bounds unit count to out.len() - 1.
    unsafe {
        let us = &*src;
        if us.Buffer.is_null() || us.Length == 0 {
            return 0;
        }
        let units = usize::from(us.Length / 2).min(259);
        let slice = core::slice::from_raw_parts(us.Buffer, units);
        if let Some(dst) = out.get_mut(..units) {
            dst.copy_from_slice(slice);
            return units;
        }
        0
    }
}
