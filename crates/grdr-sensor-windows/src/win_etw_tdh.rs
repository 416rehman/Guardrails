// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::mem::{offset_of, size_of};

use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_PROPERTY_INFO, EVENT_RECORD, PROPERTY_DATA_DESCRIPTOR,
    PropertyHasCustomSchema, PropertyStruct, TRACE_EVENT_INFO, TdhGetEventInformation,
    TdhGetProperty, TdhGetPropertySize,
};

use crate::etw::EtwDecoderId;
use crate::win_etw_tdh_mof::{
    DecodedEtwPayload, MofDecoder, apply_named_property, decode_fallback_user_data,
    decode_network_mof, decode_process_mof,
};

const MAX_TEI_BYTES: u32 = 65_536;
const MAX_TDH_PROPS: usize = 64;
const MAX_PROP_BYTES: u32 = 8_192;

type EventDecoder = fn(&EVENT_RECORD) -> DecodedEtwPayload;

pub(crate) fn event_decoder(id: EtwDecoderId) -> EventDecoder {
    match id {
        EtwDecoderId::KernelProcess => {
            |record| decode_event_record(record, Some(decode_process_mof))
        }
        EtwDecoderId::KernelNetwork => {
            |record| decode_event_record(record, Some(decode_network_mof))
        }
        EtwDecoderId::KernelFile
        | EtwDecoderId::KernelRegistry
        | EtwDecoderId::DnsClient
        | EtwDecoderId::PowerShellScriptBlock
        | EtwDecoderId::WfpDrop => |record| decode_event_record(record, None),
    }
}

fn decode_event_record(rec: &EVENT_RECORD, fallback: Option<MofDecoder>) -> DecodedEtwPayload {
    let pointer_size = if (rec.EventHeader.Flags & (EVENT_HEADER_FLAG_32_BIT_HEADER as u16)) != 0 {
        4
    } else {
        8
    };
    if let Some(decoded) = try_decode_with_tdh_api(rec) {
        return decoded;
    }
    let user_len = usize::from(rec.UserDataLength);
    if rec.UserData.is_null() || user_len == 0 {
        return DecodedEtwPayload::default();
    }
    #[allow(
        unsafe_code,
        reason = "Slice bounded ETW UserData buffer verified non-null with UserDataLength."
    )]
    // SAFETY: Verified rec.UserData is non-null and UserDataLength <= u16::MAX bytes.
    let user_bytes = unsafe { std::slice::from_raw_parts(rec.UserData as *const u8, user_len) };
    decode_fallback_user_data(
        fallback,
        rec.EventHeader.EventDescriptor.Id,
        pointer_size,
        user_bytes,
    )
    .unwrap_or_default()
}

fn try_decode_with_tdh_api(rec: &EVENT_RECORD) -> Option<DecodedEtwPayload> {
    let mut tei_size: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Query required TRACE_EVENT_INFO buffer size via TdhGetEventInformation."
    )]
    // SAFETY: rec is a valid EVENT_RECORD reference and tei_size points to a stack u32.
    let probe_rc = unsafe {
        TdhGetEventInformation(
            rec,
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut tei_size,
        )
    };
    if probe_rc != ERROR_INSUFFICIENT_BUFFER
        || usize::try_from(tei_size).ok()? < size_of::<TRACE_EVENT_INFO>()
        || tei_size > MAX_TEI_BYTES
    {
        return None;
    }
    let byte_len = usize::try_from(tei_size).ok()?;
    let word_len = byte_len.saturating_add(7) / 8;
    let mut aligned_buf = vec![0u64; word_len];
    let tei_ptr = aligned_buf.as_mut_ptr() as *mut TRACE_EVENT_INFO;
    #[allow(
        unsafe_code,
        reason = "Populate aligned TRACE_EVENT_INFO buffer via TdhGetEventInformation."
    )]
    // SAFETY: aligned_buf holds at least tei_size bytes with 8-byte alignment for TRACE_EVENT_INFO.
    let rc = unsafe { TdhGetEventInformation(rec, 0, std::ptr::null(), tei_ptr, &mut tei_size) };
    if rc != 0 {
        return None;
    }
    let actual_len = usize::try_from(tei_size).ok()?.min(byte_len);
    #[allow(
        unsafe_code,
        reason = "View populated TRACE_EVENT_INFO allocation cleanly as bounded slices."
    )]
    // SAFETY: aligned_buf was initialized up to actual_len bytes by TdhGetEventInformation.
    let (tei, raw_bytes) = unsafe {
        (
            &*tei_ptr,
            std::slice::from_raw_parts(aligned_buf.as_ptr() as *const u8, actual_len),
        )
    };

    let props_off = offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
    let fit_props = actual_len
        .saturating_sub(props_off)
        .checked_div(size_of::<EVENT_PROPERTY_INFO>())
        .unwrap_or(0);
    let count = usize::try_from(tei.TopLevelPropertyCount)
        .unwrap_or(0)
        .min(fit_props)
        .min(MAX_TDH_PROPS);
    #[allow(
        unsafe_code,
        reason = "Slice bounded EventPropertyInfoArray within verified TRACE_EVENT_INFO length."
    )]
    // SAFETY: props_off + count * size_of::<EVENT_PROPERTY_INFO>() <= actual_len.
    let props = unsafe { std::slice::from_raw_parts(tei.EventPropertyInfoArray.as_ptr(), count) };

    let mut out = DecodedEtwPayload {
        decoded_via_tdh: true,
        ..DecodedEtwPayload::default()
    };
    for prop in props {
        if (prop.Flags & (PropertyStruct | PropertyHasCustomSchema)) != 0 {
            continue;
        }
        let Some((name_str, name_utf16)) = read_tei_utf16_name(raw_bytes, prop.NameOffset) else {
            continue;
        };
        let desc = PROPERTY_DATA_DESCRIPTOR {
            PropertyName: name_utf16.as_ptr() as u64,
            ArrayIndex: u32::MAX,
            Reserved: 0,
        };
        let Some(prop_bytes) = read_tdh_property_bytes(rec, &desc) else {
            continue;
        };
        #[allow(
            unsafe_code,
            reason = "Read nonStructType metadata after checking PropertyStruct and PropertyHasCustomSchema are clear."
        )]
        // SAFETY: Verified non-struct and non-custom-schema property flags above.
        let (in_type, out_type) = unsafe {
            (
                prop.Anonymous1.nonStructType.InType,
                prop.Anonymous1.nonStructType.OutType,
            )
        };
        apply_named_property(&mut out, &name_str, in_type, out_type, &prop_bytes);
    }
    Some(out)
}

fn read_tei_utf16_name(tei_bytes: &[u8], name_offset: u32) -> Option<(String, Vec<u16>)> {
    let off = usize::try_from(name_offset).ok()?;
    let tail = tei_bytes.get(off..)?;
    let mut utf16 = Vec::with_capacity(32);
    for chunk in tail.as_chunks::<2>().0.iter().take(128) {
        let code = u16::from_le_bytes(*chunk);
        if code == 0 {
            break;
        }
        utf16.push(code);
    }
    if utf16.is_empty() {
        return None;
    }
    let name = String::from_utf16_lossy(&utf16);
    utf16.push(0);
    Some((name, utf16))
}

fn read_tdh_property_bytes(rec: &EVENT_RECORD, desc: &PROPERTY_DATA_DESCRIPTOR) -> Option<Vec<u8>> {
    let mut prop_size: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Query TDH property byte size using bounded EVENT_RECORD and descriptor."
    )]
    // SAFETY: rec and desc point to live structs with NUL-terminated UTF-16 name.
    let size_rc = unsafe { TdhGetPropertySize(rec, 0, std::ptr::null(), 1, desc, &mut prop_size) };
    if size_rc != 0 || prop_size == 0 || prop_size > MAX_PROP_BYTES {
        return None;
    }
    let len = usize::try_from(prop_size).ok()?;
    let mut buf = vec![0u8; len];
    #[allow(
        unsafe_code,
        reason = "Extract bounded TDH property payload bytes into owned buffer."
    )]
    // SAFETY: buf has exact byte capacity prop_size matching desc on live rec.
    let get_rc = unsafe {
        TdhGetProperty(
            rec,
            0,
            std::ptr::null(),
            1,
            desc,
            prop_size,
            buf.as_mut_ptr(),
        )
    };
    (get_rc == 0).then_some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win_etw_tdh_mof::{
        TAG_CLAIMED_PID, TAG_FILE_NAME, TAG_IMAGE_NAME, TAG_PARENT_PID, encode_synthetic_tlv,
    };

    #[test]
    fn windows_event_record_tdh_entrypoint_extracts_spoofed_claimed_pid() {
        let mut payload = encode_synthetic_tlv(&[
            (TAG_CLAIMED_PID, &1234u32.to_le_bytes()),
            (TAG_PARENT_PID, &444u32.to_le_bytes()),
            (TAG_IMAGE_NAME, b"cmd.exe"),
            (TAG_FILE_NAME, br"C:\Users\dev\.ssh\id_ed25519"),
        ]);
        let mut rec = EVENT_RECORD::default();
        rec.EventHeader.ProcessId = 9876;
        rec.EventHeader.EventDescriptor.Id = 12;
        rec.UserDataLength = u16::try_from(payload.len()).expect("len");
        rec.UserData = payload.as_mut_ptr().cast();

        let decoded = event_decoder(EtwDecoderId::KernelFile)(&rec);
        assert_eq!(decoded.claimed_pid, Some(1234));
        assert_ne!(decoded.claimed_pid, Some(rec.EventHeader.ProcessId));
        assert_eq!(
            decoded.build_target(EtwDecoderId::KernelFile, 12),
            r"C:\Users\dev\.ssh\id_ed25519"
        );
    }
}
