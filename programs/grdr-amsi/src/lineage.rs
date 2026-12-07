// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
use std::sync::atomic::AtomicU64;

use grdr_windows_wire::amsi_lineage::{
    AMSI_LINEAGE_SLOT_WORDS, LineageTable, ProcessInstance, lineage_table_bytes,
};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Memory::{
    FILE_MAP_READ, MEMORY_BASIC_INFORMATION, MapViewOfFile, OpenFileMappingW, UnmapViewOfFile,
    VirtualQuery,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessTimes,
};

use crate::registry::wide;

/// This process as an instance: its id and creation time.
pub(crate) fn current_process_instance() -> Option<ProcessInstance> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    #[allow(unsafe_code, reason = "Read the creation time of this process.")]
    // SAFETY: GetCurrentProcess is a pseudo-handle and every out-pointer is a stack FILETIME.
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return None;
    }
    #[allow(unsafe_code, reason = "Read the id of this process.")]
    // SAFETY: GetCurrentProcessId has no preconditions.
    let pid = unsafe { GetCurrentProcessId() };
    Some(ProcessInstance {
        pid,
        creation_time_100ns: filetime_ticks(creation),
    })
}

fn filetime_ticks(time: FILETIME) -> u64 {
    let mut bytes = [0u8; 8];
    let (low, high) = bytes.split_at_mut(4);
    low.copy_from_slice(&time.dwLowDateTime.to_le_bytes());
    high.copy_from_slice(&time.dwHighDateTime.to_le_bytes());
    u64::from_le_bytes(bytes)
}

/// True when the daemon's shared table marks this exact process instance as part of an agent
/// lineage. A missing or undersized mapping answers false, which makes the provider skip
/// the process.
pub(crate) fn process_in_agent_lineage(
    map_name: &str,
    slots: usize,
    instance: ProcessInstance,
) -> bool {
    let Some(table_bytes) = lineage_table_bytes(slots) else {
        return false;
    };
    let name_w = wide(map_name);
    #[allow(
        unsafe_code,
        reason = "Open the daemon's read-only lineage table section."
    )]
    // SAFETY: name_w is NUL-terminated UTF-16.
    let raw = unsafe { OpenFileMappingW(FILE_MAP_READ, 0, name_w.as_ptr()) };
    if raw.is_null() {
        return false;
    }
    #[allow(
        unsafe_code,
        reason = "Wrap the section HANDLE in an RAII OwnedHandle."
    )]
    // SAFETY: raw was verified non-null immediately above.
    let _mapping = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
    #[allow(unsafe_code, reason = "Map the lineage table read-only.")]
    // SAFETY: raw is a live section handle opened for read access.
    let view = unsafe { MapViewOfFile(raw, FILE_MAP_READ, 0, 0, table_bytes) };
    if view.Value.is_null() {
        return false;
    }
    let mut info = MEMORY_BASIC_INFORMATION::default();
    #[allow(
        unsafe_code,
        reason = "Confirm the mapped region covers the whole table."
    )]
    // SAFETY: view.Value is a mapped address and info is a correctly sized stack struct.
    let queried = unsafe {
        VirtualQuery(
            view.Value,
            &mut info,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    let covered = queried == std::mem::size_of::<MEMORY_BASIC_INFORMATION>()
        && info.RegionSize >= table_bytes;
    let marked = covered && {
        let words = slots.saturating_mul(AMSI_LINEAGE_SLOT_WORDS);
        #[allow(
            unsafe_code,
            reason = "Read the table words of the verified mapped region atomically."
        )]
        // SAFETY: the page-aligned region holds at least table_bytes readable bytes, which the
        // daemon writes only through atomics; the view stays mapped until after this read.
        let slice = unsafe { std::slice::from_raw_parts(view.Value.cast::<AtomicU64>(), words) };
        LineageTable::new(slice).contains(instance)
    };
    #[allow(unsafe_code, reason = "Unmap the table view once.")]
    // SAFETY: view came from MapViewOfFile above and is unmapped once.
    unsafe {
        let _ = UnmapViewOfFile(view);
    }
    marked
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_sensor_windows::{AmsiLineageWriter, windows_sensor_limits};

    fn slots() -> usize {
        windows_sensor_limits()
            .expect("limits")
            .amsi_lineage_max_processes
    }

    #[test]
    fn reader_sees_exactly_the_process_instances_the_writer_marks() {
        let name = format!(r"Local\GrdrAmsiReaderTest{}", std::process::id());
        let mut writer = AmsiLineageWriter::create_named(&name).expect("table");
        let me = current_process_instance().expect("self instance");
        assert!(!process_in_agent_lineage(&name, slots(), me));
        writer.mark_active(me).expect("mark");
        assert!(process_in_agent_lineage(&name, slots(), me));

        let recycled = ProcessInstance {
            creation_time_100ns: me.creation_time_100ns.saturating_add(1),
            ..me
        };
        assert!(
            !process_in_agent_lineage(&name, slots(), recycled),
            "a reused pid with a newer creation time is another process"
        );

        let high = ProcessInstance {
            pid: 65_540,
            creation_time_100ns: 99,
        };
        let low = ProcessInstance {
            pid: 4,
            creation_time_100ns: 99,
        };
        writer.mark_active(high).expect("mark high");
        assert!(process_in_agent_lineage(&name, slots(), high));
        assert!(!process_in_agent_lineage(&name, slots(), low));

        assert!(writer.mark_ended(me));
        assert!(!process_in_agent_lineage(&name, slots(), me));
    }

    #[test]
    fn missing_or_undersized_mapping_means_not_in_lineage() {
        let me = current_process_instance().expect("self instance");
        assert!(!process_in_agent_lineage(r"Local\GrdrNoSuchTable", 16, me));
        let name = format!(r"Local\GrdrAmsiShortTest{}", std::process::id());
        let mut writer = AmsiLineageWriter::create_named(&name).expect("table");
        writer.mark_active(me).expect("mark");
        assert!(!process_in_agent_lineage(
            &name,
            slots().saturating_mul(4),
            me
        ));
    }
}
