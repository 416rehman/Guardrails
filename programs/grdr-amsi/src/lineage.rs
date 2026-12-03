// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};

use grdr_windows_wire::amsi_frame::{AMSI_LINEAGE_BITMAP_BYTES, lineage_bit};
use windows_sys::Win32::System::Memory::{
    FILE_MAP_READ, MEMORY_BASIC_INFORMATION, MapViewOfFile, OpenFileMappingW, UnmapViewOfFile,
    VirtualQuery,
};

use crate::registry::wide;

/// True when the daemon's shared bitmap marks `pid` as part of an agent lineage. A missing or
/// undersized mapping answers false, which makes the provider skip the process.
pub(crate) fn pid_in_agent_lineage(map_name: &str, pid: u32) -> bool {
    let name_w = wide(map_name);
    #[allow(
        unsafe_code,
        reason = "Open the daemon's read-only lineage bitmap section."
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
    #[allow(unsafe_code, reason = "Map the bitmap read-only.")]
    // SAFETY: raw is a live section handle opened for read access.
    let view = unsafe { MapViewOfFile(raw, FILE_MAP_READ, 0, 0, AMSI_LINEAGE_BITMAP_BYTES) };
    if view.Value.is_null() {
        return false;
    }
    let mut info = MEMORY_BASIC_INFORMATION::default();
    #[allow(
        unsafe_code,
        reason = "Confirm the mapped region covers the whole bitmap."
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
        && info.RegionSize >= AMSI_LINEAGE_BITMAP_BYTES;
    let marked = covered && {
        let (byte_idx, mask) = lineage_bit(pid);
        #[allow(
            unsafe_code,
            reason = "Read the bitmap bytes of the verified mapped region."
        )]
        // SAFETY: the region is at least AMSI_LINEAGE_BITMAP_BYTES readable bytes.
        let bytes = unsafe {
            std::slice::from_raw_parts(view.Value.cast::<u8>(), AMSI_LINEAGE_BITMAP_BYTES)
        };
        bytes.get(byte_idx).is_some_and(|b| (*b & mask) != 0)
    };
    #[allow(unsafe_code, reason = "Unmap the bitmap view once.")]
    // SAFETY: view came from MapViewOfFile above and is unmapped once.
    unsafe {
        let _ = UnmapViewOfFile(view);
    }
    marked
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_sensor_windows::AmsiLineageBitmapWriter;

    #[test]
    fn reader_sees_exactly_the_pids_the_writer_marks() {
        let name = format!(r"Local\GrdrAmsiReaderTest{}", std::process::id());
        let mut writer = AmsiLineageBitmapWriter::create_named(&name).expect("bitmap");
        assert!(!pid_in_agent_lineage(&name, 4321));
        writer.set_pid_active(4321, true);
        assert!(pid_in_agent_lineage(&name, 4321));
        assert!(!pid_in_agent_lineage(&name, 4322));
        writer.set_pid_active(4321, false);
        assert!(!pid_in_agent_lineage(&name, 4321));
    }

    #[test]
    fn missing_mapping_means_not_in_lineage() {
        assert!(!pid_in_agent_lineage(r"Local\GrdrNoSuchBitmap", 1));
    }
}
