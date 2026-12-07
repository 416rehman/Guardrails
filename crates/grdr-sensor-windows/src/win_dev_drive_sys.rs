// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Native volume enumeration and Dev Drive queries.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_FILES, GetLastError,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, FindFirstVolumeW, FindNextVolumeW,
    FindVolumeClose, GetDriveTypeW, GetVolumeInformationW, GetVolumePathNamesForVolumeNameW,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FILE_FS_PERSISTENT_VOLUME_INFORMATION, FSCTL_QUERY_PERSISTENT_VOLUME_STATE,
};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_MULTI_SZ, RegGetValueW,
};

use crate::WindowsSensorError;
use crate::dev_drive::{
    DevDriveAttachPolicy, PERSISTENT_VOLUME_STATE_DEV_VOLUME,
    PERSISTENT_VOLUME_STATE_TRUSTED_VOLUME, VolumeQueryError, assess_volume,
    dev_drive_trust_from_flags,
};
use crate::win_dev_drive::{EnumeratedVolume, WindowsDriveKind};

const WIN32_DRIVE_REMOVABLE: u32 = 2;
const WIN32_DRIVE_FIXED: u32 = 3;
const WIN32_DRIVE_REMOTE: u32 = 4;
const DEV_DRIVE_FS_REFS: &str = "ReFS";
const FS_UNAVAILABLE: &str = "UNAVAILABLE";
const VOLUME_NAME_CAPACITY: usize = 64;
const PERSISTENT_VOLUME_INFO_VERSION: u32 = 1;
const FILTER_MANAGER_KEY: &str = r"SYSTEM\CurrentControlSet\Control\FilterManager";
const ALLOW_ANTIVIRUS_VALUE: &str = "FltmgrDevDriveAllowAntivirusFilter";
const ATTACH_POLICY_VALUE: &str = "FltmgrDevDriveAttachPolicy";

struct VolumeFind(HANDLE);

impl Drop for VolumeFind {
    fn drop(&mut self) {
        #[allow(unsafe_code, reason = "Close the volume enumeration handle.")]
        // SAFETY: self.0 came from FindFirstVolumeW and closes once.
        unsafe {
            let _ = FindVolumeClose(self.0);
        }
    }
}

pub(crate) fn enumerate_volumes(
    expected_filters: &[(&str, u32)],
) -> Result<Vec<EnumeratedVolume>, WindowsSensorError> {
    let policy = read_attach_policy();
    let mut out = Vec::new();
    for volume_name in volume_names()? {
        let wide = wide_nul(&volume_name);
        let mount_paths = mount_paths(&wide);
        let info = volume_information(&wide);
        let (label, filesystem) = info
            .clone()
            .unwrap_or_else(|_| (String::new(), FS_UNAVAILABLE.to_string()));
        let is_refs = filesystem.eq_ignore_ascii_case(DEV_DRIVE_FS_REFS);
        let root = mount_paths.first().unwrap_or(&volume_name).clone();
        // Dev Drives are ReFS only, so other file systems need no flag query.
        let query = match info {
            Err(err) => Err(err),
            Ok(_) if !is_refs => Ok(0),
            Ok(_) => query_dev_drive_flags(&volume_name).and_then(|flags| {
                match (&policy, dev_drive_trust_from_flags(flags)) {
                    (Err(err), Some(_)) => Err(err.clone()),
                    _ => Ok(flags),
                }
            }),
        };
        let fallback = DevDriveAttachPolicy::from_registry(None, &[]);
        let (dev_drive, coverage) = assess_volume(
            &root,
            query,
            policy.as_ref().unwrap_or(&fallback),
            expected_filters,
        );
        out.push(EnumeratedVolume {
            drive_kind: drive_kind(&wide),
            volume_name,
            mount_paths,
            label,
            filesystem,
            is_refs,
            dev_drive,
            coverage,
        });
    }
    Ok(out)
}

fn volume_names() -> Result<Vec<String>, WindowsSensorError> {
    let mut buf = [0u16; VOLUME_NAME_CAPACITY];
    let capacity = u32::try_from(buf.len()).unwrap_or(0);
    #[allow(unsafe_code, reason = "Start the volume manager enumeration.")]
    // SAFETY: buf holds `capacity` UTF-16 units.
    let find = unsafe { FindFirstVolumeW(buf.as_mut_ptr(), capacity) };
    if find == INVALID_HANDLE_VALUE {
        return Err(WindowsSensorError::DevDrive(format!(
            "FindFirstVolumeW failed ({})",
            std::io::Error::last_os_error()
        )));
    }
    let guard = VolumeFind(find);
    let mut names = vec![utf16_z_to_string(&buf)];
    loop {
        #[allow(unsafe_code, reason = "Read the next volume name.")]
        // SAFETY: guard.0 is a live find handle and buf holds `capacity` units.
        let ok = unsafe { FindNextVolumeW(guard.0, buf.as_mut_ptr(), capacity) };
        if ok == 0 {
            #[allow(unsafe_code, reason = "Read why FindNextVolumeW stopped.")]
            // SAFETY: immediate same-thread error inspection.
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_FILES {
                return Ok(names);
            }
            return Err(WindowsSensorError::DevDrive(format!(
                "FindNextVolumeW failed (win32={err})"
            )));
        }
        names.push(utf16_z_to_string(&buf));
    }
}

fn mount_paths(volume_wide: &[u16]) -> Vec<String> {
    let mut buf = vec![0u16; VOLUME_NAME_CAPACITY];
    loop {
        let mut needed: u32 = 0;
        let capacity = u32::try_from(buf.len()).unwrap_or(0);
        #[allow(unsafe_code, reason = "List every mount path of a volume.")]
        // SAFETY: volume_wide is NUL-terminated and buf holds `capacity` units.
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(
                volume_wide.as_ptr(),
                buf.as_mut_ptr(),
                capacity,
                &mut needed,
            )
        };
        if ok != 0 {
            return split_multi_sz_utf16(&buf);
        }
        #[allow(unsafe_code, reason = "Read why the mount path query stopped.")]
        // SAFETY: immediate same-thread error inspection.
        let err = unsafe { GetLastError() };
        let wanted = usize::try_from(needed).unwrap_or(0);
        if err != ERROR_MORE_DATA || wanted <= buf.len() {
            return Vec::new();
        }
        buf.resize(wanted, 0);
    }
}

fn volume_information(volume_wide: &[u16]) -> Result<(String, String), VolumeQueryError> {
    let mut label_buf = [0u16; 261];
    let mut fs_buf = [0u16; 64];
    #[allow(unsafe_code, reason = "Read the label and file system of a volume.")]
    // SAFETY: volume_wide is NUL-terminated; both buffers are passed with their lengths.
    let ok = unsafe {
        GetVolumeInformationW(
            volume_wide.as_ptr(),
            label_buf.as_mut_ptr(),
            u32::try_from(label_buf.len()).unwrap_or(0),
            null_mut(),
            null_mut(),
            null_mut(),
            fs_buf.as_mut_ptr(),
            u32::try_from(fs_buf.len()).unwrap_or(0),
        )
    };
    if ok == 0 {
        return Err(last_query_error());
    }
    Ok((utf16_z_to_string(&label_buf), utf16_z_to_string(&fs_buf)))
}

fn drive_kind(volume_wide: &[u16]) -> WindowsDriveKind {
    #[allow(unsafe_code, reason = "Read the drive type of a volume.")]
    // SAFETY: volume_wide is a NUL-terminated volume root.
    match unsafe { GetDriveTypeW(volume_wide.as_ptr()) } {
        WIN32_DRIVE_FIXED => WindowsDriveKind::Fixed,
        WIN32_DRIVE_REMOVABLE => WindowsDriveKind::Removable,
        WIN32_DRIVE_REMOTE => WindowsDriveKind::Remote,
        _ => WindowsDriveKind::Other,
    }
}

/// The persistent state flags of a volume, read with `FSCTL_QUERY_PERSISTENT_VOLUME_STATE`
/// on a handle opened for no data access.
fn query_dev_drive_flags(volume_name: &str) -> Result<u32, VolumeQueryError> {
    let device = wide_nul(volume_name.trim_end_matches('\\'));
    #[allow(unsafe_code, reason = "Open the volume device for an attribute query.")]
    // SAFETY: device is a NUL-terminated volume device path.
    let raw = unsafe {
        CreateFileW(
            device.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(last_query_error());
    }
    #[allow(unsafe_code, reason = "Own the volume handle.")]
    // SAFETY: raw was checked valid above.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
    let input = FILE_FS_PERSISTENT_VOLUME_INFORMATION {
        VolumeFlags: 0,
        FlagMask: PERSISTENT_VOLUME_STATE_DEV_VOLUME | PERSISTENT_VOLUME_STATE_TRUSTED_VOLUME,
        Version: PERSISTENT_VOLUME_INFO_VERSION,
        Reserved: 0,
    };
    let mut output = FILE_FS_PERSISTENT_VOLUME_INFORMATION::default();
    let size =
        u32::try_from(std::mem::size_of::<FILE_FS_PERSISTENT_VOLUME_INFORMATION>()).unwrap_or(0);
    let mut returned: u32 = 0;
    #[allow(
        unsafe_code,
        reason = "Query the persistent state flags of the volume."
    )]
    // SAFETY: handle is open; input and output are correctly sized stack structs.
    let ok = unsafe {
        DeviceIoControl(
            handle.as_raw_handle() as HANDLE,
            FSCTL_QUERY_PERSISTENT_VOLUME_STATE,
            std::ptr::addr_of!(input).cast(),
            size,
            std::ptr::addr_of_mut!(output).cast(),
            size,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_query_error());
    }
    Ok(output.VolumeFlags)
}

fn last_query_error() -> VolumeQueryError {
    #[allow(unsafe_code, reason = "Read the error of the failed volume call.")]
    // SAFETY: immediate same-thread error inspection.
    let err = unsafe { GetLastError() };
    if err == ERROR_ACCESS_DENIED {
        VolumeQueryError::AccessDenied
    } else {
        VolumeQueryError::Failed { win32: err }
    }
}

/// The machine-wide Dev Drive filter policy. A missing value is the Windows default.
fn read_attach_policy() -> Result<DevDriveAttachPolicy, VolumeQueryError> {
    let allow_antivirus = read_registry(ALLOW_ANTIVIRUS_VALUE, RRF_RT_REG_DWORD)?
        .and_then(|bytes| <[u8; 4]>::try_from(bytes.as_slice()).ok())
        .map(u32::from_le_bytes);
    let attach = read_registry(ATTACH_POLICY_VALUE, RRF_RT_REG_MULTI_SZ)?
        .map(|bytes| {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect();
            split_multi_sz_utf16(&units)
        })
        .unwrap_or_default();
    Ok(DevDriveAttachPolicy::from_registry(
        allow_antivirus,
        &attach,
    ))
}

fn read_registry(value: &str, kind: u32) -> Result<Option<Vec<u8>>, VolumeQueryError> {
    let key = wide_nul(FILTER_MANAGER_KEY);
    let name = wide_nul(value);
    let mut size: u32 = 0;
    #[allow(unsafe_code, reason = "Size a Filter Manager policy value.")]
    // SAFETY: key and name are NUL-terminated; a null buffer asks for the size only.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            kind,
            null_mut(),
            null_mut(),
            &mut size,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != 0 {
        return Err(registry_error(rc));
    }
    let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
    #[allow(unsafe_code, reason = "Read a Filter Manager policy value.")]
    // SAFETY: buf holds `size` bytes as RegGetValueW reported.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            kind,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != 0 {
        return Err(registry_error(rc));
    }
    buf.truncate(usize::try_from(size).unwrap_or(0));
    Ok(Some(buf))
}

fn registry_error(rc: u32) -> VolumeQueryError {
    if rc == ERROR_ACCESS_DENIED {
        VolumeQueryError::AccessDenied
    } else {
        VolumeQueryError::Failed { win32: rc }
    }
}

fn wide_nul(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn split_multi_sz_utf16(slice: &[u16]) -> Vec<String> {
    slice
        .split(|&ch| ch == 0)
        .filter(|segment| !segment.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

fn utf16_z_to_string(slice: &[u16]) -> String {
    let nul = slice.iter().position(|&ch| ch == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(slice.get(..nul).unwrap_or(slice))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_multi_strings_and_reads_the_policy_without_elevation() {
        let units: Vec<u16> = "C:\\\0C:\\mnt\\dev\\\0\0".encode_utf16().collect();
        assert_eq!(split_multi_sz_utf16(&units), vec![r"C:\", r"C:\mnt\dev\"]);
        assert!(
            read_attach_policy().is_ok(),
            "FilterManager policy is world-readable"
        );
    }

    #[test]
    fn an_unopenable_volume_reports_a_query_error_not_a_state() {
        let err = query_dev_drive_flags(r"\\?\Volume{00000000-0000-0000-0000-000000000000}\")
            .expect_err("no such volume");
        assert!(matches!(
            err,
            VolumeQueryError::Failed { .. } | VolumeQueryError::AccessDenied
        ));
    }
}
