// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use serde::{Deserialize, Serialize};

use crate::WindowsSensorError;
use crate::dev_drive::{DevDriveCoverageProbe, DevDriveVolume};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsDriveKind {
    Fixed,
    Removable,
    Remote,
    Other,
}

/// One mounted volume, found through the volume manager rather than drive letters, so
/// volumes mounted only on a folder are included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnumeratedVolume {
    /// `\\?\Volume{GUID}\` name of the volume.
    pub volume_name: String,
    /// Drive letters and folder mount points; empty for an unmounted volume.
    pub mount_paths: Vec<String>,
    pub label: String,
    pub filesystem: String,
    pub drive_kind: WindowsDriveKind,
    pub is_refs: bool,
    pub dev_drive: Option<DevDriveVolume>,
    pub coverage: DevDriveCoverageProbe,
}

impl EnumeratedVolume {
    /// The path a person recognises: the first mount path, else the volume name.
    pub fn display_root(&self) -> &str {
        self.mount_paths
            .first()
            .map_or(self.volume_name.as_str(), String::as_str)
    }
}

pub fn enumerate_windows_volumes(
    expected_filters: &[(&str, u32)],
) -> Result<Vec<EnumeratedVolume>, WindowsSensorError> {
    #[cfg(windows)]
    {
        crate::win_dev_drive_sys::enumerate_volumes(expected_filters)
    }
    #[cfg(not(windows))]
    {
        let _ = expected_filters;
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_host_volumes_including_their_mount_paths() {
        let volumes = enumerate_windows_volumes(&[("grdr-minifilter", 370_500)])
            .expect("enumerate volumes without admin");
        #[cfg(windows)]
        {
            assert!(
                volumes
                    .iter()
                    .any(|v| v.drive_kind == WindowsDriveKind::Fixed)
            );
            assert!(
                volumes
                    .iter()
                    .all(|v| v.volume_name.starts_with(r"\\?\Volume{"))
            );
            assert!(volumes.iter().any(|v| {
                v.mount_paths
                    .iter()
                    .any(|p| p.len() == 3 && p.ends_with(":\\"))
            }));
            for v in &volumes {
                if v.filesystem == "UNAVAILABLE" {
                    assert!(matches!(v.coverage, DevDriveCoverageProbe::Unknown { .. }));
                } else if !v.is_refs {
                    assert_eq!(v.coverage, DevDriveCoverageProbe::FullCoverage);
                }
                assert!(!v.display_root().is_empty());
            }
        }
        #[cfg(not(windows))]
        {
            assert!(volumes.is_empty());
        }
    }
}
