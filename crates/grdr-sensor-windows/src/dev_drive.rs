// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Whether file-system filters, ours included, attach to a Dev Drive.
//!
//! The state comes from native sources only, so it reads the same on every OS language: the
//! volume's persistent state flags (`FSCTL_QUERY_PERSISTENT_VOLUME_STATE`) say whether it is
//! a Dev Drive and whether it is trusted, and the Filter Manager policy values say whether
//! antivirus filters may attach and which other filters are allowed. A volume that cannot be
//! queried reports `Unknown`, never full coverage.

use serde::{Deserialize, Serialize};

pub const AV_ALTITUDE_MIN: u32 = 320_000;
pub const AV_ALTITUDE_MAX: u32 = 329_999;
/// `PERSISTENT_VOLUME_STATE_DEV_VOLUME` from `winioctl.h`.
pub const PERSISTENT_VOLUME_STATE_DEV_VOLUME: u32 = 0x0000_2000;
/// `PERSISTENT_VOLUME_STATE_TRUSTED_VOLUME` from `winioctl.h`.
pub const PERSISTENT_VOLUME_STATE_TRUSTED_VOLUME: u32 = 0x0000_4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevDriveTrust {
    Trusted,
    Untrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevDriveFilterPolicy {
    AllowAll,
    DisallowAntivirus,
}

/// The machine-wide Dev Drive filter policy of the Filter Manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevDriveAttachPolicy {
    pub filter_policy: DevDriveFilterPolicy,
    pub allowed_filters: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevDriveVolume {
    pub volume_root: String,
    pub trust: DevDriveTrust,
    pub filter_policy: DevDriveFilterPolicy,
    pub allowed_filters: Vec<String>,
}

/// Why a volume's Dev Drive state could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VolumeQueryError {
    AccessDenied,
    Failed { win32: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "coverage", rename_all = "snake_case")]
pub enum DevDriveCoverageProbe {
    FullCoverage,
    FileFilterDetached {
        volume_root: String,
        reason: &'static str,
        detached_filters: Vec<String>,
    },
    /// The volume could not be queried, so coverage is not known.
    Unknown {
        volume_root: String,
        reason: VolumeQueryError,
    },
}

impl DevDriveAttachPolicy {
    /// Builds the policy from the Filter Manager values. A missing
    /// `FltmgrDevDriveAllowAntivirusFilter` means the Windows default: antivirus allowed.
    pub fn from_registry(allow_antivirus: Option<u32>, attach_policy: &[String]) -> Self {
        Self {
            filter_policy: match allow_antivirus {
                Some(0) => DevDriveFilterPolicy::DisallowAntivirus,
                _ => DevDriveFilterPolicy::AllowAll,
            },
            allowed_filters: attach_policy
                .iter()
                .map(|name| name.trim())
                .filter(|name| !name.is_empty())
                .map(str::to_string)
                .collect(),
        }
    }
}

/// The Dev Drive state of a volume from its persistent state flags, or `None` when the
/// volume is not a Dev Drive.
pub fn dev_drive_trust_from_flags(volume_flags: u32) -> Option<DevDriveTrust> {
    if volume_flags & PERSISTENT_VOLUME_STATE_DEV_VOLUME == 0 {
        return None;
    }
    Some(
        if volume_flags & PERSISTENT_VOLUME_STATE_TRUSTED_VOLUME != 0 {
            DevDriveTrust::Trusted
        } else {
            DevDriveTrust::Untrusted
        },
    )
}

/// Coverage of one volume from the outcome of its native query.
pub fn assess_volume(
    volume_root: &str,
    query: Result<u32, VolumeQueryError>,
    policy: &DevDriveAttachPolicy,
    expected_filters: &[(&str, u32)],
) -> (Option<DevDriveVolume>, DevDriveCoverageProbe) {
    let flags = match query {
        Ok(flags) => flags,
        Err(reason) => {
            return (
                None,
                DevDriveCoverageProbe::Unknown {
                    volume_root: volume_root.to_string(),
                    reason,
                },
            );
        }
    };
    let Some(trust) = dev_drive_trust_from_flags(flags) else {
        return (None, DevDriveCoverageProbe::FullCoverage);
    };
    let volume = DevDriveVolume {
        volume_root: volume_root.to_string(),
        trust,
        filter_policy: policy.filter_policy,
        allowed_filters: policy.allowed_filters.clone(),
    };
    let probe = probe_dev_drive_coverage(&volume, expected_filters);
    (Some(volume), probe)
}

pub fn probe_dev_drive_coverage(
    volume: &DevDriveVolume,
    expected_filters: &[(&str, u32)],
) -> DevDriveCoverageProbe {
    if volume.trust == DevDriveTrust::Untrusted {
        return DevDriveCoverageProbe::FullCoverage;
    }

    let mut detached = Vec::new();
    for (filter_name, altitude) in expected_filters {
        let is_av_band = (*altitude >= AV_ALTITUDE_MIN) && (*altitude <= AV_ALTITUDE_MAX);
        let explicitly_allowed = volume
            .allowed_filters
            .iter()
            .any(|f| f.eq_ignore_ascii_case(filter_name));
        let attached = if is_av_band {
            volume.filter_policy == DevDriveFilterPolicy::AllowAll || explicitly_allowed
        } else {
            explicitly_allowed
        };
        if !attached {
            detached.push((*filter_name).to_string());
        }
    }

    if detached.is_empty() {
        DevDriveCoverageProbe::FullCoverage
    } else {
        DevDriveCoverageProbe::FileFilterDetached {
            volume_root: volume.volume_root.clone(),
            reason: "file-filter-detached",
            detached_filters: detached,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILTERS: &[(&str, u32)] = &[("MsSecFlt", 328_010), ("GrdrFilter", 370_500)];
    const TRUSTED_DEV: u32 =
        PERSISTENT_VOLUME_STATE_DEV_VOLUME | PERSISTENT_VOLUME_STATE_TRUSTED_VOLUME;

    fn default_policy() -> DevDriveAttachPolicy {
        DevDriveAttachPolicy::from_registry(None, &[])
    }

    #[test]
    fn detects_detached_filters_on_trusted_dev_drive() {
        let (vol, probe) = assess_volume(r"D:\", Ok(TRUSTED_DEV), &default_policy(), FILTERS);
        assert_eq!(vol.map(|v| v.trust), Some(DevDriveTrust::Trusted));
        assert_eq!(
            probe,
            DevDriveCoverageProbe::FileFilterDetached {
                volume_root: r"D:\".into(),
                reason: "file-filter-detached",
                detached_filters: vec!["GrdrFilter".into()],
            }
        );
    }

    #[test]
    fn untrusted_and_ordinary_volumes_keep_every_filter() {
        let (vol, probe) = assess_volume(
            r"E:\",
            Ok(PERSISTENT_VOLUME_STATE_DEV_VOLUME),
            &default_policy(),
            FILTERS,
        );
        assert_eq!(vol.map(|v| v.trust), Some(DevDriveTrust::Untrusted));
        assert_eq!(probe, DevDriveCoverageProbe::FullCoverage);
        let (vol, probe) = assess_volume(r"C:\", Ok(0), &default_policy(), FILTERS);
        assert_eq!(vol, None);
        assert_eq!(probe, DevDriveCoverageProbe::FullCoverage);
    }

    #[test]
    fn unreadable_volumes_report_unknown_never_full_coverage() {
        for reason in [
            VolumeQueryError::AccessDenied,
            VolumeQueryError::Failed { win32: 1 },
        ] {
            let mount = r"C:\mnt\devdrive\";
            let (vol, probe) =
                assess_volume(mount, Err(reason.clone()), &default_policy(), FILTERS);
            assert_eq!(vol, None);
            assert_eq!(
                probe,
                DevDriveCoverageProbe::Unknown {
                    volume_root: mount.into(),
                    reason,
                }
            );
        }
    }

    #[test]
    fn allowlisted_filter_and_antivirus_policy_come_from_the_filter_manager_values() {
        let allow = DevDriveAttachPolicy::from_registry(
            Some(1),
            &[" GrdrFilter ".into(), String::new(), "MsSecFlt".into()],
        );
        assert_eq!(allow.allowed_filters, vec!["GrdrFilter", "MsSecFlt"]);
        let (_, probe) = assess_volume(r"D:\", Ok(TRUSTED_DEV), &allow, FILTERS);
        assert_eq!(probe, DevDriveCoverageProbe::FullCoverage);

        let no_av = DevDriveAttachPolicy::from_registry(Some(0), &["GrdrFilter".into()]);
        assert_eq!(no_av.filter_policy, DevDriveFilterPolicy::DisallowAntivirus);
        let (_, probe) = assess_volume(r"D:\", Ok(TRUSTED_DEV), &no_av, FILTERS);
        assert!(matches!(
            probe,
            DevDriveCoverageProbe::FileFilterDetached { detached_filters, .. }
                if detached_filters == vec!["MsSecFlt".to_string()]
        ));
    }
}
