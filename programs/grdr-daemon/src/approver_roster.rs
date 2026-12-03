// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use grdr_model::InstallProfile;
use grdr_wire::approval::EnrolledApprover;

#[cfg(windows)]
pub(crate) use windows::{enrol, load};

#[cfg(not(windows))]
pub(crate) fn load(_: InstallProfile, _: &str) -> Result<Vec<EnrolledApprover>, String> {
    Ok(Vec::new())
}

#[cfg(not(windows))]
pub(crate) fn enrol(_: InstallProfile, _: Option<&str>, _: &Path) -> Result<(), String> {
    Err("GRDR-DAEM-0004: local approver enrolment is unavailable on this platform".to_owned())
}

#[cfg(windows)]
mod windows {
    use grdr_os_service::win_credentials::{read_machine_binary, write_machine_binary};
    use grdr_store_local::fs_hardening::read_bounded_nofollow;
    use grdr_wire::approval::ApproverEnrolment;

    use super::{EnrolledApprover, InstallProfile, Path};
    use crate::approval_ops::{INVALID_APPROVAL, MAX_APPROVAL_BYTES};

    pub(crate) fn load(
        profile: InstallProfile,
        device_id: &str,
    ) -> Result<Vec<EnrolledApprover>, String> {
        let location = registry_location(profile, device_id)?;
        let Some(bytes) = read_machine_binary(&location, MAX_APPROVAL_BYTES)
            .map_err(|_| "GRDR-DAEM-0001: cannot read enrolled approver".to_owned())?
        else {
            return Ok(Vec::new());
        };
        decode(&bytes).map(|key| vec![key])
    }

    pub(crate) fn enrol(
        profile: InstallProfile,
        device_id: Option<&str>,
        path: &Path,
    ) -> Result<(), String> {
        let device_id = device_id
            .filter(|id| !id.is_empty())
            .ok_or_else(|| "GRDR-DAEM-0004: provide --approval-device-id from status".to_owned())?;
        if !grdr_peer_os::win_peer::windows_pid_is_elevated_admin(std::process::id())
            .unwrap_or(false)
        {
            return Err(
                "GRDR-DAEM-0004: approver enrolment requires an elevated administrator".to_owned(),
            );
        }
        let bytes = read_bounded_nofollow(path, MAX_APPROVAL_BYTES)
            .map_err(|_| "GRDR-DAEM-0001: cannot read approver enrolment".to_owned())?;
        decode(&bytes)?;
        let location = registry_location(profile, device_id)?;
        write_machine_binary(&location, &bytes)
            .map_err(|_| "GRDR-DAEM-0001: cannot save machine approver enrolment".to_owned())
    }

    fn registry_location(profile: InstallProfile, device_id: &str) -> Result<String, String> {
        let brand = grdr_wire::data_dirs::brand_data_dirs()
            .ok_or_else(|| "GRDR-DAEM-0001: brand manifest names no data directory".to_owned())?;
        let profile = match profile {
            InstallProfile::User => "user",
            InstallProfile::Protected => "protected",
        };
        let slot = grdr_crypto::sha256_hex(device_id.as_bytes());
        Ok(format!(
            r"SOFTWARE\{}\Approvers\{profile}\{slot}",
            brand.windows_data_dir
        ))
    }

    fn decode(bytes: &[u8]) -> Result<EnrolledApprover, String> {
        let enrolment: ApproverEnrolment =
            serde_json::from_slice(bytes).map_err(|_| INVALID_APPROVAL.to_owned())?;
        enrolment
            .into_platform_key()
            .map_err(|_| INVALID_APPROVAL.to_owned())
    }
}
