// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use serde::{Deserialize, Serialize};

use crate::WindowsSensorError;
use crate::containment::{DenyAcePlan, JobObjectPlan, WriteRestrictedTokenPlan};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppContainerProvisioned {
    pub profile_name: String,
    pub sid_string: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclJournalEntry {
    pub target_path: String,
    pub sandbox_sid: String,
    pub access_mask: u32,
}

#[derive(Debug)]
pub struct WinJobObjectHandle {
    #[cfg(windows)]
    inner: crate::win_containment_sys::WinJobHandle,
    job_name: String,
}

#[derive(Debug)]
pub struct WinRestrictedTokenHandle {
    #[cfg(windows)]
    inner: crate::win_containment_sys::WinRestrictedToken,
    sandbox_sid: String,
}

#[derive(Debug)]
pub struct WinSecurityCapabilitiesHandle {
    #[cfg(windows)]
    inner: crate::win_containment_sys::WinSecurityCapabilities,
    package_sid: String,
}

impl WinJobObjectHandle {
    pub fn from_plan(plan: &JobObjectPlan) -> Result<Self, WindowsSensorError> {
        #[cfg(windows)]
        {
            let inner = crate::win_containment_sys::WinJobHandle::from_plan(plan)?;
            Ok(Self {
                inner,
                job_name: plan.job_name.clone(),
            })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {
                job_name: plan.job_name.clone(),
            })
        }
    }

    pub fn job_name(&self) -> &str {
        &self.job_name
    }

    pub fn assign_process(&self, pid: u32) -> Result<(), WindowsSensorError> {
        #[cfg(windows)]
        {
            self.inner.assign_process(pid)
        }
        #[cfg(not(windows))]
        {
            let _ = pid;
            Err(WindowsSensorError::Containment(
                "Win32 Job Object assignment unavailable on non-Windows host".to_string(),
            ))
        }
    }

    #[cfg(windows)]
    pub fn assign_process_handle(
        &self,
        proc_handle: *mut core::ffi::c_void,
    ) -> Result<(), WindowsSensorError> {
        self.inner.assign_process_handle(proc_handle)
    }

    pub fn apply_ui_restrictions(&self) -> Result<(), WindowsSensorError> {
        #[cfg(windows)]
        {
            self.inner.apply_ui_restrictions()
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    }

    pub fn terminate(&self, exit_code: u32) -> Result<(), WindowsSensorError> {
        #[cfg(windows)]
        {
            self.inner.terminate(exit_code)
        }
        #[cfg(not(windows))]
        {
            let _ = exit_code;
            Ok(())
        }
    }
}

/// Resumes the threads of `pid`, a process its caller started suspended and holds, once its
/// containment is in place.
pub fn resume_suspended_process(pid: u32) -> Result<(), WindowsSensorError> {
    #[cfg(windows)]
    {
        crate::win_thread_sys::resume_process_threads(pid).map(|_| ())
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err(WindowsSensorError::Containment(
            "resuming a suspended process is unavailable on non-Windows host".to_string(),
        ))
    }
}

impl WinRestrictedTokenHandle {
    pub fn from_plan(plan: &WriteRestrictedTokenPlan) -> Result<Self, WindowsSensorError> {
        #[cfg(windows)]
        {
            let inner = crate::win_containment_sys::WinRestrictedToken::from_plan(plan)?;
            Ok(Self {
                inner,
                sandbox_sid: plan.sandbox_sid.clone(),
            })
        }
        #[cfg(not(windows))]
        {
            Err(WindowsSensorError::Containment(format!(
                "Win32 restricted token unavailable on non-Windows host for SID `{}`",
                plan.sandbox_sid
            )))
        }
    }

    pub fn from_current_lua(
        deny_elevate: bool,
        low_integrity: bool,
    ) -> Result<Self, WindowsSensorError> {
        #[cfg(windows)]
        {
            let inner = crate::win_containment_sys::WinRestrictedToken::from_current_lua(
                deny_elevate,
                low_integrity,
            )?;
            Ok(Self {
                inner,
                sandbox_sid: String::new(),
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (deny_elevate, low_integrity);
            Err(WindowsSensorError::Containment(
                "Win32 restricted token unavailable on non-Windows host".to_string(),
            ))
        }
    }

    pub fn apply_low_integrity_label(&self) -> Result<(), WindowsSensorError> {
        #[cfg(windows)]
        {
            self.inner.apply_low_integrity_label()
        }
        #[cfg(not(windows))]
        {
            Err(WindowsSensorError::Containment(
                "Win32 Low integrity label unavailable on non-Windows host".to_string(),
            ))
        }
    }

    #[cfg(windows)]
    pub fn raw_token_handle(&self) -> *mut core::ffi::c_void {
        self.inner.raw_token_handle()
    }

    pub fn sandbox_sid(&self) -> &str {
        &self.sandbox_sid
    }

    pub fn is_valid(&self) -> bool {
        #[cfg(windows)]
        {
            self.inner.is_valid()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

impl WinSecurityCapabilitiesHandle {
    pub fn from_package_sid(package_sid: &str) -> Result<Self, WindowsSensorError> {
        #[cfg(windows)]
        {
            let inner =
                crate::win_containment_sys::WinSecurityCapabilities::from_app_container_sid(
                    package_sid,
                )?;
            Ok(Self {
                inner,
                package_sid: package_sid.to_string(),
            })
        }
        #[cfg(not(windows))]
        {
            Err(WindowsSensorError::Containment(format!(
                "Win32 AppContainer SECURITY_CAPABILITIES unavailable on non-Windows host for `{package_sid}`"
            )))
        }
    }

    pub fn package_sid(&self) -> &str {
        &self.package_sid
    }

    #[cfg(windows)]
    pub fn raw_app_container_sid(&self) -> *mut core::ffi::c_void {
        self.inner.app_container_sid_ptr()
    }

    pub fn is_valid(&self) -> bool {
        #[cfg(windows)]
        {
            !self.inner.app_container_sid_ptr().is_null()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

pub fn provision_app_container(
    profile_name: &str,
    display_name: &str,
    description: &str,
) -> Result<AppContainerProvisioned, WindowsSensorError> {
    if profile_name.trim().is_empty() || profile_name.len() > 64 {
        return Err(WindowsSensorError::Containment(
            "AppContainer profile_name must be 1..=64 chars".to_string(),
        ));
    }
    #[cfg(windows)]
    {
        crate::win_containment_lowil::provision_win_app_container(
            profile_name,
            display_name,
            description,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (display_name, description);
        Err(WindowsSensorError::Containment(
            "AppContainer provisioning unavailable on non-Windows host".to_string(),
        ))
    }
}

pub fn remove_app_container(profile_name: &str) -> Result<(), WindowsSensorError> {
    #[cfg(windows)]
    {
        crate::win_containment_lowil::delete_win_app_container(profile_name)
    }
    #[cfg(not(windows))]
    {
        let _ = profile_name;
        Ok(())
    }
}

pub fn lower_current_process_integrity_to_low() -> Result<(), WindowsSensorError> {
    #[cfg(windows)]
    {
        crate::win_containment_lowil::lower_current_win_process_integrity_to_low()
    }
    #[cfg(not(windows))]
    {
        Err(WindowsSensorError::Containment(
            "Win32 integrity lowering unavailable on non-Windows host".to_string(),
        ))
    }
}

pub fn apply_engine_process_mitigations(
    allow_child_processes: bool,
) -> Result<(), WindowsSensorError> {
    #[cfg(windows)]
    {
        crate::win_containment_lowil::apply_win_engine_process_mitigations(allow_child_processes)
    }
    #[cfg(not(windows))]
    {
        let _ = allow_child_processes;
        Ok(())
    }
}

pub fn apply_deny_aces(plans: &[DenyAcePlan]) -> Result<Vec<AclJournalEntry>, WindowsSensorError> {
    #[cfg(windows)]
    {
        crate::win_acl_sys::apply_win_deny_aces(plans)
    }
    #[cfg(not(windows))]
    {
        let _ = plans;
        Err(WindowsSensorError::Containment(
            "Win32 DACL Deny ACEs unavailable on non-Windows host".to_string(),
        ))
    }
}

pub fn restore_deny_aces(entries: &[AclJournalEntry]) -> Result<usize, WindowsSensorError> {
    #[cfg(windows)]
    {
        crate::win_acl_sys::restore_win_deny_aces(entries)
    }
    #[cfg(not(windows))]
    {
        let _ = entries;
        Ok(0)
    }
}

pub fn apply_worker_dir_acls(
    workdir: Option<&std::path::Path>,
    writable: &[std::path::PathBuf],
    read_only: &[std::path::PathBuf],
    package_sid: &str,
) -> Result<Vec<AclJournalEntry>, WindowsSensorError> {
    #[cfg(windows)]
    {
        crate::win_acl_worker::apply_win_worker_dir_acls(workdir, writable, read_only, package_sid)
    }
    #[cfg(not(windows))]
    {
        let _ = (workdir, writable, read_only, package_sid);
        Ok(Vec::new())
    }
}

pub fn restore_worker_dir_acls(entries: &[AclJournalEntry]) -> Result<usize, WindowsSensorError> {
    #[cfg(windows)]
    {
        crate::win_acl_worker::restore_win_allow_aces(entries)
    }
    #[cfg(not(windows))]
    {
        let _ = entries;
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::*;
    #[cfg(windows)]
    use crate::containment::{LaunchRoute, SandboxPrincipalKind, plan_tool_containment};

    #[cfg(windows)]
    #[test]
    fn creates_and_terminates_live_job_object_security_caps_and_restricted_token() {
        let plan_ac = plan_tool_containment(
            "unit-win-job-1",
            LaunchRoute::GrdrRun,
            SandboxPrincipalKind::AppContainer,
            "S-1-15-2-1001",
            r"C:\repo",
            &[],
            64 * 1024 * 1024,
        )
        .expect("plan ac");

        let job = WinJobObjectHandle::from_plan(&plan_ac.job).expect("create Job Object");
        assert_eq!(job.job_name(), "grdr-job-unit-win-job-1");
        assert!(WinJobObjectHandle::from_plan(&plan_ac.job).is_err());
        job.terminate(0)
            .expect("terminate empty Job Object cleanly");

        assert!(WinRestrictedTokenHandle::from_plan(&plan_ac.token).is_err());
        let sec_caps = WinSecurityCapabilitiesHandle::from_package_sid("S-1-15-2-1001")
            .expect("AppContainer SECURITY_CAPABILITIES");
        assert!(sec_caps.is_valid());
        assert_eq!(sec_caps.package_sid(), "S-1-15-2-1001");

        let plan_user = plan_tool_containment(
            "unit-win-job-2",
            LaunchRoute::GrdrRun,
            SandboxPrincipalKind::LocalSandboxUser,
            "S-1-5-21-1000-2000-3000-1001",
            r"C:\repo",
            &[],
            64 * 1024 * 1024,
        )
        .expect("plan user");
        let token =
            WinRestrictedTokenHandle::from_plan(&plan_user.token).expect("derive restricted token");
        assert!(token.is_valid());
        assert_eq!(token.sandbox_sid(), "S-1-5-21-1000-2000-3000-1001");
        token
            .apply_low_integrity_label()
            .expect("apply WinLowLabelSid integrity label");
        let lua_token = WinRestrictedTokenHandle::from_current_lua(true, true)
            .expect("derive LUA Low-IL restricted token");
        assert!(lua_token.is_valid());
    }

    #[cfg(windows)]
    fn plan_for(target: &str, sid: &str) -> DenyAcePlan {
        DenyAcePlan {
            target_path: target.to_string(),
            sandbox_sid: sid.to_string(),
            deny_read_write: true,
            deny_execute: false,
        }
    }

    #[cfg(windows)]
    #[test]
    fn overlapping_sessions_remove_only_their_own_deny_ace() {
        const SID_A: &str = "S-1-5-80-4101-1";
        const SID_B: &str = "S-1-5-80-4102-1";
        let dir = std::env::temp_dir().join(format!("grdr-acl-overlap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let target = dir.to_string_lossy().into_owned();
        let count = |sid: &str, mask: u32| {
            crate::win_acl_sys::count_deny_aces(&target, sid, mask).expect("count deny aces")
        };

        let session_a = apply_deny_aces(&[plan_for(&target, SID_A)]).expect("session A");
        let session_b = apply_deny_aces(&[plan_for(&target, SID_B)]).expect("session B");
        let mask_a = session_a.first().expect("entry A").access_mask;
        let mask_b = session_b.first().expect("entry B").access_mask;
        assert_eq!((count(SID_A, mask_a), count(SID_B, mask_b)), (1, 1));

        restore_deny_aces(&session_a).expect("restore A");
        assert_eq!(count(SID_A, mask_a), 0, "A removed");
        assert_eq!(count(SID_B, mask_b), 1, "B untouched by A restore");

        restore_deny_aces(&session_b).expect("restore B");
        assert_eq!(count(SID_B, mask_b), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn sessions_sharing_one_sid_keep_the_ace_until_the_last_restore() {
        const SID: &str = "S-1-5-80-4103-1";
        let dir = std::env::temp_dir().join(format!("grdr-acl-shared-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let target = dir.to_string_lossy().into_owned();

        let first = apply_deny_aces(&[plan_for(&target, SID)]).expect("first");
        let second = apply_deny_aces(&[plan_for(&target, SID)]).expect("second");
        let mask = first.first().expect("entry").access_mask;
        let count =
            || crate::win_acl_sys::count_deny_aces(&target, SID, mask).expect("count deny aces");
        assert_eq!(count(), 1, "one shared ACE");

        restore_deny_aces(&first).expect("restore first");
        assert_eq!(count(), 1, "second session still protected");
        restore_deny_aces(&second).expect("restore second");
        assert_eq!(count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn provisions_app_container_and_applies_reversible_deny_ace_journal() {
        let profile = format!("grdr.unit.ac.{}", std::process::id());
        let ac = provision_app_container(&profile, "Guardrails Unit", "Unit test profile")
            .expect("provision AppContainer");
        assert!(ac.sid_string.starts_with("S-1-15-2-"));

        let temp_dir = std::env::temp_dir().join(format!("grdr-acl-test-{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).expect("create temp test dir");
        let target = temp_dir.to_string_lossy().into_owned();
        let entries = apply_deny_aces(&[DenyAcePlan {
            target_path: target.clone(),
            sandbox_sid: ac.sid_string.clone(),
            deny_read_write: true,
            deny_execute: true,
        }])
        .expect("apply Deny ACE");
        assert_eq!(entries.len(), 1);
        let applied = entries.first().expect("journal entry");
        assert_eq!(
            crate::win_acl_sys::count_deny_aces(&target, &ac.sid_string, applied.access_mask)
                .expect("count after apply"),
            1
        );

        let restored = restore_deny_aces(&entries).expect("remove session Deny ACE");
        assert_eq!(restored, 1);
        assert_eq!(
            crate::win_acl_sys::count_deny_aces(&target, &ac.sid_string, applied.access_mask)
                .expect("count after restore"),
            0
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
        remove_app_container(&profile).expect("cleanup AppContainer profile");
    }
}
