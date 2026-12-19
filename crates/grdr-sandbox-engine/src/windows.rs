// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

#[cfg(windows)]
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
use grdr_model::AssuranceLevel;

use crate::SandboxError;
#[cfg(windows)]
use crate::env_policy::build_filtered_env;
#[cfg(windows)]
use crate::policy::{
    EnforcedMechanism, PrivilegePolicy, WindowsTokenMode, check_deny_paths_against_allowed,
};
use crate::policy::{OsContainmentSpec, SandboxExecutionReport};
#[cfg(windows)]
use crate::windows_sys_rt::{
    WinIntegrityTarget, WinLaunchRequest, WinMitigationProfile, launch_and_wait_windows_contained,
};
#[cfg(windows)]
use crate::{ContainmentMode, SandboxReport};
#[cfg(windows)]
use grdr_sensor_windows::{
    AclJournalEntry, AppliedWfpRules, DenyAcePlan, WfpPrincipalKey, apply_deny_aces,
    apply_wfp_sublayer_plan, load_windows_brand_config, plan_session_wfp_filters_from_runtime,
    provision_app_container, remove_app_container, remove_applied_wfp_filters, restore_deny_aces,
};

#[cfg(windows)]
pub(crate) static AC_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(windows)]
const APPCONTAINER_SYS_ENV_KEYS: &[&str] = &[
    "SystemDrive",
    "SystemRoot",
    "WINDIR",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "TEMP",
    "TMP",
    "ComSpec",
    "PATHEXT",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsJobPlan {
    pub kill_on_job_close: bool,
    pub memory_limit_bytes: u64,
    pub active_process_limit: u32,
}

#[cfg(windows)]
#[derive(Debug)]
pub(crate) struct EphemeralAppContainerGuard(pub(crate) Option<String>);

#[cfg(windows)]
#[derive(Debug)]
pub(crate) struct AclJournalGuard(pub(crate) Vec<AclJournalEntry>);

#[cfg(windows)]
#[derive(Debug)]
pub(crate) struct WfpFilterGuard(pub(crate) Option<AppliedWfpRules>);

#[cfg(windows)]
impl Drop for EphemeralAppContainerGuard {
    fn drop(&mut self) {
        if let Some(profile) = self.0.as_deref() {
            let _ = remove_app_container(profile);
        }
    }
}

#[cfg(windows)]
impl Drop for AclJournalGuard {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            let _ = restore_deny_aces(&self.0);
        }
    }
}

#[cfg(windows)]
impl Drop for WfpFilterGuard {
    fn drop(&mut self) {
        if let Some(applied) = &self.0
            && applied.applied
        {
            let _ = remove_applied_wfp_filters(applied);
        }
    }
}

pub fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c == ' ' || c == '\t' || c == '"') {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes = backslashes.saturating_add(1);
        } else if ch == '"' {
            for _ in 0..backslashes.saturating_mul(2).saturating_add(1) {
                out.push('\\');
            }
            backslashes = 0;
            out.push('"');
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..backslashes.saturating_mul(2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn build_windows_command_line_utf16(
    program: &str,
    args: &[String],
) -> Result<Vec<u16>, SandboxError> {
    if program.trim().is_empty() || program.contains('\0') {
        return Err(SandboxError::EmptyProgram);
    }
    let mut parts = vec![quote_win_arg(program)];
    for arg in args {
        if arg.contains('\0') {
            return Err(SandboxError::InvalidPolicy(
                "command argument contains NUL".into(),
            ));
        }
        parts.push(quote_win_arg(arg));
    }
    let joined = parts.join(" ");
    let mut utf16: Vec<u16> = joined.encode_utf16().collect();
    utf16.push(0);
    Ok(utf16)
}

pub fn build_unicode_env_block_utf16(env: &[(String, String)]) -> Result<Vec<u16>, SandboxError> {
    let mut sorted: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    sorted.sort_by(|a, b| {
        a.0.to_ascii_uppercase()
            .cmp(&b.0.to_ascii_uppercase())
            .then_with(|| a.0.cmp(b.0))
    });
    for pair in sorted.windows(2) {
        if let [left, right] = pair
            && left.0.eq_ignore_ascii_case(right.0)
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "duplicate Windows environment variable `{}`",
                left.0
            )));
        }
    }
    let mut out = Vec::new();
    for (k, v) in sorted {
        if k.is_empty() || k.contains('\0') || k.contains('=') || v.contains('\0') {
            return Err(SandboxError::InvalidPolicy(
                "environment entry contains empty key, NUL, or invalid `=` key".into(),
            ));
        }
        let line = format!("{k}={v}");
        out.extend(line.encode_utf16());
        out.push(0);
    }
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    Ok(out)
}

#[cfg(windows)]
pub(crate) fn resolve_windows_app_utf16(program: &str) -> Result<Vec<u16>, SandboxError> {
    resolve_windows_app_path(program).map(|resolved| {
        let mut utf16: Vec<u16> = resolved.as_os_str().encode_wide().collect();
        utf16.push(0);
        utf16
    })
}

#[cfg(windows)]
pub(crate) fn resolve_windows_app_path(program: &str) -> Result<PathBuf, SandboxError> {
    let trimmed = program.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SandboxError::EmptyProgram);
    }
    let direct = Path::new(trimmed);
    let candidate = if direct.components().count() > 1 || direct.is_absolute() {
        direct.is_file().then(|| direct.to_path_buf())
    } else {
        let Some(path_var) = std::env::var_os("PATH") else {
            return Err(SandboxError::ProcessLaunch(format!(
                "PATH unset while resolving Windows executable `{trimmed}`"
            )));
        };
        let exts = std::env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.COM;.BAT;.CMD".into());
        let has_ext = direct.extension().is_some();
        let mut found: Option<PathBuf> = None;
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join(trimmed);
            if p.is_file() {
                found = Some(p);
                break;
            }
            if !has_ext {
                for ext in exts.split(';').filter(|e| !e.trim().is_empty()) {
                    let with_ext = dir.join(format!("{trimmed}{ext}"));
                    if with_ext.is_file() {
                        found = Some(with_ext);
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
        }
        found
    };
    candidate.ok_or_else(|| {
        SandboxError::ProcessLaunch(format!(
            "Windows executable `{trimmed}` not found as regular file"
        ))
    })
}

#[cfg(windows)]
pub(crate) fn append_appcontainer_sys_env(env_pairs: &mut Vec<(String, String)>) {
    for sys_key in APPCONTAINER_SYS_ENV_KEYS {
        if !env_pairs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(sys_key))
            && let Ok(val) = std::env::var(sys_key)
            && !val.trim().is_empty()
        {
            env_pairs.push(((*sys_key).to_string(), val));
        }
    }
}

#[cfg(windows)]
pub fn execute_windows(
    program: &str,
    args: &[String],
    spec: &OsContainmentSpec,
    inherited_env: &[(String, String)],
) -> Result<SandboxExecutionReport, SandboxError> {
    if spec.mode == ContainmentMode::WorkspaceContained && !spec.deny_paths.is_empty() {
        let mut allowed: Vec<&Path> = Vec::new();
        if let Some(dir) = spec.workdir.as_deref() {
            allowed.push(dir);
        }
        for rw in &spec.writable_paths {
            allowed.push(rw.as_path());
        }
        for ro in &spec.read_only_paths {
            allowed.push(ro.as_path());
        }
        check_deny_paths_against_allowed(&spec.deny_paths, &allowed, "windows")?;
    }

    let (mut env_pairs, stripped_env_vars) = build_filtered_env(spec, inherited_env);
    let app_utf16 = resolve_windows_app_utf16(program)?;
    let cmd_utf16 = build_windows_command_line_utf16(program, args)?;
    let workdir_utf16 = spec.workdir.as_deref().map(|dir| {
        let mut w: Vec<u16> = OsStr::new(dir).encode_wide().collect();
        w.push(0);
        w
    });

    let is_engine_child = is_strict_engine_child(program, spec);
    let mut warnings = Vec::new();
    let mut partial_parts: Vec<String> = Vec::new();

    let (ac_profile_guard, effective_sandbox_sid) = match spec.windows_sandbox_sid.as_deref() {
        Some(sid)
            if sid.starts_with("S-1-15-2-")
                && !is_kernel_appcontainer_package_sid(sid)
                && is_valid_symbolic_appcontainer_sid(sid) =>
        {
            let brand = load_windows_brand_config()
                .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
            let seq = AC_SEQ.fetch_add(1, Ordering::Relaxed);
            let profile_name = format!("{}.sbx.{}.{}", brand.namespace, std::process::id(), seq);
            let disp = format!("{} Sandbox", brand.short_name);
            let ac = provision_app_container(&profile_name, &disp, "Scoped AppContainer sandbox")
                .map_err(|err| SandboxError::ContainmentSetup(err.to_string()))?;
            (
                EphemeralAppContainerGuard(Some(profile_name)),
                Some(ac.sid_string),
            )
        }
        Some(sid) => (EphemeralAppContainerGuard(None), Some(sid.to_string())),
        None => (EphemeralAppContainerGuard(None), None),
    };

    let is_appcontainer_sid = effective_sandbox_sid
        .as_deref()
        .is_some_and(is_kernel_appcontainer_package_sid);
    if is_appcontainer_sid {
        append_appcontainer_sys_env(&mut env_pairs);
    }
    let env_utf16 = build_unicode_env_block_utf16(&env_pairs)?;

    let _acl_guard = if !spec.deny_paths.is_empty() {
        if let Some(sid) = effective_sandbox_sid.as_deref() {
            if ac_profile_guard.0.is_none() {
                return Err(SandboxError::ContainmentSetup(
                    "deny_paths need the per-launch AppContainer the engine provisions from a \
                     symbolic S-1-15-2 SID: an account or caller-supplied package SID is shared \
                     between launches, so one launch's Deny ACE would outlive or undo another's"
                        .into(),
                ));
            }
            let plans: Vec<DenyAcePlan> = spec
                .deny_paths
                .iter()
                .map(|p| DenyAcePlan {
                    target_path: p.to_string_lossy().into_owned(),
                    sandbox_sid: sid.to_string(),
                    deny_read_write: true,
                    deny_execute: true,
                })
                .collect();
            match apply_deny_aces(&plans) {
                Ok(journal) => Some(AclJournalGuard(journal)),
                Err(err) => {
                    return Err(SandboxError::ContainmentSetup(format!(
                        "failed to apply Windows Deny ACEs: {err}"
                    )));
                }
            }
        } else {
            partial_parts.push("deny_paths NTFS ACEs skipped without windows_sandbox_sid".into());
            None
        }
    } else {
        None
    };

    let mut wfp_enforced = false;
    let _wfp_guard = if spec.unshare_network {
        if let Some(sid) = effective_sandbox_sid.as_deref() {
            let principal = if is_appcontainer_sid {
                WfpPrincipalKey::AppContainerPackageSid {
                    package_sid: sid.to_string(),
                }
            } else {
                WfpPrincipalKey::SandboxSid {
                    sid: sid.to_string(),
                }
            };
            match plan_session_wfp_filters_from_runtime(principal, None)
                .and_then(|plan| apply_wfp_sublayer_plan(&plan))
            {
                Ok(applied) if applied.applied => {
                    wfp_enforced = true;
                    Some(WfpFilterGuard(Some(applied)))
                }
                Ok(applied) => {
                    if !is_appcontainer_sid {
                        partial_parts
                            .push(format!("WFP session filters skipped: {}", applied.detail));
                    }
                    None
                }
                Err(err) => {
                    if !is_appcontainer_sid {
                        partial_parts.push(format!("WFP network plan unavailable: {err}"));
                    }
                    None
                }
            }
        } else {
            partial_parts.push("WFP network isolation skipped without windows_sandbox_sid".into());
            None
        }
    } else {
        None
    };

    let (exit_code, mut mechanisms) = launch_and_wait_windows_contained(WinLaunchRequest {
        app_utf16,
        cmd_utf16,
        env_utf16,
        workdir_utf16,
        memory_limit_bytes: spec.memory_limit_bytes,
        active_process_limit: spec.active_process_limit,
        token_mode: spec.windows_token,
        sandbox_sid: effective_sandbox_sid.clone(),
        privilege: spec.privilege,
        integrity: if spec.mode == ContainmentMode::ObserveOnly {
            WinIntegrityTarget::Standard
        } else {
            WinIntegrityTarget::Low
        },
        mitigations: if is_engine_child {
            WinMitigationProfile::StrictEngineChild
        } else {
            WinMitigationProfile::Baseline
        },
    })?;

    mechanisms.push(EnforcedMechanism::EnvSanitized);
    if spec.workdir.is_some() {
        mechanisms.push(EnforcedMechanism::WorkdirScoped);
    }

    if effective_sandbox_sid.is_none() {
        partial_parts.push(
            "Low Integrity restricted token active without AppContainer or sandbox SID".into(),
        );
    } else if spec.windows_token == WindowsTokenMode::StandardJobOnly && !is_appcontainer_sid {
        partial_parts.push("standard-job launch without restricted token or AppContainer".into());
    }
    if is_engine_child && is_appcontainer_sid && spec.active_process_limit == 0 {
        partial_parts.push(crate::spawn_os::CHILD_PROCESS_UNLIMITED.into());
    }
    if !spec.unshare_network && !is_appcontainer_sid {
        partial_parts.push("direct outbound network permitted (unshare_network=false)".into());
    }

    let (effective_assurance, partial_reason) = if spec.mode == ContainmentMode::ObserveOnly {
        (
            AssuranceLevel::Al1Observed,
            Some("observe-only launch without kernel namespace".into()),
        )
    } else if effective_sandbox_sid.is_some()
        && (!spec.unshare_network || wfp_enforced || is_appcontainer_sid)
        && partial_parts.is_empty()
    {
        (AssuranceLevel::Al3Contained, None)
    } else {
        let partial_summary = partial_parts.join("; ");
        warnings.push(partial_summary.clone());
        (AssuranceLevel::Al2Guided, Some(partial_summary))
    };

    Ok(SandboxExecutionReport {
        exit_code,
        success: exit_code == 0,
        sandbox_report: SandboxReport {
            mode: spec.mode,
            effective_assurance,
            stripped_env_vars,
            workdir: spec.workdir.as_ref().map(|d| d.display().to_string()),
            partial_reason,
        },
        enforced_mechanisms: mechanisms,
        warnings,
    })
}

#[cfg(windows)]
fn is_valid_symbolic_appcontainer_sid(sid: &str) -> bool {
    sid.strip_prefix("S-1-15-2-").is_some_and(|rest| {
        !rest.is_empty()
            && rest.split('-').all(|seg| {
                !seg.is_empty()
                    && seg.bytes().all(|b| b.is_ascii_digit())
                    && seg.parse::<u32>().is_ok()
            })
    })
}

#[cfg(windows)]
fn is_kernel_appcontainer_package_sid(sid: &str) -> bool {
    sid.strip_prefix("S-1-15-2-").is_some_and(|rest| {
        let mut count = 0usize;
        for seg in rest.split('-') {
            if seg.is_empty()
                || !seg.bytes().all(|b| b.is_ascii_digit())
                || seg.parse::<u32>().is_err()
            {
                return false;
            }
            count = count.saturating_add(1);
        }
        count >= 7
    })
}

#[cfg(windows)]
pub(crate) fn is_strict_engine_child(program: &str, spec: &OsContainmentSpec) -> bool {
    let base = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    base.starts_with("grdr-engine")
        || (spec.active_process_limit == 1
            && spec.privilege == PrivilegePolicy::DropAll
            && spec.unshare_network)
}

#[cfg(not(windows))]
pub fn execute_windows(
    _program: &str,
    _args: &[String],
    _spec: &OsContainmentSpec,
    _inherited_env: &[(String, String)],
) -> Result<SandboxExecutionReport, SandboxError> {
    Err(SandboxError::ContainmentSetup(
        "Windows job containment attempted on non-Windows host".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use crate::policy::{LinuxNamespaceMode, PrivilegePolicy, WindowsTokenMode};

    #[test]
    fn encodes_command_line_and_unicode_env_block() {
        let cmd = build_windows_command_line_utf16(
            "git",
            &["commit".into(), "-m".into(), "hello \"world\"".into()],
        )
        .unwrap();
        let decoded = String::from_utf16_lossy(&cmd);
        assert!(decoded.contains("\"hello \\\"world\\\"\"\0"));

        let empty_block = build_unicode_env_block_utf16(&[]).unwrap();
        assert_eq!(empty_block, vec![0, 0]);

        let block = build_unicode_env_block_utf16(&[
            ("PATH".into(), "C:\\Windows".into()),
            ("GRDR_CONTAINED".into(), "1".into()),
        ])
        .unwrap();
        assert!(block.ends_with(&[0, 0]));

        assert!(build_unicode_env_block_utf16(&[("".into(), "1".into())]).is_err());
        assert!(
            build_unicode_env_block_utf16(&[
                ("PATH".into(), "C:\\Windows".into()),
                ("path".into(), "C:\\Other".into()),
            ])
            .is_err()
        );
    }

    #[cfg(windows)]
    #[test]
    fn executes_real_child_inside_job_object_and_restricted_token() {
        let workdir = std::env::temp_dir();
        let inherited: Vec<(String, String)> = std::env::vars().collect();
        let mut spec = OsContainmentSpec {
            session_id: "sess-win-job".into(),
            agent_name: "test-runner".into(),
            mode: ContainmentMode::WorkspaceContained,
            workdir: Some(workdir.clone()),
            writable_paths: Vec::new(),
            read_only_paths: Vec::new(),
            deny_paths: Vec::new(),
            extra_allow_env: Vec::new(),
            strip_secret_env: true,
            extra_env: Vec::new(),
            memory_limit_bytes: 512 * 1024 * 1024,
            active_process_limit: 8,
            privilege: PrivilegePolicy::DropAll,
            linux_namespace: LinuxNamespaceMode::Direct,
            cgroup_dir: None,
            seccomp_denied_syscalls: Vec::new(),
            max_seccomp_rules: 64,
            unshare_network: false,
            macos_seatbelt_sbpl: None,
            windows_sandbox_sid: None,
            windows_token: WindowsTokenMode::Restricted,
        };
        let mut env_with_secret = inherited.clone();
        env_with_secret.push(("GITHUB_TOKEN".into(), "secret_should_be_stripped".into()));

        let report = execute_windows(
            "C:\\Windows\\System32\\cmd.exe",
            &["/C".into(), "exit".into(), "0".into()],
            &spec,
            &env_with_secret,
        )
        .unwrap();
        assert!(report.success);
        assert_eq!(report.exit_code, 0);
        assert_eq!(
            report.sandbox_report.effective_assurance,
            AssuranceLevel::Al2Guided
        );
        assert!(report.sandbox_report.partial_reason.is_some());
        assert!(
            report
                .enforced_mechanisms
                .contains(&EnforcedMechanism::WindowsJobObject)
        );
        assert!(
            report
                .enforced_mechanisms
                .contains(&EnforcedMechanism::WindowsRestrictedToken)
        );
        assert!(
            report
                .enforced_mechanisms
                .contains(&EnforcedMechanism::WindowsMitigationPolicy)
        );
        assert!(
            report
                .sandbox_report
                .stripped_env_vars
                .contains(&"GITHUB_TOKEN".to_string())
        );

        spec.windows_token = WindowsTokenMode::StandardJobOnly;
        let fail_report = execute_windows(
            "C:\\Windows\\System32\\cmd.exe",
            &["/C".into(), "exit".into(), "7".into()],
            &spec,
            &inherited,
        )
        .unwrap();
        assert!(!fail_report.success);
        assert_eq!(fail_report.exit_code, 7);

        spec.deny_paths = vec![workdir.join("secret.env")];
        assert!(matches!(
            execute_windows(
                "C:\\Windows\\System32\\cmd.exe",
                &["/C".into(), "exit".into(), "0".into()],
                &spec,
                &inherited,
            ),
            Err(SandboxError::InvalidPolicy(_))
        ));

        spec.deny_paths.clear();
        assert!(matches!(
            execute_windows("grdr_nonexistent_binary_99999.exe", &[], &spec, &inherited),
            Err(SandboxError::ProcessLaunch(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn executes_appcontainer_with_deny_ace_journal_and_strict_engine_mitigations() {
        use grdr_sensor_windows::{provision_app_container, remove_app_container};

        let profile = format!("grdr.sbx.unit.{}", std::process::id());
        let ac = provision_app_container(&profile, "Sandbox Engine Unit", "Test AppContainer")
            .expect("provision appcontainer");
        let workdir = std::env::temp_dir().join(format!("grdr-sbx-work-{}", std::process::id()));
        let deny_dir = std::env::temp_dir().join(format!("grdr-sbx-deny-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&workdir);
        let _ = std::fs::create_dir_all(&deny_dir);

        let inherited: Vec<(String, String)> = std::env::vars().collect();
        let ac_spec = OsContainmentSpec {
            session_id: "sess-win-ac".into(),
            agent_name: "test-ac".into(),
            mode: ContainmentMode::WorkspaceContained,
            workdir: Some(workdir.clone()),
            writable_paths: Vec::new(),
            read_only_paths: Vec::new(),
            deny_paths: vec![deny_dir.clone()],
            extra_allow_env: Vec::new(),
            strip_secret_env: true,
            extra_env: Vec::new(),
            memory_limit_bytes: 512 * 1024 * 1024,
            active_process_limit: 4,
            privilege: PrivilegePolicy::DropAll,
            linux_namespace: LinuxNamespaceMode::Direct,
            cgroup_dir: None,
            seccomp_denied_syscalls: Vec::new(),
            max_seccomp_rules: 64,
            unshare_network: true,
            macos_seatbelt_sbpl: None,
            windows_sandbox_sid: Some("S-1-15-2-1".into()),
            windows_token: WindowsTokenMode::Restricted,
        };
        let ac_report = execute_windows(
            "C:\\Windows\\System32\\cmd.exe",
            &["/C".into(), "exit".into(), "0".into()],
            &ac_spec,
            &inherited,
        )
        .expect("run child in AppContainer with Deny ACE journal");
        assert!(ac_report.success);
        assert_eq!(
            ac_report.sandbox_report.effective_assurance,
            AssuranceLevel::Al3Contained
        );
        assert!(
            ac_report
                .enforced_mechanisms
                .contains(&EnforcedMechanism::WindowsRestrictedToken)
        );

        for shared_sid in [
            "S-1-5-21-1000-2000-3000-1001".to_string(),
            ac.sid_string.clone(),
        ] {
            let shared_sid_spec = OsContainmentSpec {
                windows_sandbox_sid: Some(shared_sid),
                ..ac_spec.clone()
            };
            assert!(matches!(
                execute_windows(
                    "C:\\Windows\\System32\\cmd.exe",
                    &["/C".into(), "exit".into(), "0".into()],
                    &shared_sid_spec,
                    &inherited,
                ),
                Err(SandboxError::ContainmentSetup(reason)) if reason.contains("per-launch")
            ));
        }

        let engine_spec = OsContainmentSpec {
            session_id: "sess-win-engine".into(),
            agent_name: "grdr-engine".into(),
            mode: ContainmentMode::WorkspaceContained,
            workdir: Some(workdir.clone()),
            writable_paths: Vec::new(),
            read_only_paths: Vec::new(),
            deny_paths: Vec::new(),
            extra_allow_env: Vec::new(),
            strip_secret_env: true,
            extra_env: Vec::new(),
            memory_limit_bytes: 256 * 1024 * 1024,
            active_process_limit: 1,
            privilege: PrivilegePolicy::DropAll,
            linux_namespace: LinuxNamespaceMode::Direct,
            cgroup_dir: None,
            seccomp_denied_syscalls: Vec::new(),
            max_seccomp_rules: 64,
            unshare_network: true,
            macos_seatbelt_sbpl: None,
            windows_sandbox_sid: Some("S-1-5-21-1000-2000-3000-1001".into()),
            windows_token: WindowsTokenMode::Restricted,
        };
        let eng_report = execute_windows(
            "C:\\Windows\\System32\\cmd.exe",
            &["/C".into(), "exit".into(), "0".into()],
            &engine_spec,
            &inherited,
        )
        .expect("run child with WRITE_RESTRICTED + Low IL + strict engine mitigations");
        assert!(eng_report.success);
        assert!(
            eng_report
                .enforced_mechanisms
                .contains(&EnforcedMechanism::WindowsMitigationPolicy)
        );
        assert!(
            eng_report
                .enforced_mechanisms
                .contains(&EnforcedMechanism::WindowsRestrictedToken)
        );

        let downgraded_spec = OsContainmentSpec {
            windows_token: WindowsTokenMode::StandardJobOnly,
            unshare_network: false,
            ..engine_spec
        };
        let downgraded_report = execute_windows(
            "C:\\Windows\\System32\\cmd.exe",
            &["/C".into(), "exit".into(), "0".into()],
            &downgraded_spec,
            &inherited,
        )
        .expect("run StandardJobOnly without AppContainer or WFP");
        assert_eq!(
            downgraded_report.sandbox_report.effective_assurance,
            AssuranceLevel::Al2Guided
        );
        let reason = downgraded_report
            .sandbox_report
            .partial_reason
            .as_deref()
            .expect("partial reason when StandardJobOnly and direct network active");
        assert!(reason.contains("standard-job"));
        assert!(reason.contains("unshare_network=false"));

        let _ = std::fs::remove_dir_all(&workdir);
        let _ = std::fs::remove_dir_all(&deny_dir);
        let _ = remove_app_container(&profile);
    }
}
