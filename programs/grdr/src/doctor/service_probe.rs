// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Read-only OS service manager probes for `grdr doctor` (Windows SCM & Scheduled Task,
//! Linux systemd system/user units, macOS launchd LaunchDaemon/LaunchAgent).

use grdr_model::InstallProfile;

use crate::brand::brand_paths;
use crate::doctor::model::{ServiceManagerKind, ServiceProbePort, ServiceProbeResult};

pub struct SystemServiceProbe;

impl ServiceProbePort for SystemServiceProbe {
    fn probe_service(&self, profile: InstallProfile) -> ServiceProbeResult {
        probe_os_service(profile)
    }
}

#[cfg(windows)]
fn probe_os_service(profile: InstallProfile) -> ServiceProbeResult {
    let Ok(paths) = brand_paths() else {
        return ServiceProbeResult::Unavailable {
            manager: ServiceManagerKind::WindowsScm,
            service_name: "daemon".to_owned(),
            detail: "brand metadata unavailable".to_owned(),
        };
    };
    if profile == InstallProfile::Protected {
        let refs: Vec<&str> = paths.scm_service_names.iter().map(String::as_str).collect();
        let probes = grdr_peer_os::win_peer::probe_scm_services(&refs);
        for (name, probe_opt) in paths.scm_service_names.iter().zip(probes) {
            if let Some(probe) = probe_opt {
                if probe.running {
                    return ServiceProbeResult::Running {
                        manager: ServiceManagerKind::WindowsScm,
                        service_name: name.clone(),
                        pid: probe.pid,
                    };
                }
                return ServiceProbeResult::Stopped {
                    manager: ServiceManagerKind::WindowsScm,
                    service_name: name.clone(),
                    detail: format!("SCM state code {}", probe.state_code),
                };
            }
        }
        return ServiceProbeResult::NotInstalled {
            manager: ServiceManagerKind::WindowsScm,
            service_name: paths.windows_daemon_service.to_owned(),
        };
    }

    let task_name = format!("{}-user-daemon", paths.windows_daemon_service);
    probe_windows_scheduled_task(&task_name)
}

#[cfg(windows)]
fn probe_windows_scheduled_task(task_name: &str) -> ServiceProbeResult {
    let sys_root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let schtasks = sys_root.join("System32").join("schtasks.exe");
    match std::process::Command::new(&schtasks)
        .args(["/Query", "/TN", task_name, "/FO", "LIST"])
        .output()
    {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout
                .lines()
                .any(|l| l.to_ascii_lowercase().contains("running"))
            {
                ServiceProbeResult::Running {
                    manager: ServiceManagerKind::WindowsScheduledTask,
                    service_name: task_name.to_owned(),
                    pid: None,
                }
            } else {
                ServiceProbeResult::Stopped {
                    manager: ServiceManagerKind::WindowsScheduledTask,
                    service_name: task_name.to_owned(),
                    detail: "scheduled task registered but not running".to_owned(),
                }
            }
        }
        Ok(_) => ServiceProbeResult::NotInstalled {
            manager: ServiceManagerKind::WindowsScheduledTask,
            service_name: task_name.to_owned(),
        },
        Err(err) => ServiceProbeResult::Unavailable {
            manager: ServiceManagerKind::WindowsScheduledTask,
            service_name: task_name.to_owned(),
            detail: err.to_string(),
        },
    }
}

#[cfg(target_os = "linux")]
fn probe_os_service(profile: InstallProfile) -> ServiceProbeResult {
    let Ok(paths) = brand_paths() else {
        return ServiceProbeResult::Unavailable {
            manager: ServiceManagerKind::SystemdSystem,
            service_name: "daemon".to_owned(),
            detail: "brand metadata unavailable".to_owned(),
        };
    };
    let unit = format!("{}-daemon.service", paths.linux_systemd_unit_prefix);
    let (manager, unit_paths, user_flag) = match profile {
        InstallProfile::Protected => (
            ServiceManagerKind::SystemdSystem,
            vec![
                std::path::PathBuf::from("/etc/systemd/system").join(&unit),
                std::path::PathBuf::from("/usr/lib/systemd/system").join(&unit),
                std::path::PathBuf::from("/lib/systemd/system").join(&unit),
            ],
            false,
        ),
        InstallProfile::User => {
            let mut dirs = Vec::new();
            if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
                dirs.push(home.join(".config/systemd/user").join(&unit));
            }
            dirs.push(std::path::PathBuf::from("/usr/lib/systemd/user").join(&unit));
            (ServiceManagerKind::SystemdUser, dirs, true)
        }
    };
    let installed = unit_paths.iter().any(|p| p.is_file());
    let systemctl = if std::path::Path::new("/usr/bin/systemctl").is_file() {
        "/usr/bin/systemctl"
    } else {
        "/bin/systemctl"
    };
    let mut cmd = std::process::Command::new(systemctl);
    if user_flag {
        cmd.arg("--user");
    }
    cmd.args(["is-active", &unit]);
    match cmd.output() {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if out.status.success() && text == "active" {
                ServiceProbeResult::Running {
                    manager,
                    service_name: unit,
                    pid: None,
                }
            } else if installed {
                ServiceProbeResult::Stopped {
                    manager,
                    service_name: unit,
                    detail: if text.is_empty() {
                        "inactive".to_owned()
                    } else {
                        text
                    },
                }
            } else {
                ServiceProbeResult::NotInstalled {
                    manager,
                    service_name: unit,
                }
            }
        }
        Err(_) if !installed => ServiceProbeResult::NotInstalled {
            manager,
            service_name: unit,
        },
        Err(err) => ServiceProbeResult::Unavailable {
            manager,
            service_name: unit,
            detail: err.to_string(),
        },
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn macos_user_agent_labels(macos_agent_label: &str, namespace: &str) -> [String; 2] {
    [
        macos_agent_label.to_owned(),
        format!("homebrew.mxcl.{namespace}"),
    ]
}

#[cfg(any(target_os = "macos", test))]
fn macos_user_agent_targets(uid: u32, label: &str) -> [String; 2] {
    [format!("gui/{uid}/{label}"), format!("user/{uid}/{label}")]
}

#[cfg(target_os = "macos")]
fn probe_macos_launchd_target(
    manager: ServiceManagerKind,
    label: &str,
    plist_path: &std::path::Path,
    target: &str,
) -> ServiceProbeResult {
    let installed = plist_path.is_file();
    match std::process::Command::new("/bin/launchctl")
        .args(["print", target])
        .output()
    {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.contains("state = running") {
                ServiceProbeResult::Running {
                    manager,
                    service_name: label.to_owned(),
                    pid: None,
                }
            } else {
                ServiceProbeResult::Stopped {
                    manager,
                    service_name: label.to_owned(),
                    detail: "launchd job loaded but not running".to_owned(),
                }
            }
        }
        Ok(_) if installed => ServiceProbeResult::Stopped {
            manager,
            service_name: label.to_owned(),
            detail: "plist present but launchd job not loaded".to_owned(),
        },
        Ok(_) => ServiceProbeResult::NotInstalled {
            manager,
            service_name: label.to_owned(),
        },
        Err(err) => ServiceProbeResult::Unavailable {
            manager,
            service_name: label.to_owned(),
            detail: err.to_string(),
        },
    }
}

#[cfg(target_os = "macos")]
fn probe_os_service(profile: InstallProfile) -> ServiceProbeResult {
    let Ok(paths) = brand_paths() else {
        return ServiceProbeResult::Unavailable {
            manager: ServiceManagerKind::LaunchdDaemon,
            service_name: "daemon".to_owned(),
            detail: "brand metadata unavailable".to_owned(),
        };
    };
    if profile == InstallProfile::Protected {
        let label = paths.macos_daemon_label.to_owned();
        let plist =
            std::path::PathBuf::from("/Library/LaunchDaemons").join(format!("{label}.plist"));
        return probe_macos_launchd_target(
            ServiceManagerKind::LaunchdDaemon,
            &label,
            &plist,
            &format!("system/{label}"),
        );
    }

    let uid = grdr_peer_os::unix_peer::current_effective_ids().map_or(0, |ids| ids.0);
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let labels = macos_user_agent_labels(paths.macos_agent_label, paths.namespace);
    let mut first_stopped = None;
    let mut first_unavailable = None;
    for label in &labels {
        let plist = home.as_ref().map_or_else(
            || std::path::PathBuf::from(format!("{label}.plist")),
            |h| {
                h.join("Library/LaunchAgents")
                    .join(format!("{label}.plist"))
            },
        );
        for target in macos_user_agent_targets(uid, label) {
            let result = probe_macos_launchd_target(
                ServiceManagerKind::LaunchdAgent,
                label,
                &plist,
                &target,
            );
            match &result {
                ServiceProbeResult::Running { .. } => return result,
                ServiceProbeResult::Stopped { .. } if first_stopped.is_none() => {
                    first_stopped = Some(result);
                }
                ServiceProbeResult::Unavailable { .. } if first_unavailable.is_none() => {
                    first_unavailable = Some(result);
                }
                _ => {}
            }
        }
    }
    first_stopped
        .or(first_unavailable)
        .unwrap_or_else(|| ServiceProbeResult::NotInstalled {
            manager: ServiceManagerKind::LaunchdAgent,
            service_name: paths.macos_agent_label.to_owned(),
        })
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn probe_os_service(profile: InstallProfile) -> ServiceProbeResult {
    let manager = match profile {
        InstallProfile::Protected => ServiceManagerKind::SystemdSystem,
        InstallProfile::User => ServiceManagerKind::SystemdUser,
    };
    ServiceProbeResult::Unavailable {
        manager,
        service_name: "daemon".to_owned(),
        detail: "unsupported OS service manager".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::{macos_user_agent_labels, macos_user_agent_targets};

    #[test]
    fn macos_user_agent_candidates_include_brand_and_homebrew_labels() {
        let labels = macos_user_agent_labels("com.guardrailshq.grdr.agent", "grdr");
        assert_eq!(labels[0], "com.guardrailshq.grdr.agent");
        assert_eq!(labels[1], "homebrew.mxcl.grdr");
    }

    #[test]
    fn macos_user_agent_targets_cover_gui_and_user_domains() {
        let targets = macos_user_agent_targets(501, "homebrew.mxcl.grdr");
        assert_eq!(
            targets,
            ["gui/501/homebrew.mxcl.grdr", "user/501/homebrew.mxcl.grdr"]
        );
    }
}
