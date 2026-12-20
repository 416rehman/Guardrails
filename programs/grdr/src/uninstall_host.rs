// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! What `grdr uninstall` asks of the operating system: run a program, read the installer's
//! product code and reach this device's key.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(any(windows, target_os = "macos", test))]
use std::time::{Duration, Instant};

use grdr_crypto::KeyFileScope;
use grdr_identity::device_keystore::{
    DeviceKeyBackendKind, HardwareProbeResult, KeyCustodyTier, open_platform_device_key_store,
    probe_host_hardware_backend,
};

const DEVICE_KEY_LABEL: &str = "daemon-device";
const AUTHORISATION_ENV: &str = "GRDR_UNINSTALL_AUTHORISATION";
#[cfg(any(target_os = "macos", test))]
pub(crate) const LAUNCHCTL_PATH: &str = "/bin/launchctl";
#[cfg(target_os = "macos")]
const LAUNCHCTL_NOT_FOUND_EXIT: i32 = 113;
#[cfg(target_os = "macos")]
const KILL_PATH: &str = "/bin/kill";
#[cfg(windows)]
const WIN32_SERVICE_STOPPED: u32 = 1;
#[cfg(windows)]
const WIN32_SERVICE_STOP_PENDING: u32 = 3;
#[cfg(windows)]
const WIN32_SERVICE_RUNNING: u32 = 4;
#[cfg(windows)]
const WIN32_ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowsServiceState {
    NotInstalled,
    Stopped,
    StopPending,
    Running,
    Other(u32),
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MacOsDaemonState {
    NotLoaded,
    Loaded { pid: Option<u32> },
}

#[cfg(any(target_os = "macos", test))]
impl MacOsDaemonState {
    fn describe(self) -> String {
        match self {
            Self::NotLoaded => "not-loaded".to_owned(),
            Self::Loaded { pid: Some(pid) } => format!("loaded (pid {pid})"),
            Self::Loaded { pid: None } => "loaded".to_owned(),
        }
    }
}

pub(crate) trait Host {
    /// Runs `program` to completion and returns its exit code.
    fn run(&self, program: &str, args: &[String]) -> Result<i32, String>;

    fn run_argv(&self, argv: &[String]) -> Result<i32, String> {
        match argv.split_first() {
            Some((program, rest)) => self.run(program, rest),
            None => Err("an empty command".to_owned()),
        }
    }

    /// Queries the current Windows SCM state of `service`, if present.
    #[cfg(any(windows, test))]
    fn windows_service_state(&self, service: &str) -> Result<WindowsServiceState, String>;

    /// Queries the current macOS launchd state of `system/<label>`, if loaded.
    #[cfg(any(target_os = "macos", test))]
    fn macos_daemon_state(&self, label: &str) -> Result<MacOsDaemonState, String>;

    /// Reports whether `pid` is still alive after launchd removes its service entry.
    #[cfg(any(target_os = "macos", test))]
    fn process_alive(&self, pid: u32) -> Result<bool, String>;

    /// Reads an arbitrary monotonic duration for bounded polling.
    #[cfg(any(windows, target_os = "macos", test))]
    fn monotonic_time(&self) -> Duration;

    /// Sleeps between service-stop status polls.
    #[cfg(any(windows, target_os = "macos", test))]
    fn sleep(&self, duration: Duration);

    /// Deletes the persistent network filters, sublayer and provider; returns the filters removed.
    fn remove_network_fences(&self) -> Result<usize, String>;

    /// The installer's product code recorded under a registry value, when there is one.
    fn registry_value(&self, key: &str, value: &str) -> Option<String>;

    fn device_key_id(&self, data_dir: &Path) -> Result<String, String>;

    fn delete_device_key(&self, data_dir: &Path) -> Result<(), String>;
}

pub(crate) struct OsHost {
    authorisation: Option<PathBuf>,
    #[cfg(any(windows, target_os = "macos", test))]
    started_at: Instant,
}

#[cfg(any(windows, test))]
impl WindowsServiceState {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::NotInstalled => "not-installed",
            Self::Stopped => "stopped",
            Self::StopPending => "stop-pending",
            Self::Running => "running",
            Self::Other(_) => "other",
        }
    }
}

impl OsHost {
    /// The package manager runs the same removal again from its scripts; the authorisation goes
    /// to it by environment so a person is not asked twice.
    pub(crate) fn new(authorisation: Option<&Path>) -> Self {
        Self {
            authorisation: authorisation.and_then(|file| std::path::absolute(file).ok()),
            #[cfg(any(windows, target_os = "macos", test))]
            started_at: Instant::now(),
        }
    }

    fn command(&self, program: &str, args: &[String]) -> Command {
        let mut command = Command::new(program);
        command.args(args).stdin(Stdio::null());
        if let Some(file) = &self.authorisation {
            command.env(AUTHORISATION_ENV, file);
        }
        command
    }
}

impl Host for OsHost {
    fn run(&self, program: &str, args: &[String]) -> Result<i32, String> {
        let status = self
            .command(program, args)
            .status()
            .map_err(|err| err.to_string())?;
        Ok(status.code().unwrap_or(-1))
    }

    #[cfg(any(windows, test))]
    fn windows_service_state(&self, service: &str) -> Result<WindowsServiceState, String> {
        #[cfg(windows)]
        {
            if let Some(probe) = grdr_peer_os::win_peer::probe_scm_services(&[service])
                .into_iter()
                .next()
                .flatten()
            {
                return Ok(match probe.state_code {
                    WIN32_SERVICE_STOPPED => WindowsServiceState::Stopped,
                    WIN32_SERVICE_STOP_PENDING => WindowsServiceState::StopPending,
                    WIN32_SERVICE_RUNNING => WindowsServiceState::Running,
                    other => WindowsServiceState::Other(other),
                });
            }
            // `probe_scm_services` maps absent services and access errors alike to `None`; check
            // `sc.exe query` exit code so missing services pass while denied queries fail closed.
            let sys32 = grdr_peer_os::windows_system_directory().map_err(|err| err.to_string())?;
            let sc_path = PathBuf::from(sys32).join("sc.exe");
            let status = Command::new(sc_path)
                .args(["query", service])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|err| format!("failed querying Windows service `{service}`: {err}"))?;
            match status.code() {
                Some(WIN32_ERROR_SERVICE_DOES_NOT_EXIST) => Ok(WindowsServiceState::NotInstalled),
                Some(0) => Err(format!(
                    "Windows service `{service}` exists but could not be inspected via SCM"
                )),
                Some(code) => Err(format!(
                    "Windows SCM query for `{service}` failed with exit code {code}"
                )),
                None => Err(format!(
                    "Windows SCM query for `{service}` terminated unexpectedly"
                )),
            }
        }
        #[cfg(not(windows))]
        {
            Err(format!(
                "Windows SCM query for `{service}` is only supported on Windows"
            ))
        }
    }

    #[cfg(any(target_os = "macos", test))]
    fn macos_daemon_state(&self, label: &str) -> Result<MacOsDaemonState, String> {
        #[cfg(target_os = "macos")]
        {
            let domain = format!("system/{label}");
            let output = Command::new(LAUNCHCTL_PATH)
                .args(["print", &domain])
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .output()
                .map_err(|err| {
                    format!("failed running `{LAUNCHCTL_PATH} print {domain}`: {err}")
                })?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            if output.status.code() == Some(0) {
                let stdout = String::from_utf8_lossy(&output.stdout);
                return Ok(MacOsDaemonState::Loaded {
                    pid: parse_launchctl_pid(&stdout),
                });
            }
            if output.status.code() == Some(LAUNCHCTL_NOT_FOUND_EXIT)
                || stderr.contains("Could not find service")
            {
                return Ok(MacOsDaemonState::NotLoaded);
            }
            Err(format!(
                "`{LAUNCHCTL_PATH} print {domain}` failed (exit {:?}): {}",
                output.status.code(),
                stderr.trim()
            ))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(format!(
                "macOS launchd query for `{label}` is only supported on macOS"
            ))
        }
    }

    #[cfg(any(target_os = "macos", test))]
    fn process_alive(&self, pid: u32) -> Result<bool, String> {
        #[cfg(target_os = "macos")]
        {
            if pid <= 1 {
                return Err(format!("refusing to probe reserved pid {pid}"));
            }
            let output = Command::new(KILL_PATH)
                .args(["-0", &pid.to_string()])
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .output()
                .map_err(|err| format!("failed probing pid {pid} with `{KILL_PATH}`: {err}"))?;
            if output.status.success() {
                return Ok(true);
            }
            let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
            if stderr.contains("no such process") {
                return Ok(false);
            }
            if stderr.contains("operation not permitted") {
                return Ok(true);
            }
            Err(format!(
                "`{KILL_PATH} -0 {pid}` failed (exit {:?}): {}",
                output.status.code(),
                stderr.trim()
            ))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(format!(
                "macOS process check for pid {pid} is only supported on macOS"
            ))
        }
    }

    #[cfg(any(windows, target_os = "macos", test))]
    fn monotonic_time(&self) -> Duration {
        self.started_at.elapsed()
    }

    #[cfg(any(windows, target_os = "macos", test))]
    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }

    fn registry_value(&self, key: &str, value: &str) -> Option<String> {
        let output = self
            .command(
                "reg.exe",
                &["query".into(), key.into(), "/v".into(), value.into()],
            )
            .stderr(Stdio::null())
            .output()
            .ok()?;
        product_code(&String::from_utf8_lossy(&output.stdout))
    }

    fn remove_network_fences(&self) -> Result<usize, String> {
        #[cfg(windows)]
        {
            grdr_sensor_windows::remove_persistent_wfp_objects().map_err(|err| err.to_string())
        }
        #[cfg(not(windows))]
        {
            Ok(0)
        }
    }

    fn device_key_id(&self, data_dir: &Path) -> Result<String, String> {
        open_platform_device_key_store(data_dir, DEVICE_KEY_LABEL, KeyFileScope::Protected)
            .map(|store| store.descriptor().key_id.clone())
            .map_err(|err| err.to_string())
    }

    fn delete_device_key(&self, data_dir: &Path) -> Result<(), String> {
        let dir_existed = match std::fs::symlink_metadata(data_dir) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(err.to_string()),
        };
        if !dir_existed && !has_external_hardware_keystore(&probe_host_hardware_backend(data_dir)) {
            return Ok(());
        }
        let store =
            open_platform_device_key_store(data_dir, DEVICE_KEY_LABEL, KeyFileScope::Protected)
                .map_err(|err| err.to_string())?;
        let delete_res = store.delete_persisted_key().map_err(|err| err.to_string());
        if !dir_existed && store.custody_tier() == KeyCustodyTier::SoftwareFallback {
            match std::fs::symlink_metadata(data_dir) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {
                    if let Err(err) = std::fs::remove_dir(data_dir)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        return delete_res.and(Err(err.to_string()));
                    }
                }
                _ => {}
            }
        }
        delete_res
    }
}

/// Boots out `system/<label>` if loaded and waits for both launchd and its PID to exit.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn stop_launch_daemon_and_wait(
    label: &str,
    timeout_ms: u64,
    poll_ms: u64,
    host: &dyn Host,
) -> Result<Option<String>, String> {
    let mut observed_pid = match host.macos_daemon_state(label)? {
        MacOsDaemonState::NotLoaded => return Ok(None),
        MacOsDaemonState::Loaded { pid } => pid,
    };
    let domain = format!("system/{label}");
    let bootout_note = match host.run(LAUNCHCTL_PATH, &["bootout".to_owned(), domain]) {
        Ok(0) => None,
        Ok(code) => Some(format!("`{LAUNCHCTL_PATH}` exited {code}; carried on")),
        Err(err) => Some(format!("`{LAUNCHCTL_PATH}`: {err}")),
    };
    let timeout = Duration::from_millis(timeout_ms);
    let poll = Duration::from_millis(poll_ms.max(1));
    let start = host.monotonic_time();
    loop {
        let last_state = match host.macos_daemon_state(label)? {
            MacOsDaemonState::Loaded { pid } => {
                if pid.is_some() {
                    observed_pid = pid;
                }
                MacOsDaemonState::Loaded { pid }.describe()
            }
            MacOsDaemonState::NotLoaded => match observed_pid {
                Some(pid) if host.process_alive(pid)? => {
                    format!("unloaded, pid {pid} still exiting")
                }
                _ => return Ok(bootout_note),
            },
        };
        let remaining = timeout.checked_sub(host.monotonic_time().saturating_sub(start));
        match remaining {
            Some(rem) if !rem.is_zero() => host.sleep(poll.min(rem)),
            _ => {
                return Err(format!(
                    "LaunchDaemon did not stop within {timeout_ms} ms (last state: {last_state})"
                ));
            }
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_launchctl_pid(output: &str) -> Option<u32> {
    output
        .lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("pid = "))
        .and_then(|val| val.trim().parse::<u32>().ok())
        .filter(|pid| *pid > 1)
}

fn has_external_hardware_keystore(probe: &HardwareProbeResult) -> bool {
    matches!(
        probe,
        HardwareProbeResult::Available {
            backend: DeviceKeyBackendKind::WindowsCngTpm | DeviceKeyBackendKind::MacOsSecureEnclave,
            ..
        }
    )
}

/// The `{GUID}` a `reg query` line ends with.
fn product_code(output: &str) -> Option<String> {
    output
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .find(|token| is_guid(token))
        .map(str::to_owned)
}

fn is_guid(token: &str) -> bool {
    let Some(inner) = token.strip_prefix('{').and_then(|t| t.strip_suffix('}')) else {
        return false;
    };
    let groups: Vec<&str> = inner.split('-').collect();
    let lengths: Vec<usize> = groups.iter().map(|g| g.len()).collect();
    lengths == [8, 4, 4, 4, 12] && inner.chars().all(|c| c == '-' || c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_product_code_from_a_reg_query_line() {
        let out = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\GuardrailsADR\r\n    ProductCode    REG_SZ    {7E9B4C2A-31F5-4D88-9E12-6A4B8C0D5101}\r\n";
        assert_eq!(
            product_code(out).as_deref(),
            Some("{7E9B4C2A-31F5-4D88-9E12-6A4B8C0D5101}")
        );
    }

    #[test]
    fn ignores_output_that_is_not_a_guid() {
        assert_eq!(product_code("ProductCode REG_SZ {not-a-guid}"), None);
        assert_eq!(
            product_code("ERROR: The system was unable to find the specified registry key"),
            None
        );
    }

    #[test]
    fn external_hardware_keystore_gate_distinguishes_os_stores() {
        assert!(has_external_hardware_keystore(
            &HardwareProbeResult::Available {
                backend: DeviceKeyBackendKind::WindowsCngTpm,
                custody_tier: KeyCustodyTier::HardwareTpm,
            }
        ));
        assert!(has_external_hardware_keystore(
            &HardwareProbeResult::Available {
                backend: DeviceKeyBackendKind::MacOsSecureEnclave,
                custody_tier: KeyCustodyTier::SecureEnclave,
            }
        ));
        assert!(!has_external_hardware_keystore(
            &HardwareProbeResult::Available {
                backend: DeviceKeyBackendKind::LinuxTpm2,
                custody_tier: KeyCustodyTier::HardwareTpm,
            }
        ));
        assert!(!has_external_hardware_keystore(
            &HardwareProbeResult::Unavailable {
                backend: DeviceKeyBackendKind::WindowsCngTpm,
                detail: "no tpm".to_owned(),
            }
        ));
    }

    #[test]
    fn parses_launchctl_pid_and_ignores_reserved_values() {
        let running =
            "system/com.guardrailshq.grdr.daemon = {\n\tstate = running\n\tpid = 54810\n}\n";
        assert_eq!(parse_launchctl_pid(running), Some(54810));
        let stopped = "system/com.guardrailshq.grdr.daemon = {\n\tstate = not running\n}\n";
        assert_eq!(parse_launchctl_pid(stopped), None);
        assert_eq!(parse_launchctl_pid("\tpid = 0\n"), None);
        assert_eq!(parse_launchctl_pid("\tpid = 1\n"), None);
        assert_eq!(parse_launchctl_pid("\tpid = nope\n"), None);
    }
}
