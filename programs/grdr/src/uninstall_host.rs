// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! What `grdr uninstall` asks of the operating system: run a program, read the installer's
//! product code and reach this device's key.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use grdr_crypto::KeyFileScope;
use grdr_identity::device_keystore::open_platform_device_key_store;

const DEVICE_KEY_LABEL: &str = "daemon-device";
const AUTHORISATION_ENV: &str = "GRDR_UNINSTALL_AUTHORISATION";

pub(crate) trait Host {
    /// Runs `program` to completion and returns its exit code.
    fn run(&self, program: &str, args: &[String]) -> Result<i32, String>;

    fn run_argv(&self, argv: &[String]) -> Result<i32, String> {
        match argv.split_first() {
            Some((program, rest)) => self.run(program, rest),
            None => Err("an empty command".to_owned()),
        }
    }

    /// The installer's product code recorded under a registry value, when there is one.
    fn registry_value(&self, key: &str, value: &str) -> Option<String>;

    fn device_key_id(&self, data_dir: &Path) -> Result<String, String>;

    fn delete_device_key(&self, data_dir: &Path) -> Result<(), String>;
}

pub(crate) struct OsHost {
    authorisation: Option<PathBuf>,
}

impl OsHost {
    /// The package manager runs the same removal again from its scripts; the authorisation goes
    /// to it by environment so a person is not asked twice.
    pub(crate) fn new(authorisation: Option<&Path>) -> Self {
        Self {
            authorisation: authorisation.and_then(|file| std::path::absolute(file).ok()),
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
        #[cfg(windows)]
        if status.code() == Some(0)
            && program.eq_ignore_ascii_case("sc.exe")
            && args.first().is_some_and(|a| a.eq_ignore_ascii_case("stop"))
            && let Some(service_name) = args.get(1)
        {
            wait_for_service_stopped(service_name);
        }
        Ok(status.code().unwrap_or(-1))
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

    fn device_key_id(&self, data_dir: &Path) -> Result<String, String> {
        open_platform_device_key_store(data_dir, DEVICE_KEY_LABEL, KeyFileScope::Protected)
            .map(|store| store.descriptor().key_id.clone())
            .map_err(|err| err.to_string())
    }

    fn delete_device_key(&self, data_dir: &Path) -> Result<(), String> {
        open_platform_device_key_store(data_dir, DEVICE_KEY_LABEL, KeyFileScope::Protected)
            .and_then(|store| store.delete_persisted_key())
            .map_err(|err| err.to_string())
    }
}

#[cfg(windows)]
fn wait_for_service_stopped(service_name: &str) {
    const WIN32_SERVICE_STOPPED: u32 = 1;
    const MAX_STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(15);
    const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
    let deadline = std::time::Instant::now() + MAX_STOP_WAIT;
    loop {
        let still_running = grdr_peer_os::win_peer::probe_scm_services(&[service_name])
            .into_iter()
            .next()
            .flatten()
            .is_some_and(|probe| probe.running || probe.state_code != WIN32_SERVICE_STOPPED);
        if !still_running || std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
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
}
