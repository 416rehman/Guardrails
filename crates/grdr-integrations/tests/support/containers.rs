// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Real-service harness for container-backed integration tests.
//!
//! A test names the service it needs. The harness reuses an already running
//! instance when `GRDR_IT_<NAME>_<PORT>` holds its address, otherwise it starts
//! the image with the local Docker CLI. Without a Docker engine running Linux
//! containers (none installed, or a Windows-container engine) the test skips
//! and says so, unless `GRDR_IT_REQUIRE_CONTAINERS` is set, which turns a
//! missing engine into a failure for CI jobs that must exercise the services.

use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const REQUIRE_ENV: &str = "GRDR_IT_REQUIRE_CONTAINERS";
const READY_TIMEOUT: Duration = Duration::from_secs(90);
const READY_POLL: Duration = Duration::from_millis(250);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);

pub struct ServiceSpec {
    pub name: &'static str,
    pub image: &'static str,
    pub ports: &'static [u16],
    pub env: &'static [(&'static str, &'static str)],
    pub args: &'static [&'static str],
}

pub struct RunningService {
    addrs: Vec<(u16, SocketAddr)>,
    container_id: Option<String>,
}

#[derive(Debug, PartialEq)]
enum Engine {
    Unreachable,
    OtherOs(String),
    Linux,
}

impl RunningService {
    pub fn addr(&self, container_port: u16) -> Option<SocketAddr> {
        self.addrs
            .iter()
            .find(|(port, _)| *port == container_port)
            .map(|(_, addr)| *addr)
    }
}

impl Drop for RunningService {
    fn drop(&mut self) {
        let Some(id) = self.container_id.take() else {
            return;
        };
        if let Err(err) = Command::new("docker")
            .args(["rm", "-f", &id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            eprintln!("could not remove container {id}: {err}");
        }
    }
}

/// `Ok(None)` means the test must return early: the skip reason is already printed.
pub fn acquire(spec: &ServiceSpec) -> Result<Option<RunningService>, String> {
    if let Some(service) = external_service(spec) {
        return Ok(Some(service));
    }
    match Engine::probe() {
        Engine::Linux => start_container(spec).map(Some),
        Engine::Unreachable => unavailable(spec, "no Docker engine reachable"),
        Engine::OtherOs(os) => unavailable(
            spec,
            &format!("Docker engine runs {os} containers, the image needs Linux"),
        ),
    }
}

pub async fn wait_http_ok(url: &str) -> Result<(), String> {
    let deadline = Instant::now() + READY_TIMEOUT;
    let client = reqwest::Client::new();
    loop {
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => return Ok(()),
            Ok(resp) if Instant::now() >= deadline => {
                return Err(format!("{url} answered {}", resp.status()));
            }
            Err(err) if Instant::now() >= deadline => return Err(format!("{url}: {err}")),
            _ => tokio::time::sleep(READY_POLL).await,
        }
    }
}

fn unavailable(spec: &ServiceSpec, reason: &str) -> Result<Option<RunningService>, String> {
    if std::env::var_os(REQUIRE_ENV).is_some() {
        return Err(format!("{} required but unavailable: {reason}", spec.name));
    }
    eprintln!(
        "SKIPPED: {} container test ({reason}); set {REQUIRE_ENV} to make this fatal",
        spec.name
    );
    Ok(None)
}

fn external_service(spec: &ServiceSpec) -> Option<RunningService> {
    let addrs = spec
        .ports
        .iter()
        .map(|port| {
            let key = format!("GRDR_IT_{}_{port}", spec.name.to_ascii_uppercase());
            let addr = std::env::var(key).ok()?.parse::<SocketAddr>().ok()?;
            Some((*port, addr))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(RunningService {
        addrs,
        container_id: None,
    })
}

impl Engine {
    fn probe() -> Self {
        let os_type = Command::new("docker")
            .args(["info", "--format", "{{.OSType}}"])
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
        Self::from_os_type(os_type.as_deref())
    }

    fn from_os_type(os_type: Option<&str>) -> Self {
        match os_type.map(str::trim) {
            None | Some("") => Self::Unreachable,
            Some("linux") => Self::Linux,
            Some(other) => Self::OtherOs(other.to_owned()),
        }
    }
}

fn start_container(spec: &ServiceSpec) -> Result<RunningService, String> {
    let mut run = Command::new("docker");
    run.args(["run", "-d", "--rm"]);
    for port in spec.ports {
        run.arg("-p").arg(format!("127.0.0.1::{port}"));
    }
    for (key, value) in spec.env {
        run.arg("-e").arg(format!("{key}={value}"));
    }
    run.arg(spec.image).args(spec.args);
    let output = run.output().map_err(|e| format!("docker run: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "docker run {} failed: {}",
            spec.image,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let id = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let mut service = RunningService {
        addrs: Vec::new(),
        container_id: Some(id.clone()),
    };
    for port in spec.ports {
        let addr = published_addr(&id, *port)?;
        wait_tcp(addr)?;
        service.addrs.push((*port, addr));
    }
    Ok(service)
}

fn published_addr(container_id: &str, container_port: u16) -> Result<SocketAddr, String> {
    let output = Command::new("docker")
        .args(["port", container_id, &format!("{container_port}/tcp")])
        .output()
        .map_err(|e| format!("docker port: {e}"))?;
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.trim().parse::<SocketAddr>().ok())
        .ok_or_else(|| format!("no published address for container port {container_port}"))
}

fn wait_tcp(addr: SocketAddr) -> Result<(), String> {
    let deadline = Instant::now() + READY_TIMEOUT;
    while TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).is_err() {
        if Instant::now() >= deadline {
            return Err(format!("{addr} did not accept connections in time"));
        }
        std::thread::sleep(READY_POLL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Engine;

    #[test]
    fn only_a_linux_engine_can_run_the_service_images() {
        assert_eq!(Engine::from_os_type(Some("linux\n")), Engine::Linux);
        assert_eq!(
            Engine::from_os_type(Some("windows\r\n")),
            Engine::OtherOs("windows".to_owned())
        );
        assert_eq!(Engine::from_os_type(None), Engine::Unreachable);
    }
}
