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
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const REQUIRE_ENV: &str = "GRDR_IT_REQUIRE_CONTAINERS";
const READY_TIMEOUT: Duration = Duration::from_secs(120);
const READY_POLL: Duration = Duration::from_millis(250);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const HTTP_POLL_TIMEOUT: Duration = Duration::from_secs(5);

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct ServiceSpec {
    pub name: &'static str,
    pub image: &'static str,
    pub entrypoint: Option<&'static str>,
    pub ports: &'static [u16],
    pub env: &'static [(&'static str, &'static str)],
    pub args: &'static [&'static str],
}

#[allow(
    dead_code,
    reason = "shared across container integration test binaries"
)]
pub struct ContainerFile<'a> {
    pub container_path: &'a str,
    pub contents: &'a [u8],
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

    #[allow(
        dead_code,
        reason = "shared across container integration test binaries"
    )]
    pub fn logs(&self) -> Result<String, String> {
        let Some(id) = self.container_id.as_deref() else {
            return Err("no managed container id (external service in use)".to_owned());
        };
        container_logs(id)
    }

    #[allow(
        dead_code,
        reason = "shared across container integration test binaries"
    )]
    pub fn read_file(&self, container_path: &str) -> Result<Vec<u8>, String> {
        let Some(id) = self.container_id.as_deref() else {
            return Err("no managed container id (external service in use)".to_owned());
        };
        let file_name = container_path
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| format!("invalid container file path `{container_path}`"))?;
        let dir = fresh_staging_dir("read")?;
        let copy = Command::new("docker")
            .args(["cp", &format!("{id}:{container_path}")])
            .arg(&dir)
            .output();
        let result = match copy {
            Ok(copy) if copy.status.success() => std::fs::read(dir.join(file_name))
                .map_err(|e| format!("read copied {container_path}: {e}")),
            Ok(copy) => Err(format!(
                "docker cp {container_path} failed: {}",
                String::from_utf8_lossy(&copy.stderr)
            )),
            Err(e) => Err(format!("docker cp {container_path}: {e}")),
        };
        let _ = std::fs::remove_dir_all(&dir);
        result
    }
}

impl Drop for RunningService {
    fn drop(&mut self) {
        let Some(id) = self.container_id.take() else {
            return;
        };
        if let Err(err) = Command::new("docker")
            .args(["rm", "-fv", &id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            eprintln!("cleanup failed for container {id}: {err}");
        }
    }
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

/// `Ok(None)` means the test must return early: the skip reason is already printed.
#[allow(
    dead_code,
    reason = "shared across container integration test binaries"
)]
pub fn acquire(spec: &ServiceSpec) -> Result<Option<RunningService>, String> {
    match external_service(spec) {
        Some(service) => Ok(Some(service)),
        None => acquire_managed(spec, &[]),
    }
}

/// Starts an isolated container with any files staged before its entrypoint runs.
#[allow(
    dead_code,
    reason = "shared across container integration test binaries"
)]
pub fn acquire_managed(
    spec: &ServiceSpec,
    files: &[ContainerFile<'_>],
) -> Result<Option<RunningService>, String> {
    match Engine::probe() {
        Engine::Linux => start_container(spec, files).map(Some),
        Engine::Unreachable => unavailable(spec, "no Docker engine reachable"),
        Engine::OtherOs(os) => unavailable(
            spec,
            &format!("Docker engine runs {os} containers; this suite requires Linux"),
        ),
    }
}

#[allow(
    dead_code,
    reason = "shared across container integration test binaries"
)]
pub async fn wait_http_ok(url: &str) -> Result<(), String> {
    wait_http_status(url, |status| status.is_success())
        .await
        .map(|_| ())
}

#[allow(
    dead_code,
    reason = "shared across container integration test binaries"
)]
pub async fn wait_http_responds(url: &str) -> Result<u16, String> {
    wait_http_status(url, |_| true).await
}

async fn wait_http_status(
    url: &str,
    accepts: impl Fn(reqwest::StatusCode) -> bool,
) -> Result<u16, String> {
    let deadline = Instant::now() + READY_TIMEOUT;
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(HTTP_POLL_TIMEOUT)
        .build()
        .map_err(|e| e.to_string())?;
    loop {
        match client.get(url).send().await {
            Ok(resp) if accepts(resp.status()) => return Ok(resp.status().as_u16()),
            Ok(resp) if Instant::now() >= deadline => {
                return Err(format!("{url} answered {}", resp.status()));
            }
            Err(err) if Instant::now() >= deadline => {
                return Err(format!("{url} unreachable: {err}"));
            }
            _ => tokio::time::sleep(READY_POLL).await,
        }
    }
}

fn unavailable(spec: &ServiceSpec, reason: &str) -> Result<Option<RunningService>, String> {
    unavailable_with(spec, reason, std::env::var_os(REQUIRE_ENV).is_some())
}

fn unavailable_with(
    spec: &ServiceSpec,
    reason: &str,
    required: bool,
) -> Result<Option<RunningService>, String> {
    if required {
        return Err(format!("{} required but unavailable: {reason}", spec.name));
    }
    eprintln!(
        "skipping {} test: {reason} (set {REQUIRE_ENV}=1 to fail instead)",
        spec.name
    );
    Ok(None)
}

fn external_service(spec: &ServiceSpec) -> Option<RunningService> {
    external_service_with(spec, |key| std::env::var(key).ok())
}

fn external_service_with<F>(spec: &ServiceSpec, lookup: F) -> Option<RunningService>
where
    F: Fn(&str) -> Option<String>,
{
    let addrs = spec
        .ports
        .iter()
        .map(|port| {
            let key = format!("GRDR_IT_{}_{port}", spec.name.to_ascii_uppercase());
            let addr = lookup(&key)?.parse::<SocketAddr>().ok()?;
            Some((*port, addr))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(RunningService {
        addrs,
        container_id: None,
    })
}

fn start_container(
    spec: &ServiceSpec,
    files: &[ContainerFile<'_>],
) -> Result<RunningService, String> {
    let mut create = Command::new("docker");
    create.arg("create");
    if let Some(entrypoint) = spec.entrypoint {
        create.args(["--entrypoint", entrypoint]);
    }
    for port in spec.ports {
        create.arg("-p").arg(format!("127.0.0.1::{port}"));
    }
    for (key, value) in spec.env {
        create.arg("-e").arg(format!("{key}={value}"));
    }
    create.arg(spec.image).args(spec.args);
    let output = create.output().map_err(|e| format!("docker create: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "docker create {} failed: {}",
            spec.image,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let id = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let mut service = RunningService {
        addrs: Vec::new(),
        container_id: Some(id.clone()),
    };
    if !files.is_empty() {
        stage_files(&id, files)?;
    }
    let started = Command::new("docker")
        .args(["start", &id])
        .output()
        .map_err(|e| format!("docker start: {e}"))?;
    if !started.status.success() {
        let logs = container_logs(&id).unwrap_or_default();
        return Err(format!(
            "docker start {} failed: {}\nlogs:\n{logs}",
            spec.image,
            String::from_utf8_lossy(&started.stderr)
        ));
    }
    for port in spec.ports {
        let addr = published_addr(&id, *port)?;
        wait_tcp(addr, &id)?;
        service.addrs.push((*port, addr));
    }
    Ok(service)
}

fn stage_files(container_id: &str, files: &[ContainerFile<'_>]) -> Result<(), String> {
    let dir = fresh_staging_dir("stage")?;
    let outcome = (|| {
        for (idx, file) in files.iter().enumerate() {
            let local_path = dir.join(format!("f-{idx}"));
            std::fs::write(&local_path, file.contents)
                .map_err(|e| format!("write staging file for {}: {e}", file.container_path))?;
            let copy = Command::new("docker")
                .arg("cp")
                .arg(&local_path)
                .arg(format!("{container_id}:{}", file.container_path))
                .output()
                .map_err(|e| format!("docker cp {}: {e}", file.container_path))?;
            if !copy.status.success() {
                return Err(format!(
                    "docker cp {} failed: {}",
                    file.container_path,
                    String::from_utf8_lossy(&copy.stderr)
                ));
            }
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    outcome
}

fn fresh_staging_dir(tag: &str) -> Result<PathBuf, String> {
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("grdr-it-{tag}-{}-{seq}", std::process::id()));
    std::fs::create_dir(&dir).map_err(|e| format!("create staging dir: {e}"))?;
    Ok(dir)
}

fn container_logs(container_id: &str) -> Result<String, String> {
    let output = Command::new("docker")
        .args(["logs", container_id])
        .output()
        .map_err(|e| format!("docker logs: {e}"))?;
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    Ok(combined)
}

fn is_container_running(container_id: &str) -> bool {
    Command::new("docker")
        .args(["inspect", "--format", "{{.State.Running}}", container_id])
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|out| out.status.success())
        .is_some_and(|out| String::from_utf8_lossy(&out.stdout).trim() == "true")
}

fn published_addr(container_id: &str, container_port: u16) -> Result<SocketAddr, String> {
    let output = Command::new("docker")
        .args(["port", container_id, &format!("{container_port}/tcp")])
        .output()
        .map_err(|e| format!("docker port: {e}"))?;
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.trim().parse::<SocketAddr>().ok())
        .ok_or_else(|| {
            let logs = container_logs(container_id).unwrap_or_default();
            format!("no published address for container port {container_port}\nlogs:\n{logs}")
        })
}

fn wait_tcp(addr: SocketAddr, container_id: &str) -> Result<(), String> {
    let deadline = Instant::now() + READY_TIMEOUT;
    while TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).is_err() {
        if !is_container_running(container_id) {
            let logs = container_logs(container_id).unwrap_or_default();
            return Err(format!(
                "container exited before {addr} accepted connections\nlogs:\n{logs}"
            ));
        }
        if Instant::now() >= deadline {
            let logs = container_logs(container_id).unwrap_or_default();
            return Err(format!(
                "{addr} did not accept connections in time\nlogs:\n{logs}"
            ));
        }
        std::thread::sleep(READY_POLL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Engine, ServiceSpec, external_service_with, unavailable_with};

    const DUMMY: ServiceSpec = ServiceSpec {
        name: "dummy",
        image: "example.invalid/dummy:1",
        entrypoint: None,
        ports: &[8080, 9090],
        env: &[],
        args: &[],
    };

    #[test]
    fn only_a_linux_engine_can_run_the_service_images() {
        assert_eq!(Engine::from_os_type(Some("linux\n")), Engine::Linux);
        assert_eq!(
            Engine::from_os_type(Some("windows\r\n")),
            Engine::OtherOs("windows".to_owned())
        );
        assert_eq!(Engine::from_os_type(Some("")), Engine::Unreachable);
        assert_eq!(Engine::from_os_type(None), Engine::Unreachable);
    }

    #[test]
    fn missing_engine_skips_by_default_and_fails_when_required() {
        let skipped = unavailable_with(&DUMMY, "no Docker engine reachable", false)
            .expect("optional container test skips cleanly");
        assert!(skipped.is_none());

        let failed = unavailable_with(&DUMMY, "no Docker engine reachable", true)
            .err()
            .expect("required container test fails");
        assert!(failed.contains("dummy"), "{failed}");
        assert!(failed.contains("no Docker engine reachable"), "{failed}");
    }

    #[test]
    fn external_service_requires_every_declared_port() {
        let partial = external_service_with(&DUMMY, |key| {
            (key == "GRDR_IT_DUMMY_8080").then(|| "127.0.0.1:18080".to_owned())
        });
        assert!(partial.is_none());

        let complete = external_service_with(&DUMMY, |key| match key {
            "GRDR_IT_DUMMY_8080" => Some("127.0.0.1:18080".to_owned()),
            "GRDR_IT_DUMMY_9090" => Some("127.0.0.1:19090".to_owned()),
            _ => None,
        })
        .expect("complete external service");
        assert_eq!(complete.addr(8080).map(|a| a.port()), Some(18080));
        assert_eq!(complete.addr(9090).map(|a| a.port()), Some(19090));
    }
}
