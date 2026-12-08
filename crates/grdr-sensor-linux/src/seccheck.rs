// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_model::log_safe::sanitize_log_fragment;
use grdr_model::{ActionAttempt, ActionClass, ControlPoint};
use grdr_ports::{SensorEvent, SensorProcessMetadata};

use crate::SensorError;
use crate::cri::CriWorkloadIdentity;
use crate::fs_safe::verify_non_symlink_dir;
#[cfg(unix)]
use crate::fs_safe::{
    current_euid, verify_ancestor_chain_non_symlink, verify_unix_owner_and_mode,
    verify_unix_stream_peer_owner,
};
use crate::limits::{sensor_limit, sensor_limit_usize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccheckLimits {
    pub max_line_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccheckEventKind {
    Execve,
    Open,
    Connect,
    ContainerStart,
    ContainerExit,
    Syscall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccheckRawEvent {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub container_id: String,
    pub kind: SeccheckEventKind,
    #[serde(default)]
    pub is_exec_session: bool,
    #[serde(default)]
    pub exec_id: Option<String>,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub write_intent: bool,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub executable_path: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[cfg(unix)]
#[derive(Debug)]
pub struct SeccheckSocketServer {
    socket_path: PathBuf,
    listener: std::os::unix::net::UnixListener,
    limits: SeccheckLimits,
    workloads: BTreeMap<String, CriWorkloadIdentity>,
}

#[cfg(not(unix))]
#[derive(Debug)]
pub struct SeccheckSocketServer {
    socket_path: PathBuf,
    limits: SeccheckLimits,
    workloads: BTreeMap<String, CriWorkloadIdentity>,
}

impl SeccheckLimits {
    pub fn from_embedded_limits() -> Self {
        Self {
            max_line_bytes: sensor_limit_usize(|limits| limits.seccheck_line_max_bytes),
        }
    }
}

fn seccheck_read_timeout() -> Duration {
    Duration::from_millis(u64::from(sensor_limit(|limits| {
        limits.seccheck_read_timeout_ms
    })))
}

fn max_exec_id_bytes() -> usize {
    sensor_limit_usize(|limits| limits.cri_field_max_bytes)
}

pub fn parse_seccheck_json_line(
    line: &str,
    workload: Option<&CriWorkloadIdentity>,
    limits: &SeccheckLimits,
) -> Result<ActionAttempt, SensorError> {
    parse_seccheck_json_line_event(line, workload, limits).map(|ev| ev.attempt)
}

pub fn parse_seccheck_json_line_event(
    line: &str,
    workload: Option<&CriWorkloadIdentity>,
    limits: &SeccheckLimits,
) -> Result<SensorEvent, SensorError> {
    if limits.max_line_bytes == 0 {
        return Err(SensorError::SeccheckParse {
            detail: "seccheck max_line_bytes limit must be > 0".into(),
        });
    }
    if line.len() > limits.max_line_bytes {
        return Err(SensorError::SeccheckParse {
            detail: format!("seccheck line exceeds {} byte limit", limits.max_line_bytes),
        });
    }
    let raw: SeccheckRawEvent =
        serde_json::from_str(line).map_err(|err| SensorError::SeccheckParse {
            detail: err.to_string(),
        })?;
    let cid = raw.container_id.trim();
    if cid.is_empty()
        || cid.chars().any(char::is_control)
        || cid.contains('/')
        || cid.contains(':')
        || cid.contains('\\')
    {
        return Err(SensorError::SeccheckParse {
            detail: "seccheck container_id invalid".into(),
        });
    }
    if let Some(eid) = raw.exec_id.as_deref()
        && (eid.len() > max_exec_id_bytes()
            || eid.chars().any(char::is_control)
            || eid.contains('/')
            || eid.contains(':')
            || eid.contains('\\'))
    {
        return Err(SensorError::SeccheckParse {
            detail: "seccheck exec_id invalid or exceeds bounded size".into(),
        });
    }

    let action_class = match raw.kind {
        SeccheckEventKind::Execve
        | SeccheckEventKind::ContainerStart
        | SeccheckEventKind::ContainerExit
        | SeccheckEventKind::Syscall => ActionClass::Exec,
        SeccheckEventKind::Open => {
            if raw.write_intent {
                ActionClass::FileWrite
            } else {
                ActionClass::FileRead
            }
        }
        SeccheckEventKind::Connect => ActionClass::NetConnect,
    };

    let (base_session, device_id, device_name, agent_name) = match workload {
        Some(meta) => (
            meta.agent_session_id.clone(),
            meta.canonical_device_id(),
            meta.pod.clone(),
            meta.agent_name.clone(),
        ),
        None => {
            let short: String = cid.chars().take(12).collect();
            (
                format!("gvisor-{short}"),
                format!("gvisor/{short}"),
                short,
                "gvisor-workload".into(),
            )
        }
    };

    let session_id = if raw.is_exec_session {
        let exec_suffix = raw
            .exec_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .unwrap_or("interactive");
        format!("{base_session}:exec:{exec_suffix}")
    } else {
        base_session
    };

    let target_raw = if raw.argv.is_empty() {
        raw.target.clone()
    } else {
        raw.argv.join(" ")
    };
    let target = sanitize_log_fragment(&target_raw, 512);

    let summary_raw = format!(
        "gVisor seccheck kind={:?} pid={} exec_session={}",
        raw.kind, raw.pid, raw.is_exec_session
    );
    let summary = sanitize_log_fragment(&summary_raw, 256);
    let ts = i64::try_from(raw.timestamp_ns)
        .ok()
        .and_then(|ns| Timestamp::from_nanosecond(i128::from(ns)).ok())
        .unwrap_or_else(Timestamp::now);

    let attempt = ActionAttempt {
        id: format!("att-gvisor-{}", raw.seq),
        session_id,
        device_id,
        device_name,
        agent_name,
        action_class,
        control_point: ControlPoint::Sensor,
        target,
        summary,
        timestamp: ts,
        ..Default::default()
    };
    Ok(
        SensorEvent::from_attempt(attempt).with_meta(SensorProcessMetadata {
            pid: (raw.pid != 0).then_some(raw.pid),
            uid: raw.uid,
            executable_path: raw.executable_path,
            cwd: raw.cwd,
            sha256: raw.sha256,
            ..SensorProcessMetadata::default()
        }),
    )
}

pub fn parse_seccheck_stream<R: Read>(
    reader: R,
    workloads: &BTreeMap<String, CriWorkloadIdentity>,
    limits: &SeccheckLimits,
    max_events: usize,
) -> Result<Vec<ActionAttempt>, SensorError> {
    let mut attempts = Vec::new();
    let mut buf = BufReader::new(reader);
    let mut line = String::new();
    let cap = limits.max_line_bytes.saturating_add(2);
    let max_raw_lines = max_events.saturating_mul(4).max(64);
    let mut raw_lines = 0usize;
    while attempts.len() < max_events && raw_lines < max_raw_lines {
        line.clear();
        let mut limited = (&mut buf).take(u64::try_from(cap).unwrap_or(u64::MAX));
        let n = limited
            .read_line(&mut line)
            .map_err(|err| SensorError::SeccheckParse {
                detail: format!("read seccheck stream: {err}"),
            })?;
        if n == 0 {
            break;
        }
        raw_lines = raw_lines.saturating_add(1);
        let truncated = n >= cap && !line.ends_with('\n');
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if truncated || trimmed.len() > limits.max_line_bytes {
            return Err(SensorError::SeccheckParse {
                detail: format!("seccheck line exceeds {} byte limit", limits.max_line_bytes),
            });
        }
        if trimmed.is_empty() {
            continue;
        }
        let cid_hint = serde_json::from_str::<serde_json::Value>(trimmed)
            .ok()
            .and_then(|v| {
                v.get("container_id")
                    .and_then(|c| c.as_str())
                    .map(str::to_string)
            });
        let workload = cid_hint.as_deref().and_then(|cid| workloads.get(cid));
        attempts.push(parse_seccheck_json_line(trimmed, workload, limits)?);
    }
    Ok(attempts)
}

#[cfg(unix)]
fn prepare_private_socket_parent(parent: &Path) -> Result<(), SensorError> {
    use std::os::unix::fs::DirBuilderExt;
    verify_ancestor_chain_non_symlink(parent, true, "seccheck socket parent")?;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    if let Err(err) = builder.create(parent)
        && err.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(SensorError::SeccheckParse {
            detail: format!("create seccheck socket parent: {err}"),
        });
    }
    let _ = verify_non_symlink_dir(parent, "seccheck socket dir")?;
    let meta = std::fs::symlink_metadata(parent).map_err(|err| SensorError::SeccheckParse {
        detail: format!("stat seccheck socket parent: {err}"),
    })?;
    verify_unix_owner_and_mode(
        &meta,
        current_euid(),
        0o077,
        parent,
        "seccheck socket parent",
    )?;
    Ok(())
}

impl SeccheckSocketServer {
    pub fn bind(socket_path: &Path, limits: SeccheckLimits) -> Result<Self, SensorError> {
        let Some(parent) = socket_path.parent() else {
            return Err(SensorError::SeccheckParse {
                detail: "seccheck socket path requires parent dir".into(),
            });
        };
        #[cfg(unix)]
        {
            prepare_private_socket_parent(parent)?;
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};
            if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return Err(SensorError::SeccheckParse {
                        detail: format!(
                            "refusing to unlink non-socket seccheck path `{}`",
                            socket_path.display()
                        ),
                    });
                }
                std::fs::remove_file(socket_path).map_err(|err| SensorError::SeccheckParse {
                    detail: format!(
                        "unlink stale seccheck socket `{}`: {err}",
                        socket_path.display()
                    ),
                })?;
            }
            let listener = std::os::unix::net::UnixListener::bind(socket_path).map_err(|err| {
                SensorError::SeccheckParse {
                    detail: format!(
                        "bind seccheck unix socket `{}`: {err}",
                        socket_path.display()
                    ),
                }
            })?;
            listener
                .set_nonblocking(true)
                .map_err(|err| SensorError::SeccheckParse {
                    detail: format!("set seccheck listener nonblocking: {err}"),
                })?;
            std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600)).map_err(
                |err| SensorError::SeccheckParse {
                    detail: format!("chmod seccheck socket: {err}"),
                },
            )?;
            Ok(Self {
                socket_path: socket_path.to_path_buf(),
                listener,
                limits,
                workloads: BTreeMap::new(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = verify_non_symlink_dir(parent, "seccheck socket dir");
            let _ = (limits, seccheck_read_timeout);
            Err(SensorError::SeccheckParse {
                detail: format!(
                    "seccheck UNIX socket server unsupported on non-Unix host (`{}`)",
                    socket_path.display()
                ),
            })
        }
    }

    pub fn upsert_workload(&mut self, identity: CriWorkloadIdentity) {
        self.workloads
            .insert(identity.container_id.clone(), identity);
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    #[cfg(unix)]
    fn read_verified_client(
        &self,
        stream: std::os::unix::net::UnixStream,
        timeout: Duration,
        remaining: usize,
    ) -> Result<Vec<ActionAttempt>, SensorError> {
        verify_unix_stream_peer_owner(&stream, "seccheck client")?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|err| SensorError::SeccheckParse {
                detail: format!("set seccheck client timeout: {err}"),
            })?;
        parse_seccheck_stream(stream, &self.workloads, &self.limits, remaining)
    }

    #[cfg(unix)]
    pub fn accept_batch(&self, max_events: usize) -> Result<Vec<ActionAttempt>, SensorError> {
        if max_events == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let timeout = seccheck_read_timeout();
        let max_attempts = max_events.max(1);
        for _ in 0..max_attempts {
            if out.len() >= max_events {
                break;
            }
            let (stream, _) = match self.listener.accept() {
                Ok(pair) => pair,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    return Err(SensorError::SeccheckParse {
                        detail: format!("accept seccheck unix client: {err}"),
                    });
                }
            };
            let remaining = max_events.saturating_sub(out.len());
            if let Ok(mut parsed) = self.read_verified_client(stream, timeout, remaining) {
                out.append(&mut parsed);
            }
        }
        Ok(out)
    }

    #[cfg(not(unix))]
    pub fn accept_batch(&self, _max_events: usize) -> Result<Vec<ActionAttempt>, SensorError> {
        let _ = (&self.socket_path, &self.limits, &self.workloads);
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::cri::{CriLimits, CriRawContainerMeta, CriRuntimeKind, normalize_cri_metadata};

    #[test]
    fn keeps_kubectl_exec_session_separate_from_pod_entrypoint_session() {
        let mut labels = BTreeMap::new();
        labels.insert("io.kubernetes.pod.namespace".into(), "agents".into());
        labels.insert("io.kubernetes.pod.name".into(), "worker-0".into());
        labels.insert("io.kubernetes.container.name".into(), "agent".into());
        let mut annotations = BTreeMap::new();
        annotations.insert("agents.x-k8s.io/session-id".into(), "sess-pod-1".into());
        annotations.insert("agents.x-k8s.io/agent-name".into(), "runner".into());

        let cri_limits = CriLimits {
            max_field_bytes: 512,
            max_annotations: 128,
        };
        let sec_limits = SeccheckLimits {
            max_line_bytes: 32_768,
        };
        let meta = normalize_cri_metadata(
            &CriRawContainerMeta {
                runtime: CriRuntimeKind::Containerd,
                cluster: "prod".into(),
                container_id: "abcdef123456".into(),
                image_digest: "sha256:abc".into(),
                runtime_class: "gvisor".into(),
                cgroup_path: "/kubepods".into(),
                cgroup_inode: 55,
                labels,
                annotations,
            },
            &cri_limits,
        )
        .unwrap();

        let root_line = r#"{"seq":1,"timestamp_ns":1700000000000000000,"container_id":"abcdef123456","kind":"execve","is_exec_session":false,"pid":1,"target":"/usr/bin/python3","argv":["python3","main.py"]}"#;
        let exec_line = r#"{"seq":2,"timestamp_ns":1700000001000000000,"container_id":"abcdef123456","kind":"execve","is_exec_session":true,"exec_id":"kubectl-77","pid":9,"target":"/bin/sh","argv":["sh","-c","env"]}"#;

        let root_attempt = parse_seccheck_json_line(root_line, Some(&meta), &sec_limits).unwrap();
        let exec_attempt = parse_seccheck_json_line(exec_line, Some(&meta), &sec_limits).unwrap();

        assert_eq!(root_attempt.session_id, "sess-pod-1");
        assert_eq!(exec_attempt.session_id, "sess-pod-1:exec:kubectl-77");
        assert_ne!(root_attempt.session_id, exec_attempt.session_id);
        assert_eq!(exec_attempt.action_class, ActionClass::Exec);
    }

    #[test]
    fn rejects_oversized_seccheck_line_and_bad_container_id() {
        let sec_limits = SeccheckLimits::from_embedded_limits();
        assert_eq!(sec_limits.max_line_bytes, 32_768);
        let oversized = "x".repeat(sec_limits.max_line_bytes + 1);
        assert!(matches!(
            parse_seccheck_json_line(&oversized, None, &sec_limits),
            Err(SensorError::SeccheckParse { .. })
        ));
        let bad_cid = r#"{"seq":3,"timestamp_ns":1,"container_id":"abc/evil:x","kind":"execve"}"#;
        assert!(matches!(
            parse_seccheck_json_line(bad_cid, None, &sec_limits),
            Err(SensorError::SeccheckParse { .. })
        ));
    }

    #[test]
    fn parses_newline_delimited_seccheck_stream_with_workload_map() {
        let mut labels = BTreeMap::new();
        labels.insert("io.kubernetes.pod.namespace".into(), "agents".into());
        labels.insert("io.kubernetes.pod.name".into(), "gvisor-pod".into());
        labels.insert("io.kubernetes.container.name".into(), "agent".into());
        let meta = crate::cri::normalize_cri_metadata(
            &crate::cri::CriRawContainerMeta {
                runtime: crate::cri::CriRuntimeKind::Containerd,
                cluster: "prod".into(),
                container_id: "gvisor-cid-99".into(),
                image_digest: "sha256:abc".into(),
                runtime_class: "gvisor".into(),
                cgroup_path: "/kubepods".into(),
                cgroup_inode: 88,
                labels,
                annotations: BTreeMap::new(),
            },
            &crate::cri::CriLimits {
                max_field_bytes: 512,
                max_annotations: 128,
            },
        )
        .unwrap();
        let mut workloads = BTreeMap::new();
        workloads.insert(meta.container_id.clone(), meta);
        let stream_data = concat!(
            r#"{"seq":10,"timestamp_ns":1700000000000000000,"container_id":"gvisor-cid-99","kind":"open","write_intent":true,"target":"/etc/shadow"}"#,
            "\n",
            r#"{"seq":11,"timestamp_ns":1700000001000000000,"container_id":"gvisor-cid-99","kind":"connect","target":"1.2.3.4:443"}"#,
            "\n"
        );
        let attempts = parse_seccheck_stream(
            stream_data.as_bytes(),
            &workloads,
            &SeccheckLimits {
                max_line_bytes: 32_768,
            },
            8,
        )
        .unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0].action_class, ActionClass::FileWrite);
        assert_eq!(attempts[1].action_class, ActionClass::NetConnect);
        assert_eq!(attempts[0].device_id, "prod/agents/gvisor-pod");

        let flood = "\n".repeat(256);
        let flood_out = parse_seccheck_stream(
            flood.as_bytes(),
            &workloads,
            &SeccheckLimits::from_embedded_limits(),
            8,
        )
        .unwrap();
        assert!(flood_out.is_empty());

        let trunc = format!("{{\"target\":\"{}\"}}", "a".repeat(2048));
        assert!(
            parse_seccheck_stream(
                trunc.as_bytes(),
                &workloads,
                &SeccheckLimits {
                    max_line_bytes: 1024,
                },
                4,
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn accept_batch_caps_total_connection_attempts_for_empty_peers() {
        use std::os::unix::net::UnixStream;

        let base = std::fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
        let dir = base.join(format!("grdr-seccheck-bound-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sock = dir.join("seccheck.sock");
        let receiver = SeccheckSocketServer::bind(&sock, SeccheckLimits::from_embedded_limits())
            .expect("bind");

        for _ in 0..8 {
            let stream = UnixStream::connect(&sock).expect("connect empty peer");
            drop(stream);
        }

        let first = receiver.accept_batch(3).expect("bounded first batch");
        assert!(first.is_empty());
        assert!(
            receiver.listener.accept().is_ok(),
            "connections beyond max_attempts must remain queued rather than spinning accept_batch"
        );
        assert!(receiver.accept_batch(0).expect("zero cap").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
