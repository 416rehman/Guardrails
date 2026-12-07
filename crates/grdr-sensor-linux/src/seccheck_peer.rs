// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Which pod a `seccheck` peer is. The peer's pid comes from `SO_PEERCRED`; its executable must
//! be one of the gVisor names the operator lists, and its cgroup names the pod uid the kubelet
//! gave the sandbox. A connection may then speak only for containers of that pod, so a process
//! that reaches the socket cannot attribute points to another pod.

#![deny(clippy::arithmetic_side_effects)]

use std::path::Path;

use crate::SensorError;

/// The pod a sandbox connection is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSandbox {
    pub pod_uid: String,
}

fn peer_error(detail: impl Into<String>) -> SensorError {
    SensorError::SeccheckParse {
        detail: detail.into(),
    }
}

/// Reads `<proc_root>/<pid>/exe` and `<proc_root>/<pid>/cgroup` and binds the peer to its pod.
/// A peer whose executable is not in `exe_names`, or whose cgroup names no pod, is refused.
pub fn sandbox_of_peer(
    proc_root: &Path,
    pid: i32,
    exe_names: &[String],
    cgroup_max_bytes: usize,
) -> Result<PeerSandbox, SensorError> {
    let pid = u32::try_from(pid)
        .ok()
        .filter(|pid| *pid != 0)
        .ok_or_else(|| peer_error(format!("seccheck peer pid {pid} is not a process")))?;
    let dir = proc_root.join(pid.to_string());
    let exe = std::fs::read_link(dir.join("exe"))
        .map_err(|err| peer_error(format!("read seccheck peer {pid} executable: {err}")))?;
    let name = exe
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if !exe_names.iter().any(|allowed| allowed == name) {
        return Err(peer_error(format!(
            "seccheck peer {pid} runs `{}`, not a gVisor sandbox",
            name.chars().take(64).collect::<String>()
        )));
    }
    let cgroup = read_bounded(&dir.join("cgroup"), cgroup_max_bytes)
        .map_err(|err| peer_error(format!("read seccheck peer {pid} cgroup: {err}")))?;
    let pod_uid = pod_uid_from_cgroup(&cgroup)
        .ok_or_else(|| peer_error(format!("seccheck peer {pid} is in no pod cgroup")))?;
    Ok(PeerSandbox { pod_uid })
}

fn read_bounded(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut text = String::new();
    file.take(u64::try_from(max_bytes).unwrap_or(u64::MAX))
        .read_to_string(&mut text)?;
    Ok(text)
}

/// The pod uid in a `/proc/<pid>/cgroup` listing. The cgroupfs driver writes
/// `/kubepods/<qos>/pod<uid>/<id>`; the systemd driver writes
/// `kubepods-<qos>-pod<uid with _ for ->.slice`. Every line must agree on one pod.
pub fn pod_uid_from_cgroup(listing: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in listing.lines() {
        let path = line.splitn(3, ':').nth(2)?;
        for segment in path.split('/') {
            let Some(uid) = pod_segment_uid(segment) else {
                continue;
            };
            match &found {
                Some(seen) if *seen != uid => return None,
                _ => found = Some(uid),
            }
        }
    }
    found
}

fn pod_segment_uid(segment: &str) -> Option<String> {
    let slice = segment.strip_suffix(".slice");
    let tail = match slice {
        Some(unit) => unit.rsplit('-').next()?,
        None => segment,
    };
    let raw = tail.strip_prefix("pod")?;
    let uid = if slice.is_some() {
        raw.replace('_', "-")
    } else {
        raw.to_string()
    };
    let valid = uid.len() == 36
        && uid
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase() || c == '-');
    valid.then_some(uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: &str = "8d7e1f2a-0b3c-4d5e-8f60-718293a4b5c6";

    #[test]
    fn the_pod_uid_is_read_from_either_cgroup_driver() {
        let cgroupfs = format!("0::/kubepods/burstable/pod{UID}/0123456789abcdef\n");
        assert_eq!(pod_uid_from_cgroup(&cgroupfs).as_deref(), Some(UID));
        let systemd = format!(
            "0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod{}.slice/cri-containerd-0123.scope\n",
            UID.replace('-', "_")
        );
        assert_eq!(pod_uid_from_cgroup(&systemd).as_deref(), Some(UID));
        let v1 = format!("12:pids:/kubepods/pod{UID}/abc\n11:memory:/kubepods/pod{UID}/abc\n");
        assert_eq!(pod_uid_from_cgroup(&v1).as_deref(), Some(UID));
    }

    #[test]
    fn a_cgroup_without_one_pod_binds_nothing() {
        assert_eq!(
            pod_uid_from_cgroup("0::/system.slice/containerd.service\n"),
            None
        );
        assert_eq!(
            pod_uid_from_cgroup("0::/kubepods/burstable/podnot-a-uid/x\n"),
            None
        );
        let other = "1a2b3c4d-0b3c-4d5e-8f60-718293a4b5c6";
        let two = format!("12:pids:/kubepods/pod{UID}/a\n11:memory:/kubepods/pod{other}/b\n");
        assert_eq!(pod_uid_from_cgroup(&two), None, "two pods is no pod");
        assert_eq!(pod_uid_from_cgroup("garbage"), None);
    }

    #[test]
    fn a_peer_that_is_not_a_gvisor_sandbox_is_refused() {
        let me = i32::try_from(std::process::id()).expect("pid");
        let err = sandbox_of_peer(Path::new("/proc"), me, &["runsc".to_string()], 4096)
            .expect_err("the test binary is not runsc");
        assert!(err.to_string().contains("not a gVisor sandbox"));
        assert!(sandbox_of_peer(Path::new("/proc"), 0, &["runsc".to_string()], 4096).is_err());
        assert!(sandbox_of_peer(Path::new("/proc"), -1, &["runsc".to_string()], 4096).is_err());
    }

    #[test]
    fn a_peer_whose_executable_is_allowed_but_is_in_no_pod_is_refused() {
        let me = i32::try_from(std::process::id()).expect("pid");
        let exe = std::fs::read_link("/proc/self/exe").expect("exe");
        let name = exe
            .file_name()
            .and_then(|n| n.to_str())
            .expect("name")
            .to_string();
        let err = sandbox_of_peer(Path::new("/proc"), me, &[name], 4096)
            .expect_err("the test runs in no pod cgroup");
        assert!(err.to_string().contains("no pod cgroup"));
    }
}
