// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the environment says about the Linux node sensor. The kernel side (the signed object,
//! the fanotify paths and the DNS front) needs the object; the pod side (the container runtime
//! socket, the cluster and node, and the gVisor `seccheck` consumer) needs only the runtime, so
//! it runs whether or not the object loads. A DNS front with a missing part, or a `seccheck`
//! socket without the sandbox executables and runtime handlers it accepts, is a configuration
//! error. The release key of kernel objects is not here: it comes from the daemon's trusted-key
//! store.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

const OBJECT_ENV: &str = "GRDR_KERNEL_OBJECT";
const CRI_SOCKET_ENV: &str = "GRDR_CRI_SOCKET";
const CLUSTER_ENV: &str = "GRDR_CLUSTER_NAME";
const CLUSTER_UID_ENV: &str = "GRDR_CLUSTER_UID";
const NODE_NAME_ENV: &str = "GRDR_NODE_NAME";
const AGENT_POD_LABEL_ENV: &str = "GRDR_AGENT_POD_LABEL";
const SECCHECK_SOCKET_ENV: &str = "GRDR_SECCHECK_SOCKET";
const SECCHECK_PEER_EXES_ENV: &str = "GRDR_SECCHECK_PEER_EXES";
const SECCHECK_RUNTIME_HANDLERS_ENV: &str = "GRDR_SECCHECK_RUNTIME_HANDLERS";
const FANOTIFY_PATHS_ENV: &str = "GRDR_FANOTIFY_PATHS";
const DNS_LISTEN_ENV: &str = "GRDR_DNS_LISTEN";
const DNS_UPSTREAM_ENV: &str = "GRDR_DNS_UPSTREAM";
const POD_IP_ENV: &str = "GRDR_POD_IP";
const HOST_NETWORK_ENV: &str = "GRDR_HOST_NETWORK";
pub(crate) const DNS_CGROUP_ENV: &str = "GRDR_DNS_CGROUP";
/// The id under which the release key of kernel objects sits in the daemon's trusted-key store.
pub(crate) const KERNEL_OBJECT_KEY_ID: &str = "grdr-kernel-object-manifest";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeSensorSettings {
    /// The signed kernel object; without it the node runs the procfs sensor.
    pub(crate) object: Option<PathBuf>,
    pub(crate) fanotify_paths: Vec<PathBuf>,
    pub(crate) dns: Option<DnsFrontSettings>,
    pub(crate) pods: PodSettings,
}

/// The pod side of the node: who the containers are and what gVisor sandboxes do.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct PodSettings {
    pub(crate) cri_socket: Option<PathBuf>,
    pub(crate) cluster: String,
    /// The uid of the cluster's `kube-system` namespace; empty when the operator gave none.
    pub(crate) cluster_uid: String,
    /// The Kubernetes node this daemon runs on; empty outside Kubernetes.
    pub(crate) node: String,
    /// A pod label whose value `true` marks an agent pod, beside the `agents.x-k8s.io` annotations.
    pub(crate) agent_pod_label: Option<String>,
    pub(crate) seccheck: Option<SeccheckSettings>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SeccheckSettings {
    pub(crate) socket: PathBuf,
    /// The executable names a peer of the socket may run, such as `runsc`.
    pub(crate) peer_exes: Vec<String>,
    /// The CRI runtime handlers of gVisor pods, such as `runsc`; each such pod must stream.
    pub(crate) runtime_handlers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DnsFrontSettings {
    pub(crate) listen: SocketAddr,
    pub(crate) upstream: SocketAddr,
    pub(crate) cgroup: PathBuf,
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn env_list(name: &str) -> Vec<String> {
    env_value(name)
        .map(|list| {
            list.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_addr(name: &str, raw: &str) -> Result<SocketAddr, String> {
    raw.parse()
        .map_err(|err| format!("{name} `{raw}` is not an address: {err}"))
}

/// The interposer answers anyone who can reach its socket, so it listens on loopback or on the
/// address of the pod it runs in, never on a wildcard or a node address. In the host network
/// namespace the pod address is the node's, and loopback is shared with every host-network pod,
/// so only loopback is left and the operator is warned in the chart.
fn listen_allowed(listen: IpAddr, pod_ip: Option<IpAddr>, host_network: bool) -> bool {
    listen.is_loopback() || (!host_network && pod_ip == Some(listen))
}

fn dns_settings_from_env() -> Result<Option<DnsFrontSettings>, String> {
    match (
        env_value(DNS_LISTEN_ENV),
        env_value(DNS_UPSTREAM_ENV),
        env_value(DNS_CGROUP_ENV),
    ) {
        (None, None, None) => Ok(None),
        (Some(listen), Some(upstream), Some(cgroup)) => {
            let listen = parse_addr(DNS_LISTEN_ENV, &listen)?;
            let pod_ip = env_value(POD_IP_ENV)
                .map(|raw| {
                    raw.parse::<IpAddr>()
                        .map_err(|err| format!("{POD_IP_ENV} `{raw}` is not an address: {err}"))
                })
                .transpose()?;
            let host_network = env_value(HOST_NETWORK_ENV).is_some_and(|value| value == "true");
            if !listen_allowed(listen.ip(), pod_ip, host_network) {
                return Err(format!(
                    "{DNS_LISTEN_ENV} `{listen}` must be a loopback address, or {POD_IP_ENV} outside the host network"
                ));
            }
            Ok(Some(DnsFrontSettings {
                listen,
                upstream: parse_addr(DNS_UPSTREAM_ENV, &upstream)?,
                cgroup: PathBuf::from(cgroup),
            }))
        }
        _ => Err(format!(
            "{DNS_LISTEN_ENV}, {DNS_UPSTREAM_ENV} and {DNS_CGROUP_ENV} are set together or not at all"
        )),
    }
}

fn seccheck_settings(
    socket: Option<String>,
    peer_exes: Vec<String>,
    runtime_handlers: Vec<String>,
) -> Result<Option<SeccheckSettings>, String> {
    let Some(socket) = socket else {
        return Ok(None);
    };
    if peer_exes.is_empty() || runtime_handlers.is_empty() {
        return Err(format!(
            "{SECCHECK_SOCKET_ENV} needs {SECCHECK_PEER_EXES_ENV} and {SECCHECK_RUNTIME_HANDLERS_ENV}"
        ));
    }
    Ok(Some(SeccheckSettings {
        socket: PathBuf::from(socket),
        peer_exes,
        runtime_handlers,
    }))
}

impl NodeSensorSettings {
    pub(crate) fn from_env() -> Result<Self, String> {
        let pods = PodSettings {
            cri_socket: env_value(CRI_SOCKET_ENV).map(PathBuf::from),
            cluster: env_value(CLUSTER_ENV).unwrap_or_default(),
            cluster_uid: env_value(CLUSTER_UID_ENV).unwrap_or_default(),
            node: env_value(NODE_NAME_ENV).unwrap_or_default(),
            agent_pod_label: env_value(AGENT_POD_LABEL_ENV),
            seccheck: seccheck_settings(
                env_value(SECCHECK_SOCKET_ENV),
                env_list(SECCHECK_PEER_EXES_ENV),
                env_list(SECCHECK_RUNTIME_HANDLERS_ENV),
            )?,
        };
        Ok(Self {
            object: env_value(OBJECT_ENV).map(PathBuf::from),
            fanotify_paths: env_value(FANOTIFY_PATHS_ENV)
                .map(|list| std::env::split_paths(&list).collect())
                .unwrap_or_default(),
            dns: dns_settings_from_env()?,
            pods,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dns_front_listens_only_on_loopback_or_the_pod_address() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert!(listen_allowed(ip("127.0.0.1"), None, false));
        assert!(listen_allowed(ip("::1"), None, false));
        assert!(listen_allowed(ip("10.1.2.3"), Some(ip("10.1.2.3")), false));
        assert!(!listen_allowed(ip("0.0.0.0"), Some(ip("10.1.2.3")), false));
        assert!(!listen_allowed(ip("10.9.9.9"), Some(ip("10.1.2.3")), false));
        assert!(!listen_allowed(ip("10.1.2.3"), None, false));
    }

    #[test]
    fn in_the_host_network_the_dns_front_listens_only_on_loopback() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert!(listen_allowed(ip("127.0.0.1"), Some(ip("10.1.2.3")), true));
        assert!(
            !listen_allowed(ip("10.1.2.3"), Some(ip("10.1.2.3")), true),
            "the pod address is the node's address in the host network"
        );
        assert!(!listen_allowed(ip("0.0.0.0"), None, true));
    }

    #[test]
    fn a_listen_address_must_parse_and_names_the_setting_when_it_does_not() {
        assert_eq!(
            parse_addr(DNS_LISTEN_ENV, "127.0.0.1:5353"),
            Ok(SocketAddr::from(([127, 0, 0, 1], 5353)))
        );
        let err = parse_addr(DNS_LISTEN_ENV, "not an address").expect_err("rejects text");
        assert!(err.contains(DNS_LISTEN_ENV));
    }

    #[test]
    fn a_seccheck_socket_needs_the_sandboxes_it_accepts() {
        assert_eq!(seccheck_settings(None, Vec::new(), Vec::new()), Ok(None));
        assert!(
            seccheck_settings(
                Some("/run/grdr/s.sock".into()),
                Vec::new(),
                vec!["runsc".into()]
            )
            .is_err()
        );
        assert!(
            seccheck_settings(
                Some("/run/grdr/s.sock".into()),
                vec!["runsc".into()],
                Vec::new()
            )
            .is_err()
        );
        let settings = seccheck_settings(
            Some("/run/grdr/s.sock".into()),
            vec!["runsc".into()],
            vec!["runsc".into(), "gvisor".into()],
        )
        .expect("valid")
        .expect("on");
        assert_eq!(settings.runtime_handlers, ["runsc", "gvisor"]);
    }
}
