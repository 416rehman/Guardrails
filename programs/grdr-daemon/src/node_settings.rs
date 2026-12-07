// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What the environment says about the kernel side of the Linux sensor: the signed object, the
//! container runtime socket, the fanotify paths and the DNS front. A kernel object that is named
//! in part, or a DNS front with a missing part, is a configuration error.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use grdr_sensor_host::DnsFrontConfig;
#[cfg(test)]
pub(crate) use grdr_sensor_host::KERNEL_OBJECT_KEY_ID;

const OBJECT_ENV: &str = "GRDR_KERNEL_OBJECT";
const CRI_SOCKET_ENV: &str = "GRDR_CRI_SOCKET";
const CLUSTER_ENV: &str = "GRDR_CLUSTER_NAME";
const FANOTIFY_PATHS_ENV: &str = "GRDR_FANOTIFY_PATHS";
const DNS_LISTEN_ENV: &str = "GRDR_DNS_LISTEN";
const DNS_UPSTREAM_ENV: &str = "GRDR_DNS_UPSTREAM";
const POD_IP_ENV: &str = "GRDR_POD_IP";
const DNS_CGROUP_ENV: &str = "GRDR_DNS_CGROUP";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeSensorSettings {
    pub(crate) object: PathBuf,
    pub(crate) cri_socket: Option<PathBuf>,
    pub(crate) fanotify_paths: Vec<PathBuf>,
    pub(crate) cluster: String,
    pub(crate) dns: Option<DnsFrontConfig>,
}

impl NodeSensorSettings {
    pub(crate) fn from_env() -> Result<Option<Self>, String> {
        let Some(object) = env_value(OBJECT_ENV) else {
            return Ok(None);
        };
        Ok(Some(Self {
            object: PathBuf::from(object),
            cri_socket: env_value(CRI_SOCKET_ENV).map(PathBuf::from),
            fanotify_paths: env_value(FANOTIFY_PATHS_ENV)
                .map(|list| std::env::split_paths(&list).collect())
                .unwrap_or_default(),
            cluster: env_value(CLUSTER_ENV).unwrap_or_default(),
            dns: dns_settings_from_env()?,
        }))
    }
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn parse_addr(name: &str, raw: &str) -> Result<SocketAddr, String> {
    raw.parse()
        .map_err(|err| format!("{name} `{raw}` is not an address: {err}"))
}

/// The interposer listens on loopback or on the pod address, never on a wildcard or node address.
fn listen_allowed(listen: IpAddr, pod_ip: Option<IpAddr>) -> bool {
    listen.is_loopback() || pod_ip == Some(listen)
}

fn dns_settings_from_env() -> Result<Option<DnsFrontConfig>, String> {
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
            if !listen_allowed(listen.ip(), pod_ip) {
                return Err(format!(
                    "{DNS_LISTEN_ENV} `{listen}` must be a loopback address or {POD_IP_ENV}"
                ));
            }
            Ok(Some(DnsFrontConfig {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dns_front_listens_only_on_loopback_or_the_pod_address() {
        let ip = |text: &str| text.parse::<IpAddr>().expect("valid ip");
        assert!(listen_allowed(ip("127.0.0.1"), None));
        assert!(listen_allowed(ip("::1"), None));
        assert!(listen_allowed(ip("10.1.2.3"), Some(ip("10.1.2.3"))));
        assert!(!listen_allowed(ip("0.0.0.0"), Some(ip("10.1.2.3"))));
        assert!(!listen_allowed(ip("10.9.9.9"), Some(ip("10.1.2.3"))));
        assert!(!listen_allowed(ip("10.1.2.3"), None));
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
}
