// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use grdr_model::CodedError;

use crate::config::{CODE_NATS_CONFIG, parse_validated_nats_url};

/// Connects to each port on the host of `server_url` and returns the ports that accept a
/// connection, so preflight can confirm the server's unused listeners are really off.
pub fn open_listener_ports(
    server_url: &str,
    ports: &[u16],
    timeout: Duration,
) -> Result<Vec<u16>, CodedError> {
    let (_, hostport) = parse_validated_nats_url(server_url)?;
    let host = host_of(&hostport).ok_or_else(|| {
        CodedError::new(
            CODE_NATS_CONFIG,
            format!("The NATS URL `{server_url}` names no host."),
            "Use a tls://host:port NATS URL.",
        )
    })?;
    let mut open = Vec::new();
    for &port in ports {
        let accepted = (host.as_str(), port)
            .to_socket_addrs()
            .map(|addrs| {
                addrs
                    .into_iter()
                    .any(|addr| TcpStream::connect_timeout(&addr, timeout).is_ok())
            })
            .unwrap_or(false);
        if accepted {
            open.push(port);
        }
    }
    Ok(open)
}

fn host_of(hostport: &str) -> Option<String> {
    let authority = hostport.rsplit('@').next()?;
    let host = match authority.strip_prefix('[') {
        Some(rest) => rest.split(']').next()?,
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    (!host.is_empty()).then(|| host.to_string())
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn reports_only_ports_that_accept_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open_port = listener.local_addr().unwrap().port();
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let found = open_listener_ports(
            "tls://127.0.0.1:4222",
            &[open_port, closed_port],
            Duration::from_millis(500),
        )
        .unwrap();
        assert_eq!(found, vec![open_port]);
        assert_eq!(host_of("user:pw@[::1]:4222").as_deref(), Some("::1"));
        assert_eq!(
            host_of("nats.example:4222").as_deref(),
            Some("nats.example")
        );
    }
}
