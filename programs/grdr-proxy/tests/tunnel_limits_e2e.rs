// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The tunnel listener refuses a connection it has no place for instead of making everyone wait.

#[allow(dead_code, reason = "helpers are shared by several test binaries")]
mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use grdr_proxy::egress::EgressGuardConfig;
use grdr_proxy::mitm_budget::MitmBudgetConfig;
use grdr_proxy::router::ProxyGatewayState;
use grdr_proxy::tunnel::run_tunnel_listener;
use grdr_wire::peer_auth::Profile;

use common::{MitmTestDecisionClient, TestResult, embedded_budget_config};

async fn listener_with_places(max_tunnels: usize) -> TestResult<SocketAddr> {
    let config = MitmBudgetConfig {
        max_tunnels,
        max_tunnels_per_session: max_tunnels,
        ..embedded_budget_config()?
    };
    let state = Arc::new(
        ProxyGatewayState::new_with_profile(
            Profile::Protected,
            MitmTestDecisionClient::default(),
            18080,
            EgressGuardConfig::default(),
        )?
        .with_mitm_budget(config),
    );
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(run_tunnel_listener(listener, state, None));
    Ok(addr)
}

/// `Some(head)` when the listener answered at once, `None` when it took the connection and waits.
async fn first_reply(tcp: &mut TcpStream) -> Option<String> {
    let mut head = [0u8; 64];
    match tokio::time::timeout(Duration::from_millis(400), tcp.read(&mut head)).await {
        Ok(Ok(n)) if n > 0 => head
            .get(..n)
            .map(|read| String::from_utf8_lossy(read).into_owned()),
        _ => None,
    }
}

#[tokio::test]
async fn a_full_listener_answers_503_at_once_and_a_freed_place_is_used_again() {
    let addr = listener_with_places(2).await.unwrap();
    let mut first = TcpStream::connect(addr).await.unwrap();
    let _second = TcpStream::connect(addr).await.unwrap();
    assert!(first_reply(&mut first).await.is_none(), "admitted");

    let mut refused = TcpStream::connect(addr).await.unwrap();
    let reply = first_reply(&mut refused)
        .await
        .expect("a full listener must answer, not make the connection wait");
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");

    drop(first);
    let mut admitted = false;
    for _ in 0..50 {
        let mut again = TcpStream::connect(addr).await.unwrap();
        if first_reply(&mut again).await.is_none() {
            admitted = true;
            break;
        }
    }
    assert!(admitted, "a closed tunnel must free its place");
}
