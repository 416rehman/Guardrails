// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};

const IPV4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const IPV6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const TEST_TIMEOUT: Duration = Duration::from_secs(30);
const PORT_RESERVATION_ATTEMPTS: usize = 16;

// A port one test releases for its proxy can be handed straight to the other test's
// reservation, so the tests take turns.
static PORT_TURN: Mutex<()> = Mutex::const_new(());

#[tokio::test]
async fn http_and_tunnel_serve_on_available_loopback_addresses() -> io::Result<()> {
    let _turn = PORT_TURN.lock().await;
    let ipv6_available = has_ipv6_loopback().await?;
    let (http_port, http_reservation) = reserve_loopback_port(ipv6_available).await?;
    let (tunnel_port, tunnel_reservation) = reserve_loopback_port(ipv6_available).await?;
    let mut command = proxy_command(http_port, tunnel_port);
    drop((http_reservation, tunnel_reservation));
    let mut child = command.spawn()?;

    for ip in std::iter::once(IPV4).chain(ipv6_available.then_some(IPV6)) {
        let addr = SocketAddr::new(ip, http_port);
        let response = timeout(TEST_TIMEOUT, empty_otlp_request(&mut child, addr))
            .await
            .map_err(|err| {
                io::Error::new(
                    ErrorKind::TimedOut,
                    format!("HTTP request to {addr}: {err}"),
                )
            })??;
        if !response.starts_with("HTTP/1.1 403 ")
            || !response.contains("OTLP body length out of allowed bounds")
        {
            return Err(io::Error::other(format!(
                "unexpected HTTP response from {addr}: {response}"
            )));
        }

        let addr = SocketAddr::new(ip, tunnel_port);
        let selection = timeout(TEST_TIMEOUT, socks5_greeting(&mut child, addr))
            .await
            .map_err(|err| {
                io::Error::new(
                    ErrorKind::TimedOut,
                    format!("SOCKS5 greeting to {addr}: {err}"),
                )
            })??;
        if selection != [0x05, 0x02] {
            return Err(io::Error::other(format!(
                "unexpected SOCKS5 method from {addr}: {selection:?}"
            )));
        }
    }

    child.kill().await
}

#[tokio::test]
async fn startup_reports_the_address_and_code_when_a_bind_fails() -> io::Result<()> {
    let _turn = PORT_TURN.lock().await;
    let ipv4 = TcpListener::bind((IPV4, 0)).await?;
    let ipv4_addr = ipv4.local_addr()?;
    assert_startup_fails(proxy_command(ipv4_addr.port(), 0), "HTTP", ipv4_addr).await?;

    if !has_ipv6_loopback().await? {
        return Ok(());
    }
    let (http_port, http_reservation) = reserve_loopback_port(true).await?;
    let (tunnel_port, (tunnel_v4, tunnel_v6)) = reserve_loopback_port(true).await?;
    let tunnel_v6 = tunnel_v6.ok_or_else(|| io::Error::other("expected an IPv6 reservation"))?;
    let tunnel_v6_addr = tunnel_v6.local_addr()?;
    drop((http_reservation, tunnel_v4));
    assert_startup_fails(
        proxy_command(http_port, tunnel_port),
        "tunnel",
        tunnel_v6_addr,
    )
    .await
}

async fn has_ipv6_loopback() -> io::Result<bool> {
    match TcpListener::bind((IPV6, 0)).await {
        Ok(_) => Ok(true),
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::AddrNotAvailable | ErrorKind::Unsupported
            ) || matches!(err.raw_os_error(), Some(47 | 97 | 10047)) =>
        {
            // EAFNOSUPPORT on macOS and Linux, and WSAEAFNOSUPPORT on Windows.
            eprintln!("Skipping IPv6 loopback checks. Cannot bind [::1]: {err}");
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

async fn reserve_loopback_port(
    ipv6_available: bool,
) -> io::Result<(u16, (TcpListener, Option<TcpListener>))> {
    for _ in 0..PORT_RESERVATION_ATTEMPTS {
        let ipv4 = TcpListener::bind((IPV4, 0)).await?;
        let port = ipv4.local_addr()?.port();
        if !ipv6_available {
            return Ok((port, (ipv4, None)));
        }
        match TcpListener::bind((IPV6, port)).await {
            Ok(ipv6) => return Ok((port, (ipv4, Some(ipv6)))),
            Err(err) if err.kind() == ErrorKind::AddrInUse => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        ErrorKind::AddrInUse,
        "could not reserve one port on both loopback addresses",
    ))
}

fn proxy_command(http_port: u16, tunnel_port: u16) -> Command {
    let endpoint_name = format!("grdr-proxy-loopback-{}-{http_port}", std::process::id());
    let local_endpoint = if cfg!(windows) {
        std::path::PathBuf::from(format!(r"\\.\pipe\{endpoint_name}"))
    } else {
        std::env::temp_dir().join(endpoint_name)
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_grdr-proxy"));
    command
        .arg("--http-port")
        .arg(http_port.to_string())
        .arg("--tunnel-port")
        .arg(tunnel_port.to_string())
        .arg("--local-endpoint")
        .arg(local_endpoint)
        .env_remove("GRDR_DECIDE_ENDPOINT")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

async fn connect_to_proxy(child: &mut Child, addr: SocketAddr) -> io::Result<TcpStream> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(io::Error::other(format!("grdr-proxy exited with {status}")));
        }
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
                sleep(Duration::from_millis(20)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

async fn empty_otlp_request(child: &mut Child, addr: SocketAddr) -> io::Result<String> {
    let mut stream = connect_to_proxy(child, addr).await?;
    let request = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    Ok(response)
}

async fn socks5_greeting(child: &mut Child, addr: SocketAddr) -> io::Result<[u8; 2]> {
    let mut stream = connect_to_proxy(child, addr).await?;
    stream.write_all(&[0x05, 0x01, 0x02]).await?;
    let mut selection = [0; 2];
    stream.read_exact(&mut selection).await?;
    Ok(selection)
}

async fn assert_startup_fails(
    mut command: Command,
    listener: &str,
    addr: SocketAddr,
) -> io::Result<()> {
    let output = timeout(TEST_TIMEOUT, command.output())
        .await
        .map_err(|err| {
            io::Error::new(
                ErrorKind::TimedOut,
                format!("proxy did not exit with {listener} port {addr} occupied: {err}"),
            )
        })?
        .map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("run grdr-proxy with {listener} port {addr} occupied: {err}"),
            )
        })?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let expected = format!("could not bind {listener} listener on {addr}");
    if output.status.success() || !stderr.contains("GRDR-PROXY-0006") || !stderr.contains(&expected)
    {
        return Err(io::Error::other(format!(
            "expected GRDR-PROXY-0006: {expected}. Proxy exited with {}. {stderr}",
            output.status
        )));
    }
    Ok(())
}
