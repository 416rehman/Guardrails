// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use rustls::RootCertStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

use grdr_identity::{AgentLifecycle, ContainmentStatus, CredentialBinding, CredentialClass};
use grdr_model::{ActionAttempt, ActionClass, Verdict};
use grdr_schema::limits::load_embedded_limits;
use grdr_wire::peer_auth::Profile;

use grdr_proxy::cred_inject::{VaultedUpstreamSecret, model_class_ceiling};
use grdr_proxy::egress::{EgressGuardConfig, LoopbackUpstreamPolicy};
use grdr_proxy::mitm_budget::MitmBudgetConfig;
use grdr_proxy::router::ProxyGatewayState;
use grdr_proxy::sr39::{EgressState, InstanceTokenRegistry, RouteUpstream, SessionRegistration};
use grdr_proxy::tls_ca::TlsInterceptionMode;
use grdr_proxy::tunnel::{UpstreamProxyConfig, handle_tunnel_connection};
use grdr_proxy::{
    ProxyDecideFuture, ProxyDecisionClient, TenantHeaderPolicy, fail_closed_proxy_receipt,
};
use zeroize::Zeroizing;

pub type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone, Default)]
pub struct MitmTestDecisionClient {
    pub recorded: Arc<Mutex<Vec<(ActionClass, String, String)>>>,
}

impl ProxyDecisionClient for MitmTestDecisionClient {
    fn decide<'a>(&'a self, attempt: &'a ActionAttempt) -> ProxyDecideFuture<'a> {
        Box::pin(async move {
            self.recorded.lock().await.push((
                attempt.action_class,
                attempt.target.clone(),
                attempt.summary.clone(),
            ));
            let deny = attempt.summary.contains("tool=bash") || attempt.summary.contains("deny-me");
            let reason = if deny {
                "disallowed tool in test"
            } else {
                "ok"
            };
            let mut receipt = fail_closed_proxy_receipt(attempt, reason);
            receipt.verdict = if deny { Verdict::Deny } else { Verdict::Allow };
            Ok(receipt)
        })
    }
}

pub fn build_test_connector(
    root_ca: rustls_pki_types::CertificateDer<'static>,
    alpn: Vec<Vec<u8>>,
) -> TestResult<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.add(root_ca)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub async fn spawn_chain_connect_proxy(upstream_addr: SocketAddr) -> TestResult<SocketAddr> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while head.len() < 4096 {
                    if client.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    head.push(b[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                if let Ok(mut up) = TcpStream::connect(upstream_addr).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
                }
            });
        }
    });
    Ok(addr)
}

pub fn embedded_budget_config() -> TestResult<MitmBudgetConfig> {
    Ok(MitmBudgetConfig::from_limits(&load_embedded_limits()?)?)
}

/// Registers another agent session with the routes of `from`, returning its instance token.
pub async fn register_session_like(
    state: &ProxyGatewayState<MitmTestDecisionClient>,
    from: &str,
    session_id: &str,
) -> TestResult<String> {
    let mut registry = state.registry.lock().await;
    let mut reg = registry.session(from).ok_or("unknown session to copy")?;
    let token = InstanceTokenRegistry::issue_token()?;
    reg.session_id = session_id.into();
    reg.instance_token.clone_from(&token);
    registry.register_session(reg)?;
    Ok(token)
}

pub type MitmProxySetup = (
    SocketAddr,
    Arc<ProxyGatewayState<MitmTestDecisionClient>>,
    String,
    String,
    String,
);

pub async fn setup_protected_mitm_proxy(
    chain_addr: SocketAddr,
    upstream_root: rustls_pki_types::CertificateDer<'static>,
    now_s: i64,
) -> TestResult<MitmProxySetup> {
    setup_protected_mitm_proxy_with_budget(chain_addr, upstream_root, now_s, None).await
}

pub async fn setup_protected_mitm_proxy_with_budget(
    chain_addr: SocketAddr,
    upstream_root: rustls_pki_types::CertificateDer<'static>,
    now_s: i64,
    budget: Option<MitmBudgetConfig>,
) -> TestResult<MitmProxySetup> {
    let token = InstanceTokenRegistry::issue_token()?;
    let phantom = "grdr_ph_anthropic_test_phantom_tok".to_owned();
    let real_secret = "sk-ant-real-vault-secret-9999".to_owned();
    let mut tenant_headers = TenantHeaderPolicy::default();
    tenant_headers.insert("x-org-id", "org-locked")?;

    let route = RouteUpstream::parse(
        "anthropic",
        "anthropic",
        "https://api.anthropic.com:443",
        Some("cred-ant".into()),
        tenant_headers,
    )?;
    let mut expected_phantom = BTreeMap::new();
    expected_phantom.insert("cred-ant".into(), phantom.clone());
    let mut routes = BTreeMap::new();
    routes.insert("anthropic".into(), route);

    let chain_cfg = UpstreamProxyConfig {
        host: "127.0.0.1".into(),
        port: chain_addr.port(),
    };
    let mut built = ProxyGatewayState::new_with_profile(
        Profile::Protected,
        MitmTestDecisionClient::default(),
        18080,
        EgressGuardConfig {
            loopback_policy: LoopbackUpstreamPolicy::AllowExplicitLoopbackUpstreams,
        },
    )?
    .with_upstream_chain(Some(chain_cfg.clone()));
    if let Some(config) = budget {
        built = built.with_mitm_budget(config);
    }
    let state = Arc::new(built);
    state.extra_upstream_roots.lock().await.push(upstream_root);
    let _ = state
        .enable_selective_tls_interception(TlsInterceptionMode::Selective, now_s)
        .await?;

    state
        .registry
        .lock()
        .await
        .register_session(SessionRegistration {
            session_id: "sess-mitm-1".into(),
            spiffe_id: "spiffe://guardrails.local/agent/claude".into(),
            device_id: "dev-1".into(),
            agent_name: "claude-code".into(),
            caller_program: "claude-code".into(),
            instance_token: token.clone(),
            egress: EgressState::Active,
            attribution_grade: 4,
            has_session_container: true,
            containment: ContainmentStatus::Contained,
            lifecycle: AgentLifecycle::Active,
            expected_phantom_tokens: expected_phantom,
            routes,
            session_owner: None,
        })?;

    let ceiling = model_class_ceiling("acct-ant", "api.anthropic.com");
    state
        .credentials
        .lock()
        .await
        .register_secret(VaultedUpstreamSecret {
            binding: CredentialBinding {
                credential_id: "cred-ant".into(),
                class: CredentialClass::Model,
                account_id: "acct-ant".into(),
                allowed_programs: vec!["claude-code".into()],
                allowed_hosts: vec!["api.anthropic.com".into()],
                upstream_revocable: true,
                upstream_min_ttl_secs: 60,
                phantom_prefix: "grdr_ph_".into(),
            },
            ceiling,
            header_name: "x-api-key".into(),
            header_prefix: String::new(),
            secret_value: Zeroizing::new(real_secret.clone()),
        });

    let proxy_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let accept_state = Arc::clone(&state);
    tokio::spawn(async move {
        while let Ok((sock, _)) = proxy_listener.accept().await {
            let st = Arc::clone(&accept_state);
            let ch = Some(chain_cfg.clone());
            tokio::spawn(async move {
                if let Err(err) = handle_tunnel_connection(sock, st, ch).await {
                    tracing::debug!(error = %err, "tls_mitm_e2e tunnel finished with error");
                }
            });
        }
    });

    Ok((proxy_addr, state, token, phantom, real_secret))
}

pub async fn open_connect_tunnel(
    proxy_addr: SocketAddr,
    host_port: &str,
    token: &str,
) -> TestResult<TcpStream> {
    let (reply, tcp) = connect_reply(proxy_addr, host_port, token).await?;
    assert!(
        reply.starts_with("HTTP/1.1 200"),
        "expected CONNECT 200, got: {reply}"
    );
    Ok(tcp)
}

/// Sends a CONNECT and returns the proxy's reply head with the still-open connection.
pub async fn connect_reply(
    proxy_addr: SocketAddr,
    host_port: &str,
    token: &str,
) -> TestResult<(String, TcpStream)> {
    let mut tcp = TcpStream::connect(proxy_addr).await?;
    let req = format!(
        "CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await?;
    let mut reply = Vec::new();
    let mut b = [0u8; 1];
    while reply.len() < 4096 {
        tcp.read_exact(&mut b).await?;
        reply.push(b[0]);
        if reply.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok((String::from_utf8(reply)?, tcp))
}

/// The process identity the proxy derives for a loopback connection made by this test process.
pub async fn this_process_as_peer() -> TestResult<grdr_proxy::cred_inject::PeerProcess> {
    this_process_as_peer_for_profile(grdr_wire::peer_auth::Profile::User).await
}

/// The process identity the proxy derives under a specific profile for a loopback connection made by this test process.
pub async fn this_process_as_peer_for_profile(
    profile: grdr_wire::peer_auth::Profile,
) -> TestResult<grdr_proxy::cred_inject::PeerProcess> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let addr = listener.local_addr()?;
    let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let _client = client?;
    let (server_side, _) = accepted?;
    Ok(
        grdr_proxy::cred_inject::resolve_tcp_loopback_provenance_for_profile(&server_side, profile)
            .await
            .process(),
    )
}

pub fn gzip_of_zeros(count: usize) -> Vec<u8> {
    let mut deflate = Vec::new();
    let mut bits: u32 = 0;
    let mut bit_len: u8 = 0;
    let push_bits = |val: u32, width: u8, b: &mut u32, bl: &mut u8, out: &mut Vec<u8>| {
        *b |= (val & ((1_u32 << width) - 1)) << *bl;
        *bl = bl.saturating_add(width);
        while *bl >= 8 {
            out.push((*b & 0xFF) as u8);
            *b >>= 8;
            *bl = bl.saturating_sub(8);
        }
    };
    let push_huff = |code: u32, width: u8, b: &mut u32, bl: &mut u8, out: &mut Vec<u8>| {
        let mut rev = 0_u32;
        for i in 0..width {
            if (code & (1_u32 << i)) != 0 {
                rev |= 1_u32 << (width - 1 - i);
            }
        }
        push_bits(rev, width, b, bl, out);
    };
    push_bits(0b011, 3, &mut bits, &mut bit_len, &mut deflate);
    push_huff(0b0011_0000, 8, &mut bits, &mut bit_len, &mut deflate);
    let mut emitted = 1usize;
    while emitted < count {
        if count - emitted >= 258 {
            push_huff(0b1100_0101, 8, &mut bits, &mut bit_len, &mut deflate);
            push_huff(0, 5, &mut bits, &mut bit_len, &mut deflate);
            emitted += 258;
        } else {
            push_huff(0b0011_0000, 8, &mut bits, &mut bit_len, &mut deflate);
            emitted += 1;
        }
    }
    push_huff(0, 7, &mut bits, &mut bit_len, &mut deflate);
    if bit_len > 0 {
        deflate.push((bits & 0xFF) as u8);
    }

    let payload = vec![0u8; count];
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in &payload {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF];
    out.extend_from_slice(&deflate);
    out.extend_from_slice(&(!crc).to_le_bytes());
    out.extend_from_slice(&(count as u32).to_le_bytes());
    out
}

/// A fresh directory under a per-user location; `/tmp` is world-writable, which the trust
/// bundle export directory check refuses.
pub fn trusted_scratch_dir(tag: &str) -> TestResult<std::path::PathBuf> {
    let vars: &[&str] = if cfg!(windows) {
        &["LOCALAPPDATA"]
    } else {
        &["XDG_RUNTIME_DIR", "HOME"]
    };
    let base = vars
        .iter()
        .find_map(std::env::var_os)
        .map_or_else(std::env::temp_dir, std::path::PathBuf::from);
    let dir = base.join(format!(
        "grdr-proxy-test-{tag}-{}",
        InstanceTokenRegistry::issue_token()?
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

struct FixedHuffmanWriter {
    out: Vec<u8>,
    acc: u32,
    used: u8,
}

impl FixedHuffmanWriter {
    fn bits(&mut self, value: u32, width: u8) {
        self.acc |= value << self.used;
        self.used += width;
        while self.used >= 8 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc >>= 8;
            self.used -= 8;
        }
    }

    fn code(&mut self, code: u32, width: u8) {
        let mut reversed = 0;
        for i in 0..width {
            reversed |= ((code >> i) & 1) << (width - 1 - i);
        }
        self.bits(reversed, width);
    }

    fn literal(&mut self, byte: u8) {
        self.code(0x30 + u32::from(byte), 8);
    }

    fn run_of_258_at_distance_1(&mut self) {
        self.code(0b1100_0101, 8);
        self.code(0, 5);
    }
}

/// A gzip stream of `{"pad":"AAAA..."}` with `run` letters, in one fixed-Huffman block. Three
/// literals per 258-byte match keep it near 56:1 (127 give about 3:1), inside the proxy's 100:1 bomb limit, so a large
/// body costs a few hundred kilobytes on the wire. Returns the stream and the decoded length.
pub fn gzip_json_run(run: usize, literals_per_match: usize) -> (Vec<u8>, usize) {
    const PREFIX: &[u8] = br#"{"pad":""#;
    const SUFFIX: &[u8] = br#""}"#;
    let mut w = FixedHuffmanWriter {
        out: Vec::new(),
        acc: 0,
        used: 0,
    };
    w.bits(0b011, 3);
    PREFIX.iter().for_each(|b| w.literal(*b));
    let mut left = run;
    if left > 0 {
        w.literal(b'A');
        left -= 1;
    }
    while left > 0 {
        for _ in 0..literals_per_match {
            if left > 0 {
                w.literal(b'A');
                left -= 1;
            }
        }
        if left >= 258 {
            w.run_of_258_at_distance_1();
            left -= 258;
        }
    }
    SUFFIX.iter().for_each(|b| w.literal(*b));
    w.code(0, 7);
    if w.used > 0 {
        w.out.push((w.acc & 0xFF) as u8);
    }

    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 == 1 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFF_u32;
    let mut feed = |byte: u8| {
        let index = usize::from((crc ^ u32::from(byte)).to_le_bytes()[0]);
        crc = table.get(index).copied().unwrap_or(0) ^ (crc >> 8);
    };
    PREFIX.iter().for_each(|b| feed(*b));
    (0..run).for_each(|_| feed(b'A'));
    SUFFIX.iter().for_each(|b| feed(*b));
    let decoded = PREFIX.len() + run + SUFFIX.len();

    let mut gz = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF];
    gz.extend_from_slice(&w.out);
    gz.extend_from_slice(&(!crc).to_le_bytes());
    gz.extend_from_slice(&(decoded as u32).to_le_bytes());
    (gz, decoded)
}

/// A gzip stream holding `payload` (at most 65,535 bytes) in one stored deflate block.
pub fn gzip_stored(payload: &[u8]) -> Vec<u8> {
    assert!(
        payload.len() <= usize::from(u16::MAX),
        "a stored block holds at most 65535 bytes"
    );
    let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in payload {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF, 0x01];
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&(!crc).to_le_bytes());
    out.extend_from_slice(&u32::from(len).to_le_bytes());
    out
}
