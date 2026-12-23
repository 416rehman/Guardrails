// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Axum HTTP router serving OTLP loopback ingestion, SR-39 explicit base-URL forwarding,
//! `McpRelay` routes, `Grdr-Session` correlation tags, RFC 9421 signing, and bounded streaming.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::HeaderMap;
use axum::routing::{any, post};
use grdr_core::policy::control_point_caps_without_hold;
use grdr_gateway::{GatewayAdapterManifest, GatewayOnFailure, embedded_gateway_manifest};
use grdr_model::{ActionAttempt, ControlPoint, DecisionReceipt};
use grdr_schema::limits::{EndpointMcpLimits, ResponseScanLimits, load_embedded_limits};
use grdr_wire::peer_auth::Profile;
use rustls_pki_types::CertificateDer;
use tokio::sync::{Mutex, watch};

use crate::cred_inject::ProxyCredentialManager;
use crate::egress::{EgressGuardConfig, resolve_and_vet_chained_proxy_guarded};
use crate::egress_controls::ProxyRuntimeControls;
use crate::gateway::mount_gateway_routes;
use crate::gateway_manifest::GatewayAssuranceTracker;
use crate::mcp_relay::{handle_mcp_relay_root, handle_mcp_relay_tail};
use crate::mcp_relay_state::McpRelayState;
use crate::mitm_budget::{MitmBodyBudget, MitmBudgetConfig};
use crate::otlp::{OtlpUpstreamShipper, SanitizedOtlpEvent};
use crate::router_forward::{handle_base_url_root, handle_base_url_tail};
use crate::router_otlp::{handle_otlp_logs, handle_otlp_metrics, handle_otlp_traces};
use crate::sr39::InstanceTokenRegistry;
use crate::tls_ca::{EphemeralMitmCa, PinningFailureCache, TlsInterceptionMode};
use crate::tls_policy::{
    SwgCoexistenceManifest, SwgDetectionResult, detect_enterprise_swg,
    load_swg_coexistence_manifest,
};
use crate::tunnel::UpstreamProxyConfig;
use crate::tunnel_admission::TunnelAdmission;
use crate::web_bot_auth::WebBotAuthSigner;
use crate::{ProxyDecisionClient, ProxyError};

pub const MAX_PROXY_BODY_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_UPSTREAM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RETAINED_OTLP_EVENTS: usize = 1_024;
const MAX_CACHED_HTTP_CLIENTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ClientCacheKey {
    target_host: String,
    target_addr: SocketAddr,
    chain: Option<(String, SocketAddr)>,
}

pub struct ProxyGatewayState<C> {
    pub profile: Profile,
    pub decision_client: C,
    pub listener_port: u16,
    pub tunnel_port: Option<u16>,
    pub egress_config: EgressGuardConfig,
    pub upstream_chain: Option<UpstreamProxyConfig>,
    pub registry: Mutex<InstanceTokenRegistry>,
    pub credentials: Mutex<ProxyCredentialManager>,
    pub otlp_events: Mutex<VecDeque<SanitizedOtlpEvent>>,
    pub cut_watch: watch::Sender<u64>,
    pub global_kill_switch: AtomicBool,
    pub otlp_shipper: Mutex<Option<OtlpUpstreamShipper>>,
    pub web_bot_signer: Mutex<Option<WebBotAuthSigner>>,
    pub swg_manifest: SwgCoexistenceManifest,
    pub swg_detection: Mutex<SwgDetectionResult>,
    pub trusted_a2a_keys: Mutex<BTreeMap<String, [u8; 32]>>,
    pub allowed_route_tools: Mutex<BTreeMap<String, BTreeSet<String>>>,
    pub mcp_limits: EndpointMcpLimits,
    pub response_scan: ResponseScanLimits,
    pub mcp_relay: Mutex<McpRelayState>,
    pub controls: Mutex<ProxyRuntimeControls>,
    pub mitm_ca: Mutex<Option<Arc<EphemeralMitmCa>>>,
    pub pinning_cache: PinningFailureCache,
    pub mitm_body_budget: MitmBodyBudget,
    pub tunnels: TunnelAdmission,
    pub extra_upstream_roots: Mutex<Vec<CertificateDer<'static>>>,
    pub gateway_manifest: GatewayAdapterManifest,
    pub gateway_assurance: Mutex<GatewayAssuranceTracker>,
    pub gateway_shared_secret: Mutex<Option<zeroize::Zeroizing<String>>>,
    pub adapter_on_failure: Mutex<BTreeMap<String, GatewayOnFailure>>,
    http_clients: Mutex<BTreeMap<ClientCacheKey, reqwest::Client>>,
}

impl<C: ProxyDecisionClient> ProxyGatewayState<C> {
    pub fn new(
        decision_client: C,
        listener_port: u16,
        egress_config: EgressGuardConfig,
    ) -> Result<Self, ProxyError> {
        Self::new_with_profile(Profile::User, decision_client, listener_port, egress_config)
    }

    pub fn new_with_profile(
        profile: Profile,
        decision_client: C,
        listener_port: u16,
        egress_config: EgressGuardConfig,
    ) -> Result<Self, ProxyError> {
        let limits = load_embedded_limits()
            .map_err(|e| ProxyError::Transport(format!("embedded limits.toml invalid: {e}")))?;
        let budget_config = MitmBudgetConfig::from_limits(&limits)?;
        if MAX_PROXY_BODY_BYTES.saturating_add(MAX_UPSTREAM_RESPONSE_BYTES)
            > budget_config.total_bytes
        {
            return Err(ProxyError::Transport(
                "proxy buffer caps exceed the contracts/limits.toml endpoint.proxy_mitm.body_budget_mib budget".into(),
            ));
        }
        let (cut_watch, _) = watch::channel(0_u64);
        let swg_manifest = load_swg_coexistence_manifest(profile)?;
        let empty_env = BTreeMap::new();
        let swg_detection = detect_enterprise_swg(&empty_env, &[], None, &swg_manifest);
        let gateway_manifest = embedded_gateway_manifest()?.clone();
        let gateway_assurance = GatewayAssuranceTracker::new(&gateway_manifest);
        let controls =
            ProxyRuntimeControls::try_new(control_point_caps_without_hold(ControlPoint::Proxy))?;
        Ok(Self {
            profile,
            decision_client,
            listener_port,
            tunnel_port: None,
            egress_config,
            upstream_chain: None,
            registry: Mutex::new(InstanceTokenRegistry::new()),
            credentials: Mutex::new(ProxyCredentialManager::default()),
            otlp_events: Mutex::new(VecDeque::new()),
            cut_watch,
            global_kill_switch: AtomicBool::new(false),
            otlp_shipper: Mutex::new(None),
            web_bot_signer: Mutex::new(None),
            swg_manifest,
            swg_detection: Mutex::new(swg_detection),
            trusted_a2a_keys: Mutex::new(BTreeMap::new()),
            allowed_route_tools: Mutex::new(BTreeMap::new()),
            mcp_limits: limits.endpoint.mcp.clone(),
            response_scan: limits.endpoint.proxy_mitm.response_scan,
            mcp_relay: Mutex::new(McpRelayState::new()),
            controls: Mutex::new(controls),
            mitm_ca: Mutex::new(None),
            pinning_cache: PinningFailureCache::default(),
            tunnels: TunnelAdmission::new(
                budget_config.max_tunnels,
                budget_config.max_tunnels_per_session,
            ),
            mitm_body_budget: MitmBodyBudget::new(budget_config),
            extra_upstream_roots: Mutex::new(Vec::new()),
            gateway_manifest,
            gateway_assurance: Mutex::new(gateway_assurance),
            gateway_shared_secret: Mutex::new(None),
            adapter_on_failure: Mutex::new(BTreeMap::new()),
            http_clients: Mutex::new(BTreeMap::new()),
        })
    }

    pub async fn set_gateway_shared_secret(&self, secret: Option<String>) {
        *self.gateway_shared_secret.lock().await = secret.map(zeroize::Zeroizing::new);
    }

    pub async fn set_adapter_on_failure(
        &self,
        adapter_id: impl Into<String>,
        on_failure: GatewayOnFailure,
    ) {
        self.adapter_on_failure
            .lock()
            .await
            .insert(adapter_id.into(), on_failure);
    }

    pub async fn enable_selective_tls_interception(
        &self,
        mode: TlsInterceptionMode,
        now_s: i64,
    ) -> Result<Option<Arc<EphemeralMitmCa>>, ProxyError> {
        if mode == TlsInterceptionMode::Off {
            *self.mitm_ca.lock().await = None;
            return Ok(None);
        }
        let ca = Arc::new(EphemeralMitmCa::generate(
            self.profile,
            &self.swg_manifest,
            now_s,
        )?);
        *self.mitm_ca.lock().await = Some(Arc::clone(&ca));
        Ok(Some(ca))
    }

    /// Replaces the shared MITM body budget (tests and operators sizing it below the default).
    #[must_use]
    pub fn with_mitm_budget(mut self, config: MitmBudgetConfig) -> Self {
        self.tunnels = TunnelAdmission::new(config.max_tunnels, config.max_tunnels_per_session);
        self.mitm_body_budget = MitmBodyBudget::new(config);
        self
    }

    #[must_use]
    pub fn with_upstream_chain(mut self, upstream_chain: Option<UpstreamProxyConfig>) -> Self {
        self.upstream_chain = upstream_chain;
        self
    }

    #[must_use]
    pub fn with_tunnel_port(mut self, tunnel_port: Option<u16>) -> Self {
        self.tunnel_port = tunnel_port.filter(|&p| p != 0);
        self
    }

    #[must_use]
    pub(crate) fn own_loopback_ports(&self) -> Vec<u16> {
        let mut ports = Vec::with_capacity(2);
        if self.listener_port != 0 {
            ports.push(self.listener_port);
        }
        if let Some(tunnel_port) = self.tunnel_port
            && tunnel_port != 0
            && !ports.contains(&tunnel_port)
        {
            ports.push(tunnel_port);
        }
        ports
    }

    #[must_use]
    pub fn with_otlp_shipper(self, shipper: Option<OtlpUpstreamShipper>) -> Self {
        if let Ok(mut slot) = self.otlp_shipper.try_lock() {
            *slot = shipper;
        }
        self
    }

    #[must_use]
    pub fn with_web_bot_signer(self, signer: Option<WebBotAuthSigner>) -> Self {
        if let Ok(mut slot) = self.web_bot_signer.try_lock() {
            *slot = signer;
        }
        self
    }

    #[must_use]
    pub fn with_swg_env(self, env_map: &BTreeMap<String, String>) -> Self {
        let detected = detect_enterprise_swg(env_map, &[], None, &self.swg_manifest);
        if let Ok(mut slot) = self.swg_detection.try_lock() {
            *slot = detected;
        }
        self
    }

    pub fn set_global_kill_switch(&self, active: bool) {
        self.global_kill_switch.store(active, Ordering::SeqCst);
        let next = self.cut_watch.borrow().saturating_add(1);
        if self.cut_watch.send(next).is_err() {
            tracing::debug!("no active tunnel subscribers on global kill switch");
        }
    }

    #[must_use]
    pub fn is_globally_killed(&self) -> bool {
        self.global_kill_switch.load(Ordering::SeqCst)
    }

    pub async fn cut_session_egress(&self, session_id: &str) -> usize {
        self.registry.lock().await.cut_session(session_id);
        let revoked = self.credentials.lock().await.revoke_session(session_id);
        let next = self.cut_watch.borrow().saturating_add(1);
        if self.cut_watch.send(next).is_err() {
            tracing::debug!(
                session_id,
                "no active tunnel subscribers on D-30 egress cut"
            );
        }
        revoked
    }

    pub async fn decide_action(
        &self,
        attempt: &ActionAttempt,
    ) -> Result<DecisionReceipt, ProxyError> {
        let owner = self
            .registry
            .lock()
            .await
            .session_owner(&attempt.session_id)
            .cloned();
        self.decision_client
            .decide_with_owner(attempt, owner.as_ref())
            .await
    }

    pub(crate) async fn build_pinned_route_client(
        &self,
        vetted_host: &str,
        pinned_addr: SocketAddr,
    ) -> Result<(reqwest::Client, SocketAddr), ProxyError> {
        let chain_target = if let Some(chain) = self.upstream_chain.as_ref() {
            let own_ports = self.own_loopback_ports();
            chain.reject_self_ports(&own_ports)?;
            let chain_vetted =
                resolve_and_vet_chained_proxy_guarded(&chain.host, chain.port, &own_ports).await?;
            let Some(&chain_addr) = chain_vetted.pinned_addrs.first() else {
                return Err(ProxyError::SsrfDenied(
                    "chained proxy produced empty pinned address list".into(),
                ));
            };
            Some((chain, chain_addr))
        } else {
            None
        };
        let expected_peer = chain_target.map_or(pinned_addr, |(_, addr)| addr);
        let client = self
            .get_or_build_client(vetted_host, pinned_addr, chain_target)
            .await?;
        Ok((client, expected_peer))
    }

    async fn get_or_build_client(
        &self,
        target_host: &str,
        target_addr: SocketAddr,
        chain: Option<(&UpstreamProxyConfig, SocketAddr)>,
    ) -> Result<reqwest::Client, ProxyError> {
        let key = ClientCacheKey {
            target_host: target_host.to_owned(),
            target_addr,
            chain: chain.map(|(proxy, addr)| (proxy.host.clone(), addr)),
        };
        if let Some(cached) = self.http_clients.lock().await.get(&key).cloned() {
            return Ok(cached);
        }

        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .redirect(reqwest::redirect::Policy::none())
            .resolve(target_host, target_addr);
        if let Some((proxy, proxy_addr)) = chain {
            let proxy_authority = if proxy.host.contains(':') && !proxy.host.starts_with('[') {
                format!("[{}]:{}", proxy.host, proxy.port)
            } else {
                format!("{}:{}", proxy.host, proxy.port)
            };
            let proxy_url = format!("http://{proxy_authority}");
            let req_proxy =
                reqwest::Proxy::all(proxy_url).map_err(|e| ProxyError::Transport(e.to_string()))?;
            builder = builder.proxy(req_proxy).resolve(&proxy.host, proxy_addr);
        } else {
            builder = builder.no_proxy();
        }
        let client = builder
            .build()
            .map_err(|e| ProxyError::Transport(e.to_string()))?;

        let mut cache = self.http_clients.lock().await;
        if cache.len() >= MAX_CACHED_HTTP_CLIENTS
            && let Some(oldest) = cache.keys().next().cloned()
        {
            cache.remove(&oldest);
        }
        cache.insert(key, client.clone());
        Ok(client)
    }
}

pub fn build_proxy_router<C: ProxyDecisionClient + 'static>(
    state: Arc<ProxyGatewayState<C>>,
) -> Router {
    let base = Router::new()
        .route("/v1/traces", post(handle_otlp_traces::<C>))
        .route("/v1/logs", post(handle_otlp_logs::<C>))
        .route("/v1/metrics", post(handle_otlp_metrics::<C>))
        .route("/t/{token}/{route_id}", any(handle_base_url_root::<C>))
        .route(
            "/t/{token}/{route_id}/{*tail}",
            any(handle_base_url_tail::<C>),
        )
        .route(
            "/mcp-relay/{token}/{route_id}",
            any(handle_mcp_relay_root::<C>),
        )
        .route(
            "/mcp-relay/{token}/{route_id}/{*tail}",
            any(handle_mcp_relay_tail::<C>),
        );
    mount_gateway_routes(base)
        .layer(DefaultBodyLimit::max(MAX_PROXY_BODY_BYTES))
        .with_state(state)
}

pub(crate) fn verify_host_consistency(
    connect_host: &str,
    connect_port: u16,
    headers: &HeaderMap,
    uri: &axum::http::Uri,
) -> Result<(), ProxyError> {
    let expected = connect_host.trim().to_ascii_lowercase();
    let mut host_count = 0usize;
    for host_val in headers.get_all("host") {
        host_count = host_count.saturating_add(1);
        if host_count > 1 {
            return Err(ProxyError::SniMismatch(
                "GRDR-PROXY-0008: duplicate HTTP Host header rejected".into(),
            ));
        }
        let host_hdr = host_val.to_str().map_err(|_| {
            ProxyError::SniMismatch("GRDR-PROXY-0008: non-ASCII Host header rejected".into())
        })?;
        let host_only = strip_port_ci(host_hdr);
        if host_only != expected {
            return Err(ProxyError::SniMismatch(format!(
                "GRDR-PROXY-0008: HTTP Host `{host_hdr}` conflicts with CONNECT host `{connect_host}:{connect_port}`"
            )));
        }
    }
    if let Some(auth) = uri.authority() {
        let auth_only = strip_port_ci(auth.as_str());
        if auth_only != expected {
            return Err(ProxyError::SniMismatch(format!(
                "GRDR-PROXY-0008: URI authority `{}` conflicts with CONNECT host `{connect_host}`",
                auth.as_str()
            )));
        }
    }
    Ok(())
}

fn strip_port_ci(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix('[') {
        if let Some((ip6, after)) = rest.split_once(']')
            && (after.is_empty()
                || after
                    .strip_prefix(':')
                    .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())))
        {
            return ip6.to_owned();
        }
        return lower;
    }
    match lower.rsplit_once(':') {
        Some((h, p))
            if !h.contains(':') && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h.to_owned()
        }
        _ => lower,
    }
}
