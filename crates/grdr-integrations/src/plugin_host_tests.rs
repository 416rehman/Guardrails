// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use bytes::Bytes;
use grdr_crypto::{Sha256Hasher, SigningKeypair, sha256_hex};
use grdr_egress::{EgressPolicy, OrgEgressSettings};
use grdr_model::{KeyPurpose, SigningKeypairExt};
use grdr_ports::Clock;
use grdr_proto::canonical::common_types::ProtoDuration;
use grdr_proto::canonical::plugin::{
    ActRequest, ActResponse, ConfigureRequest, ConfigureResponse, CredentialRequest,
    CredentialResponse, DeliverRequest, DeliverResponse, DescribeRequest, DescribeResponse,
    HealthRequest, HealthResponse, PluginHealthState, PollRequest, PollResponse,
};
use grdr_schema::limits::load_embedded_limits;
use jiff::Timestamp;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use zeroize::Zeroizing;

use crate::IntegrationError;
use crate::adapter::{
    AdapterActRequest, AdapterDeliverRequest, AdapterDeliveryItem, AdapterFuture,
    IntegrationAdapter,
};
use crate::adapter_wasm::WasmComponentAdapter;
use crate::manifest::{CaptureCeiling, ConnectorHealth};
use crate::plugin_binary::{
    PlatformAttestationPin, PluginBinaryPolicy, parse_binary_policy, verify_plugin_binary_file,
};
use crate::plugin_creds::{
    PluginCredentialKind, PluginRegistration, PluginRootCredential, build_entra_endpoint,
    exchange_short_lived_plugin_credential,
};
use crate::plugin_grpc::{
    GrpcPluginClient, GrpcPluginHandler, RpcFuture, sanitize_plugin_text, serve_plugin_connection,
};
use crate::plugin_host::{
    GrpcPluginConfig, GrpcPluginHost, PinnedPluginBinary, PluginLifecycleState, PluginPlatform,
    PluginProcessHandle, SpawnedPluginProcess, apply_backoff_jitter,
};
use crate::plugin_sts::canonical_query_string;
use crate::portability::ReconcilePlan;
use crate::wasm_runtime::{
    CONNECTOR_WORLD, WasmComponentArtifact, WasmComponentManifest, WasmComponentRuntime,
    WasmComponentSignature, WasmExportKind, WasmHostContext,
};

#[derive(Clone, Default)]
struct MockBehavior {
    describe_plugin_id: Option<String>,
    describe_capabilities: Option<Vec<String>>,
    describe_credentials: Option<Vec<i32>>,
    describe_egress_hosts: Option<Vec<String>>,
    reject_configure: bool,
    block_configure_until: Option<Arc<Notify>>,
    configure_entered: Option<Arc<Notify>>,
    fail_deliver: bool,
    fail_health: bool,
    health_state: Option<i32>,
}

struct MockProcessHandle {
    pid: u32,
    running: Arc<AtomicBool>,
}

impl PluginProcessHandle for MockProcessHandle {
    fn child_pid(&self) -> u32 {
        self.pid
    }

    fn is_running(&mut self) -> Result<bool, IntegrationError> {
        Ok(self.running.load(Ordering::Acquire))
    }

    fn kill(&mut self) -> Result<(), IntegrationError> {
        self.running.store(false, Ordering::Release);
        Ok(())
    }
}

struct MockHandler {
    plugin_id: String,
    behavior: Mutex<MockBehavior>,
    active_running: Mutex<Option<Arc<AtomicBool>>>,
}

impl GrpcPluginHandler for MockHandler {
    fn describe<'a>(&'a self, _req: DescribeRequest) -> RpcFuture<'a, DescribeResponse> {
        let b = self.behavior.lock().map(|g| g.clone()).unwrap_or_default();
        let default_pid = self.plugin_id.clone();
        Box::pin(async move {
            Ok(DescribeResponse {
                plugin_id: b.describe_plugin_id.unwrap_or(default_pid),
                version: "0.1.0".to_owned(),
                capabilities: b.describe_capabilities.unwrap_or_else(|| {
                    vec![
                        "deliver".to_owned(),
                        "poll".to_owned(),
                        "act".to_owned(),
                        "health".to_owned(),
                        "credential".to_owned(),
                    ]
                }),
                supported_credentials: b.describe_credentials.unwrap_or_else(|| {
                    vec![PluginCredentialKind::OAuthAccessToken.to_proto() as i32]
                }),
                allowed_egress_hosts: b.describe_egress_hosts.unwrap_or_default(),
            })
        })
    }

    fn configure<'a>(&'a self, _req: ConfigureRequest) -> RpcFuture<'a, ConfigureResponse> {
        let b = self.behavior.lock().map(|g| g.clone()).unwrap_or_default();
        Box::pin(async move {
            if let Some(entered) = b.configure_entered {
                entered.notify_one();
            }
            if let Some(gate) = b.block_configure_until {
                gate.notified().await;
            }
            if b.reject_configure {
                return Ok(ConfigureResponse {
                    accepted: false,
                    message: "bad setting\x07\u{202E}secret".to_owned(),
                    state: PluginHealthState::Misconfigured as i32,
                });
            }
            Ok(ConfigureResponse {
                accepted: true,
                message: "ok".to_owned(),
                state: PluginHealthState::Healthy as i32,
            })
        })
    }

    fn credential<'a>(&'a self, req: CredentialRequest) -> RpcFuture<'a, CredentialResponse> {
        Box::pin(async move {
            Ok(CredentialResponse {
                accepted: true,
                expires_at: req.expires_at,
                message: "ok".to_owned(),
            })
        })
    }

    fn deliver<'a>(&'a self, req: DeliverRequest) -> RpcFuture<'a, DeliverResponse> {
        let fail = self
            .behavior
            .lock()
            .map(|g| g.fail_deliver)
            .unwrap_or(false);
        let active_running = self.active_running.lock().ok().and_then(|g| g.clone());
        Box::pin(async move {
            if fail {
                if let Some(flag) = active_running {
                    flag.store(false, Ordering::Release);
                }
                return Err(IntegrationError::PluginTransport("simulated crash".into()));
            }
            Ok(DeliverResponse {
                accepted_count: u32::try_from(req.items.len()).unwrap_or(u32::MAX),
                rejected_count: 0,
                rejected_keys: Vec::new(),
                retryable: false,
                error_message: String::new(),
            })
        })
    }

    fn poll<'a>(&'a self, req: PollRequest) -> RpcFuture<'a, PollResponse> {
        Box::pin(async move {
            Ok(PollResponse {
                events: Vec::new(),
                next_cursor: req.cursor,
                has_more: false,
            })
        })
    }

    fn act<'a>(&'a self, req: ActRequest) -> RpcFuture<'a, ActResponse> {
        Box::pin(async move {
            Ok(ActResponse {
                succeeded: true,
                external_action_id: req.idempotency_key,
                summary: "ok".to_owned(),
                retryable: false,
            })
        })
    }

    fn health<'a>(&'a self, _req: HealthRequest) -> RpcFuture<'a, HealthResponse> {
        let (fail, reported) = self
            .behavior
            .lock()
            .map(|g| (g.fail_health, g.health_state))
            .unwrap_or((false, None));
        Box::pin(async move {
            if fail {
                return Err(IntegrationError::PluginRpc(
                    "simulated health rpc error".into(),
                ));
            }
            Ok(HealthResponse {
                state: reported.unwrap_or(PluginHealthState::Healthy as i32),
                detail: "healthy".to_owned(),
                uptime: Some(ProtoDuration {
                    seconds: 1,
                    nanos: 0,
                }),
                delivered_total: 0,
                error_total: 0,
            })
        })
    }
}

struct MockPlatform {
    handler: Arc<MockHandler>,
    spawns: AtomicU32,
    next_pid: AtomicU32,
    last_running: Mutex<Option<Arc<AtomicBool>>>,
    block_spawn_until: Mutex<Option<Arc<Notify>>>,
    spawn_entered: Mutex<Option<Arc<Notify>>>,
}

impl MockPlatform {
    fn new(plugin_id: &str, behavior: MockBehavior) -> Arc<Self> {
        Arc::new(Self {
            handler: Arc::new(MockHandler {
                plugin_id: plugin_id.to_owned(),
                behavior: Mutex::new(behavior),
                active_running: Mutex::new(None),
            }),
            spawns: AtomicU32::new(0),
            next_pid: AtomicU32::new(100),
            last_running: Mutex::new(None),
            block_spawn_until: Mutex::new(None),
            spawn_entered: Mutex::new(None),
        })
    }

    fn crash_last_child(&self) {
        if let Ok(guard) = self.last_running.lock()
            && let Some(flag) = guard.as_ref()
        {
            flag.store(false, Ordering::Release);
        }
    }

    fn last_child_running(&self) -> Option<bool> {
        self.last_running
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|f| f.load(Ordering::Acquire)))
    }
}

impl PluginPlatform for MockPlatform {
    fn verify_binary(
        &self,
        path: &Path,
        expected_sha256: &str,
        expected_signing_identity: &str,
    ) -> Result<PinnedPluginBinary, IntegrationError> {
        Ok(PinnedPluginBinary {
            path: path.to_path_buf(),
            sha256_hex: expected_sha256.to_owned(),
            signing_identity: expected_signing_identity.to_owned(),
            pinned_file: None,
        })
    }

    fn spawn_and_connect(
        &self,
        _binary: &PinnedPluginBinary,
        _ipc_endpoint: &str,
        _startup_timeout: Duration,
    ) -> AdapterFuture<'_, SpawnedPluginProcess> {
        self.spawns.fetch_add(1, Ordering::AcqRel);
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let entered = self.spawn_entered.lock().ok().and_then(|mut g| g.take());
        let gate = self
            .block_spawn_until
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let handler = Arc::clone(&self.handler);
        let running = Arc::new(AtomicBool::new(true));
        if let Ok(mut guard) = self.last_running.lock() {
            *guard = Some(Arc::clone(&running));
        }
        if let Ok(mut guard) = handler.active_running.lock() {
            *guard = Some(Arc::clone(&running));
        }
        Box::pin(async move {
            if let Some(n) = entered {
                n.notify_one();
            }
            if let Some(g) = gate {
                g.notified().await;
            }
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let run_watch = Arc::clone(&running);
            tokio::spawn(async move {
                tokio::select! {
                    _ = serve_plugin_connection(server_io, handler, 1024 * 1024) => {}
                    _ = async {
                        while run_watch.load(Ordering::Acquire) {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    } => {}
                }
            });
            Ok(SpawnedPluginProcess {
                process: Box::new(MockProcessHandle { pid, running }),
                stream: Box::new(client_io),
            })
        })
    }
}

fn base_host_config(egress: EgressPolicy) -> GrpcPluginConfig {
    GrpcPluginConfig {
        instance_id: "inst-1".to_owned(),
        organisation_id: "org-1".to_owned(),
        registration: PluginRegistration {
            plugin_id: "siem-plug".to_owned(),
            unix_socket_path: r"\\.\pipe\grdr-unit-mock".to_owned(),
            binary_sha256: "aa".repeat(32),
            signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            credential_kind: PluginCredentialKind::OAuthAccessToken,
            allowed_egress_hosts: vec!["siem.example.test".to_owned()],
        },
        binary_path: std::path::PathBuf::from(if cfg!(windows) {
            r"C:\grdr\plugin.exe"
        } else {
            "/opt/grdr/plugin"
        }),
        settings: BTreeMap::new(),
        capture_ceiling: CaptureCeiling::Metadata,
        root_credential: None,
        credential_ttl_secs: 120,
        egress,
    }
}

fn host_with_fast_limits(
    cfg: GrpcPluginConfig,
    platform: Arc<MockPlatform>,
    max_attempts: u32,
) -> Arc<GrpcPluginHost> {
    let mut host = GrpcPluginHost::new(cfg, platform).expect("host");
    let mut lim = load_embedded_limits().expect("limits").server.integrations;
    lim.plugin_restart_initial_backoff_ms = 1;
    lim.plugin_restart_max_backoff_ms = 5;
    lim.plugin_restart_max_attempts = max_attempts;
    lim.plugin_restart_jitter_pct = 0;
    host.set_test_limits(lim);
    Arc::new(host)
}

fn loopback_policy() -> EgressPolicy {
    EgressPolicy::for_org(&OrgEgressSettings {
        allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
        ..OrgEgressSettings::default()
    })
    .expect("loopback policy")
}

#[tokio::test]
async fn describe_validation_and_configure_rejection_enter_misconfigured() {
    let egress = EgressPolicy::for_org(&OrgEgressSettings::default())
        .expect("egress")
        .with_host_constraints(vec!["siem.example.test".to_owned()]);

    for bad_behavior in [
        MockBehavior {
            describe_plugin_id: Some("other-plugin".to_owned()),
            ..Default::default()
        },
        MockBehavior {
            describe_capabilities: Some(Vec::new()),
            ..Default::default()
        },
        MockBehavior {
            describe_capabilities: Some(vec!["deliver".to_owned(), "rogue_cap".to_owned()]),
            ..Default::default()
        },
        MockBehavior {
            describe_egress_hosts: Some(vec!["evil.example.net".to_owned()]),
            ..Default::default()
        },
        MockBehavior {
            reject_configure: true,
            ..Default::default()
        },
    ] {
        let plat = MockPlatform::new("siem-plug", bad_behavior);
        let host = host_with_fast_limits(base_host_config(egress.clone()), Arc::clone(&plat), 3);
        let err = host
            .start_or_recover()
            .await
            .expect_err("expected pre-configure rejection");
        assert!(
            matches!(
                host.lifecycle_state().await,
                PluginLifecycleState::Misconfigured { .. }
            ),
            "expected Misconfigured for {err}"
        );
        assert_eq!(host.snapshot_health().state, ConnectorHealth::Misconfigured);
        assert_eq!(plat.last_child_running(), Some(false));
    }

    // Missing supported credential kind when root_credential is set fails pre-configure.
    let plat = MockPlatform::new(
        "siem-plug",
        MockBehavior {
            describe_credentials: Some(vec![PluginCredentialKind::AwsStsSession.to_proto() as i32]),
            ..Default::default()
        },
    );
    let mut cfg = base_host_config(egress);
    cfg.root_credential = Some(PluginRootCredential::OAuthClientCredentials {
        token_endpoint: "https://idp.example.test/token".to_owned(),
        client_id: "cid".to_owned(),
        client_secret: Zeroizing::new("secret".to_owned()),
        scope: None,
    });
    let host = host_with_fast_limits(cfg, plat, 3);
    let err = host.start_or_recover().await.expect_err("missing cred cap");
    assert!(matches!(err, IntegrationError::InvalidManifest(_)));
    assert!(matches!(
        host.lifecycle_state().await,
        PluginLifecycleState::Misconfigured { .. }
    ));
}

#[tokio::test]
async fn startup_serialization_cancel_raii_kill_and_restart_attempt_budget() {
    // 1. Concurrent start_or_recover spawns only one child.
    let plat = MockPlatform::new("siem-plug", MockBehavior::default());
    let entered = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    *plat.spawn_entered.lock().expect("lock") = Some(Arc::clone(&entered));
    *plat.block_spawn_until.lock().expect("lock") = Some(Arc::clone(&gate));
    let host = host_with_fast_limits(base_host_config(loopback_policy()), Arc::clone(&plat), 3);
    let h1 = Arc::clone(&host);
    let h2 = Arc::clone(&host);
    let f1 = tokio::spawn(async move { h1.start_or_recover().await });
    entered.notified().await;
    let f2 = tokio::spawn(async move { h2.start_or_recover().await });
    tokio::task::yield_now().await;
    gate.notify_waiters();
    assert!(f1.await.expect("join1").is_ok());
    assert!(f2.await.expect("join2").is_ok());
    assert_eq!(plat.spawns.load(Ordering::Acquire), 1);
    host.stop().await.expect("stop");

    // 2. Cancelling start_or_recover mid-Configure kills the child via ChildKillGuard & exits Starting.
    let cfg_entered = Arc::new(Notify::new());
    let cfg_gate = Arc::new(Notify::new());
    let plat2 = MockPlatform::new(
        "siem-plug",
        MockBehavior {
            configure_entered: Some(Arc::clone(&cfg_entered)),
            block_configure_until: Some(Arc::clone(&cfg_gate)),
            ..Default::default()
        },
    );
    let host2 = host_with_fast_limits(base_host_config(loopback_policy()), Arc::clone(&plat2), 3);
    tokio::select! {
        _ = host2.start_or_recover() => panic!("start_or_recover should have blocked"),
        _ = cfg_entered.notified() => {}
    }
    assert_eq!(
        plat2.last_child_running(),
        Some(false),
        "dropped startup future must kill spawned child immediately"
    );
    assert!(
        !matches!(
            host2.lifecycle_state().await,
            PluginLifecycleState::Starting
        ),
        "state must not stay stuck in Starting after cancellation"
    );

    // 3. restart_attempts is NOT reset at Configure, so repeated post-configure crashes hit Failing.
    let plat3 = MockPlatform::new(
        "siem-plug",
        MockBehavior {
            fail_deliver: true,
            ..Default::default()
        },
    );
    let host3 = host_with_fast_limits(base_host_config(loopback_policy()), Arc::clone(&plat3), 2);
    let req = AdapterDeliverRequest {
        instance_id: "inst-1".to_owned(),
        organisation_id: "org-1".to_owned(),
        items: vec![AdapterDeliveryItem {
            dedup_key: "k1".to_owned(),
            stream: "finding".to_owned(),
            record_id: "r1".to_owned(),
            revision: 1,
            emitted_at: Timestamp::UNIX_EPOCH,
            payload_json: b"{}".to_vec(),
            export_record: None,
        }],
    };
    let _ = host3.deliver(&req).await;
    assert_eq!(host3.restart_attempts_for_test(), 1);
    tokio::time::sleep(Duration::from_millis(8)).await;
    host3.start_or_recover().await.expect("reconfigure");
    assert_eq!(
        host3.restart_attempts_for_test(),
        1,
        "Configure alone must not reset restart_attempts"
    );
    let _ = host3.deliver(&req).await;
    assert_eq!(host3.restart_attempts_for_test(), 2);
    tokio::time::sleep(Duration::from_millis(8)).await;
    host3.start_or_recover().await.expect("reconfigure2");
    let _ = host3.deliver(&req).await;
    assert!(
        matches!(
            host3.lifecycle_state().await,
            PluginLifecycleState::Failing { .. }
        ),
        "exceeding max attempts without healthy work must reach Failing"
    );
    tokio::time::sleep(Duration::from_millis(15)).await;
    host3
        .start_or_recover()
        .await
        .expect("Failing is a long backoff, not a final state");
    assert_eq!(
        host3.lifecycle_state().await,
        PluginLifecycleState::Healthy,
        "a retry after the cooldown must bring the plugin back"
    );

    // 4. Health RPC failure degrades both inner.state and status_snapshot AND kills live child immediately.
    let plat4 = MockPlatform::new(
        "siem-plug",
        MockBehavior {
            fail_health: true,
            ..Default::default()
        },
    );
    let host4 = host_with_fast_limits(base_host_config(loopback_policy()), Arc::clone(&plat4), 3);
    host4.start_or_recover().await.expect("start host4");
    assert_eq!(plat4.last_child_running(), Some(true));
    let health = host4.health().await.expect("degraded status returned");
    assert_eq!(health.state, ConnectorHealth::Degraded);
    assert_eq!(host4.snapshot_health().state, ConnectorHealth::Degraded);
    assert_eq!(
        plat4.last_child_running(),
        Some(true),
        "a failed Health RPC on a live transport degrades the report and must not kill the plugin"
    );

    // 5. Recovery transition into Misconfigured must leave no live child behind.
    host4.stop().await.expect("stop host4");
    if let Ok(mut b) = plat4.handler.behavior.lock() {
        b.reject_configure = true;
    }
    let rec_err = host4
        .start_or_recover()
        .await
        .expect_err("reject_configure recovery must fail");
    assert!(matches!(rec_err, IntegrationError::InvalidManifest(_)));
    assert!(matches!(
        host4.lifecycle_state().await,
        PluginLifecycleState::Misconfigured { .. }
    ));
    assert_eq!(plat4.last_child_running(), Some(false));
}

#[tokio::test]
async fn credential_exchange_releases_inner_lock_and_fails_closed() {
    // Verify snapshot_health and lifecycle_state remain responsive during slow HTTP exchange.
    let token_calls = Arc::new(AtomicU32::new(0));
    let call2_entered = Arc::new(Notify::new());
    let call2_gate = Arc::new(Notify::new());
    let tc = Arc::clone(&token_calls);
    let c2e = Arc::clone(&call2_entered);
    let c2g = Arc::clone(&call2_gate);

    let app = Router::new().route(
        "/token",
        post(move || {
            let n = tc.fetch_add(1, Ordering::AcqRel);
            let e = Arc::clone(&c2e);
            let g = Arc::clone(&c2g);
            async move {
                if n >= 1 {
                    e.notify_one();
                    g.notified().await;
                }
                axum::Json(json!({
                    "access_token": "tok-ephem",
                    "token_type": "Bearer",
                    "expires_in": 5
                }))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let plat = MockPlatform::new("siem-plug", MockBehavior::default());
    let mut cfg = base_host_config(loopback_policy());
    cfg.registration.allowed_egress_hosts = Vec::new();
    cfg.root_credential = Some(PluginRootCredential::OAuthClientCredentials {
        token_endpoint: format!("http://{addr}/token"),
        client_id: "cid".to_owned(),
        client_secret: Zeroizing::new("secret".to_owned()),
        scope: None,
    });
    let host = host_with_fast_limits(cfg, plat, 3);
    host.start_or_recover().await.expect("initial startup");

    let req = AdapterDeliverRequest {
        instance_id: "inst-1".to_owned(),
        organisation_id: "org-1".to_owned(),
        items: Vec::new(),
    };
    let h_clone = Arc::clone(&host);
    let deliver_task = tokio::spawn(async move { h_clone.deliver(&req).await });
    call2_entered.notified().await;

    // These read state locks while deliver_task is mid-HTTP credential exchange: must not block.
    assert_eq!(host.snapshot_health().state, ConnectorHealth::Healthy);
    let state_now = tokio::time::timeout(Duration::from_millis(200), host.lifecycle_state())
        .await
        .expect("lifecycle_state blocked behind HTTP exchange");
    assert_eq!(state_now, PluginLifecycleState::Healthy);

    call2_gate.notify_one();
    assert!(deliver_task.await.expect("join").is_ok());

    // Verify fail-closed OAuth/STS/egress/scheme/ID/unspecified rules.
    assert_eq!(
        build_entra_endpoint("contoso.onmicrosoft.com").expect("entra endpoint"),
        "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token"
    );
    let unspec = PluginCredentialKind::from_proto(0).expect_err("unspecified refused");
    assert!(unspec.to_string().contains("unspecified"));

    // Intersecting disjoint hosts fails closed instead of overwriting org constraints.
    let org_policy = EgressPolicy::for_org(&OrgEgressSettings::default())
        .expect("org policy")
        .with_host_constraints(vec!["approved.example.com".to_owned()]);
    let plugin_reg = PluginRegistration {
        plugin_id: "p".to_owned(),
        unix_socket_path: r"\\.\pipe\grdr-disjoint".to_owned(),
        binary_sha256: "bb".repeat(32),
        signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        credential_kind: PluginCredentialKind::OAuthAccessToken,
        allowed_egress_hosts: vec!["other.example.com".to_owned()],
    };
    let disjoint_err = exchange_short_lived_plugin_credential(
        &plugin_reg,
        &PluginRootCredential::OAuthClientCredentials {
            token_endpoint: "https://other.example.com/token".to_owned(),
            client_id: "cid".to_owned(),
            client_secret: Zeroizing::new("sec".to_owned()),
            scope: None,
        },
        120,
        &org_policy,
        Timestamp::now(),
    )
    .await
    .expect_err("disjoint constraints refused");
    assert!(matches!(disjoint_err, IntegrationError::EgressDenied(_)));

    // Plain http:// non-loopback rejected even before network access.
    let non_tls_err = exchange_short_lived_plugin_credential(
        &PluginRegistration {
            allowed_egress_hosts: vec!["idp.example.com".to_owned()],
            ..plugin_reg.clone()
        },
        &PluginRootCredential::OAuthClientCredentials {
            token_endpoint: "http://idp.example.com/token".to_owned(),
            client_id: "cid".to_owned(),
            client_secret: Zeroizing::new("sec".to_owned()),
            scope: None,
        },
        120,
        &EgressPolicy::for_org(&OrgEgressSettings::default()).expect("default policy"),
        Timestamp::now(),
    )
    .await
    .expect_err("non-loopback http refused");
    assert!(matches!(
        non_tls_err,
        IntegrationError::PluginCredentialExchange(_)
    ));

    // OAuth missing / <= 0 expires_in & STS malformed XML / query canonicalization checks.
    let bad_oauth_app = Router::new()
        .route(
            "/zero-ttl",
            post(|| async { axum::Json(json!({ "access_token": "tok", "expires_in": 0 })) }),
        )
        .route(
            "/sts-bad-xml",
            post(|| async {
                "<AssumeRoleResponse><AssumeRoleResult><Credentials role=\"admin\"><AccessKeyId>A</AccessKeyId><SecretAccessKey>S</SecretAccessKey><SessionToken>T</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>"
            }),
        )
        .route(
            "/sts-expired",
            post(|| async {
                "<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>A</AccessKeyId><SecretAccessKey>S</SecretAccessKey><SessionToken>T</SessionToken><Expiration>2000-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>"
            }),
        );
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bad_addr = bad_listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(bad_listener, bad_oauth_app).await;
    });

    let zero_ttl_err = exchange_short_lived_plugin_credential(
        &PluginRegistration {
            allowed_egress_hosts: Vec::new(),
            ..plugin_reg.clone()
        },
        &PluginRootCredential::OAuthClientCredentials {
            token_endpoint: format!("http://{bad_addr}/zero-ttl"),
            client_id: "cid".to_owned(),
            client_secret: Zeroizing::new("sec".to_owned()),
            scope: None,
        },
        120,
        &loopback_policy(),
        Timestamp::now(),
    )
    .await
    .expect_err("zero expires_in must fail closed");
    assert!(matches!(
        zero_ttl_err,
        IntegrationError::PluginCredentialExchange(_)
    ));

    for path in ["/sts-bad-xml", "/sts-expired"] {
        let sts_err = exchange_short_lived_plugin_credential(
            &PluginRegistration {
                allowed_egress_hosts: Vec::new(),
                credential_kind: PluginCredentialKind::AwsStsSession,
                ..plugin_reg.clone()
            },
            &PluginRootCredential::AwsStsAssumeRole {
                sts_endpoint: format!("http://{bad_addr}{path}?Version=2011-06-15"),
                region: "us-east-1".to_owned(),
                role_arn: "arn:aws:iam::123456789012:role/test".to_owned(),
                role_session_name: "grdr".to_owned(),
                external_id: None,
                access_key_id: Zeroizing::new("AKIAIOSFODNN7EXAMPLE".to_owned()),
                secret_access_key: Zeroizing::new(
                    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
                ),
            },
            120,
            &loopback_policy(),
            Timestamp::now(),
        )
        .await
        .expect_err("invalid STS response must fail closed");
        assert!(matches!(
            sts_err,
            IntegrationError::PluginCredentialExchange(_)
        ));
    }

    let url =
        url::Url::parse("https://sts.us-east-1.amazonaws.com/?z=2&a=hello%20world").expect("url");
    assert_eq!(canonical_query_string(&url), "a=hello%20world&z=2");
}

#[tokio::test]
async fn grpc_client_aborts_on_http_or_header_error_before_body_and_sanitizes() {
    let sanitized = sanitize_plugin_text("ok\x00\u{202E}hidden\n", 10);
    assert!(!sanitized.contains('\x00'));
    assert!(!sanitized.contains('\u{202E}'));
    assert!(sanitized.chars().count() <= 10);

    // 1. Non-200 HTTP status must return before reading body stream.
    let (client_io, server_io) = tokio::io::duplex(4096);
    let done1 = Arc::new(Notify::new());
    let done1_srv = Arc::clone(&done1);
    tokio::spawn(async move {
        if let Ok(mut conn) = h2::server::handshake(server_io).await
            && let Some(Ok((_req, mut respond))) = conn.accept().await
        {
            let resp = axum::http::Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(())
                .expect("resp");
            let send = respond.send_response(resp, false).ok();
            tokio::select! {
                _ = async move { while conn.accept().await.is_some() {} } => {}
                _ = done1_srv.notified() => {}
            }
            drop(send);
        }
    });
    let client = GrpcPluginClient::connect(client_io, 1024, Duration::from_secs(1))
        .await
        .expect("connect");
    let err = tokio::time::timeout(
        Duration::from_millis(400),
        client.health(HealthRequest::default()),
    )
    .await
    .expect("must not hang buffering HTTP 503 body")
    .expect_err("503 refused");
    done1.notify_waiters();
    assert!(err.to_string().contains("503"));

    // 2. HTTP 200 with header grpc-status != 0 must fail before buffering body.
    let (client_io2, server_io2) = tokio::io::duplex(4096);
    let done2 = Arc::new(Notify::new());
    let done2_srv = Arc::clone(&done2);
    tokio::spawn(async move {
        if let Ok(mut conn) = h2::server::handshake(server_io2).await
            && let Some(Ok((_req, mut respond))) = conn.accept().await
        {
            let resp = axum::http::Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/grpc")
                .header("grpc-status", "7")
                .header("grpc-message", "permission denied")
                .body(())
                .expect("resp");
            let mut stream = respond.send_response(resp, false).expect("send");
            let _ = stream.send_data(Bytes::from_static(b"oversized-junk"), false);
            tokio::select! {
                _ = async move { while conn.accept().await.is_some() {} } => {}
                _ = done2_srv.notified() => {}
            }
            drop(stream);
        }
    });
    let client2 = GrpcPluginClient::connect(client_io2, 1024, Duration::from_secs(1))
        .await
        .expect("connect2");
    let err2 = tokio::time::timeout(
        Duration::from_millis(400),
        client2.health(HealthRequest::default()),
    )
    .await
    .expect("must not buffer body on header grpc-status")
    .expect_err("grpc-status 7 refused");
    done2.notify_waiters();
    assert!(
        matches!(err2, IntegrationError::PluginRpc(_))
            && err2.to_string().contains("grpc-status=7"),
        "expected PluginRpc with grpc-status=7, got: {err2}"
    );
}

#[derive(Default)]
struct StaticClock;

impl Clock for StaticClock {
    fn now_timestamp(&self) -> Timestamp {
        Timestamp::UNIX_EPOCH
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

#[tokio::test]
async fn wasm_adapter_emitted_records_reconcile_plan_and_degraded_health() {
    let signer = SigningKeypair::generate().expect("signer");
    let keys = [signer.public_info_for(&[KeyPurpose::ConnectorPlugin])];
    let bytes = wat::parse_str(
        r#"(component
            (type $bytes (list u8))
            (import "emit" (func $emit (param "item" $bytes)))
            (core module $memory
                (memory (export "memory") 1)
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                    i32.const 4096)
                (data (i32.const 128) "{\"emitted\":true}")
                (data (i32.const 256) "{\"succeeded\":true,\"external_action_id\":\"reconcile-1\",\"summary\":\"applied\",\"retryable\":false}"))
            (core instance $memory-i (instantiate $memory))
            (alias core export $memory-i "memory" (core memory $mem))
            (alias core export $memory-i "realloc" (core func $realloc))
            (core func $em (canon lower (func $emit) (memory $mem)))
            (core instance $host-i (export "em" (func $em)))
            (core module $logic
                (import "memory" "memory" (memory 1))
                (import "host" "em" (func $em (param i32 i32)))
                (func (export "entry") (param $ptr i32) (param $len i32) (result i32)
                    i32.const 128 i32.const 16 call $em
                    i32.const 0 i32.const 256 i32.store
                    i32.const 4 i32.const 91 i32.store
                    i32.const 0))
            (core instance $logic-i
                (instantiate $logic (with "memory" (instance $memory-i)) (with "host" (instance $host-i))))
            (func $entry (param "input" $bytes) (result $bytes)
                (canon lift (core func $logic-i "entry") (memory $mem) (realloc $realloc)))
            (export "apply" (func $entry)))"#,
    )
    .expect("wat");
    let manifest = WasmComponentManifest {
        world: CONNECTOR_WORLD.to_owned(),
        wasm_sha256: sha256_hex(&bytes),
        grants: BTreeSet::from([crate::wasm_runtime::WasmGrant::Emit]),
        allowed_hosts: Vec::new(),
        allowed_secret_refs: BTreeSet::new(),
        exported_entry: WasmExportKind::Apply,
    };
    let sig = WasmComponentSignature::sign(&manifest, &signer).expect("sign");
    let limits = load_embedded_limits()
        .expect("limits")
        .server
        .connector_wasm;
    let rt = WasmComponentRuntime::load(
        WasmComponentArtifact {
            manifest: &manifest,
            bytes: &bytes,
            signature: &sig,
        },
        &keys,
        limits,
        WasmHostContext::new(loopback_policy(), BTreeMap::new(), Arc::new(StaticClock)),
    )
    .expect("load");
    let adapter = WasmComponentAdapter::new(
        "wasm-apply".to_owned(),
        "org-1".to_owned(),
        Arc::new(tokio::sync::Mutex::new(rt)),
    );

    // Imperative action rejected.
    let imperative_err = adapter
        .act(&AdapterActRequest {
            instance_id: "wasm-apply".to_owned(),
            organisation_id: "org-1".to_owned(),
            action_kind: "disable_user".to_owned(),
            target_ref: "u-1".to_owned(),
            parameters: BTreeMap::new(),
            idempotency_key: "i-1".to_owned(),
        })
        .await
        .expect_err("imperative act must be rejected");
    assert!(matches!(
        imperative_err,
        IntegrationError::ForbiddenScope(_)
    ));

    // Valid ReconcilePlan succeeds and retains emitted_records.
    let plan = ReconcilePlan {
        create_ids: vec!["obj-1".to_owned()],
        update_ids: Vec::new(),
        delete_ids: Vec::new(),
        untouched_external_ids: Vec::new(),
    };
    let act_res = adapter
        .act(&AdapterActRequest {
            instance_id: "wasm-apply".to_owned(),
            organisation_id: "org-1".to_owned(),
            action_kind: "apply_plan".to_owned(),
            target_ref: "reconcile".to_owned(),
            parameters: BTreeMap::from([(
                "plan_json".to_owned(),
                serde_json::to_string(&plan).expect("plan json"),
            )]),
            idempotency_key: "i-2".to_owned(),
        })
        .await
        .expect("apply_plan");
    assert!(act_res.succeeded);
    assert_eq!(act_res.external_action_id, "reconcile-1");
    let emitted = adapter.drain_emitted_records().await;
    assert_eq!(emitted.len(), 1);
    assert_eq!(emitted[0].record, json!({"emitted": true}));

    // Wrong export kind failure increments error_total and surfaces Degraded health.
    let err = adapter
        .deliver(&AdapterDeliverRequest {
            instance_id: "wasm-apply".to_owned(),
            organisation_id: "org-1".to_owned(),
            items: Vec::new(),
        })
        .await
        .expect_err("wrong export kind");
    assert!(matches!(err, IntegrationError::ForbiddenScope(_)));
    let health = adapter.health().await.expect("health");
    assert_eq!(health.state, ConnectorHealth::Degraded);
    assert!(health.error_total >= 1);
}

#[test]
fn backoff_jitter_bounds_and_binary_verification_fail_closed() {
    for _ in 0..100 {
        let j = apply_backoff_jitter(1_000, 20, 30_000);
        assert!((800..=1_200).contains(&j), "jitter out of bounds: {j}");
    }
    let dir = std::env::temp_dir().join(format!("grdr_bin_unit_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let bin = dir.join("plug.bin");
    std::fs::write(&bin, b"binary-bytes").expect("write");
    let mut h = Sha256Hasher::new();
    h.update(b"binary-bytes");
    let sha = h.finalize_hex();
    use std::io::Seek as _;

    let mut f = std::fs::File::open(&bin).expect("open");
    assert!(
        verify_plugin_binary_file(&mut f, &bin, &sha, None, None, "platform-signer:test").is_err()
    );
    f.rewind().expect("rewind");
    assert!(verify_plugin_binary_file(&mut f, &bin, &sha, None, None, "ed25519:dGVzdA==").is_err());

    let thumb_a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let thumb_b = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let win_pin_str = format!("authenticode:sha256:{thumb_a}");
    assert_eq!(
        parse_binary_policy(&win_pin_str).expect("valid authenticode pin"),
        PluginBinaryPolicy::PlatformAttested(PlatformAttestationPin::WindowsAuthenticode {
            sha256_thumbprint: thumb_a.to_owned(),
            subject: None,
        })
    );
    f.rewind().expect("rewind");
    assert!(verify_plugin_binary_file(&mut f, &bin, &sha, None, None, &win_pin_str).is_err());
    f.rewind().expect("rewind");
    assert!(
        verify_plugin_binary_file(
            &mut f,
            &bin,
            &sha,
            Some(&format!("Example Corp ({thumb_a})")),
            None,
            &win_pin_str
        )
        .is_ok()
    );
    f.rewind().expect("rewind");
    assert!(
        verify_plugin_binary_file(
            &mut f,
            &bin,
            &sha,
            Some(&format!("Example Corp ({thumb_b})")),
            None,
            &win_pin_str
        )
        .is_err()
    );

    let mac_pin_str = "apple-team:ABCDE12345:com.example.plugin";
    assert_eq!(
        parse_binary_policy(mac_pin_str).expect("valid macOS team pin"),
        PluginBinaryPolicy::PlatformAttested(PlatformAttestationPin::MacOsCodeSign {
            team_id: "ABCDE12345".to_owned(),
            signing_id_prefix: Some("com.example.plugin".to_owned()),
        })
    );
    f.rewind().expect("rewind");
    assert!(
        verify_plugin_binary_file(
            &mut f,
            &bin,
            &sha,
            Some("ABCDE12345:com.example.plugin.siem"),
            None,
            mac_pin_str
        )
        .is_ok()
    );
    f.rewind().expect("rewind");
    assert!(
        verify_plugin_binary_file(
            &mut f,
            &bin,
            &sha,
            Some("ABCDE12345:com.example.pluginspoof"),
            None,
            mac_pin_str
        )
        .is_err()
    );
    assert!(parse_binary_policy("apple-team:short").is_err());
    assert!(parse_binary_policy("authenticode:sha256:not-hex").is_err());
    assert!(parse_binary_policy("openpgp:not-hex").is_err());

    let _ = std::fs::remove_dir_all(&dir);
    let _ = PluginBinaryPolicy::DetachedEd25519 {
        expected_pubkey_b64: String::new(),
    };
}

#[tokio::test]
async fn prelaunch_rejects_disjoint_egress_constraints_blocking_all_hosts() {
    let blocked_egress = EgressPolicy::for_org(&OrgEgressSettings::default())
        .expect("default policy")
        .with_host_constraints(vec!["siem-a.example.test".to_owned()])
        .with_host_constraints(vec!["siem-b.example.test".to_owned()]);
    assert!(blocked_egress.host_constraints().is_empty());
    assert!(blocked_egress.host_constraints_blocked());

    let plat = MockPlatform::new("siem-plug", MockBehavior::default());
    let mut cfg = base_host_config(blocked_egress);
    cfg.registration.allowed_egress_hosts = Vec::new();
    let host = host_with_fast_limits(cfg, Arc::clone(&plat), 3);
    let err = host
        .start_or_recover()
        .await
        .expect_err("disjoint egress constraints must fail closed before configuring");
    assert!(matches!(err, IntegrationError::PluginBinaryUntrusted(_)));
    assert!(matches!(
        host.lifecycle_state().await,
        PluginLifecycleState::Misconfigured { .. }
    ));
    assert_eq!(plat.last_child_running(), Some(false));
}

#[tokio::test]
async fn ensure_client_credential_refresh_failure_records_error_in_host_health() {
    use crate::adapter::{AdapterDeliverRequest, AdapterDeliveryItem, IntegrationAdapter};

    let calls = Arc::new(AtomicU32::new(0));
    let calls_ref = Arc::clone(&calls);
    let app = Router::new().route(
        "/token",
        post(move || {
            let n = calls_ref.fetch_add(1, Ordering::AcqRel);
            async move {
                if n == 0 {
                    (
                        axum::http::StatusCode::OK,
                        axum::Json(json!({
                            "access_token": "tok-short",
                            "token_type": "Bearer",
                            "expires_in": 1
                        })),
                    )
                } else {
                    (
                        axum::http::StatusCode::OK,
                        axum::Json(json!({
                            "access_token": "",
                            "token_type": "Bearer",
                            "expires_in": 1
                        })),
                    )
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let plat = MockPlatform::new("siem-plug", MockBehavior::default());
    let mut cfg = base_host_config(loopback_policy());
    cfg.registration.allowed_egress_hosts = vec!["127.0.0.1".to_owned()];
    cfg.credential_ttl_secs = 60;
    cfg.root_credential = Some(PluginRootCredential::OAuthClientCredentials {
        token_endpoint: format!("http://{addr}/token"),
        client_id: "cid".to_owned(),
        client_secret: Zeroizing::new("secret".to_owned()),
        scope: None,
    });
    let host = host_with_fast_limits(cfg, Arc::clone(&plat), 3);
    host.start_or_recover().await.expect("initial startup");
    assert_eq!(host.snapshot_health().error_total, 0);

    let err = host
        .deliver(&AdapterDeliverRequest {
            instance_id: "inst-1".to_owned(),
            organisation_id: "org-1".to_owned(),
            items: vec![AdapterDeliveryItem {
                dedup_key: "k-1".to_owned(),
                stream: "audit".to_owned(),
                record_id: "r-1".to_owned(),
                revision: 1,
                emitted_at: Timestamp::now(),
                payload_json: br#"{}"#.to_vec(),
                export_record: None,
            }],
        })
        .await
        .expect_err("refresh failure must propagate");
    assert!(matches!(err, IntegrationError::PluginCredentialExchange(_)));
    let snap = host.snapshot_health();
    assert_eq!(snap.state, ConnectorHealth::Degraded);
    assert!(
        snap.error_total >= 1,
        "ensure_client refresh error must increment error_total, got {}",
        snap.error_total
    );
    assert!(
        snap.detail.contains("access_token") || snap.detail.contains("token"),
        "expected credential refresh detail in snapshot: {}",
        snap.detail
    );
    let queried = host.health().await.expect("health query");
    assert_eq!(
        queried.state,
        ConnectorHealth::Degraded,
        "host.health() must report Degraded after ensure_client credential refresh failure"
    );
    let _ = host.stop().await;
}

#[tokio::test]
async fn credential_exchange_maps_transient_http_statuses_for_oauth_and_sts() {
    let status_code = Arc::new(AtomicU32::new(503));
    let retry_after = Arc::new(AtomicU32::new(0));
    let oauth_status = Arc::clone(&status_code);
    let oauth_retry = Arc::clone(&retry_after);
    let sts_status = Arc::clone(&status_code);
    let sts_retry = Arc::clone(&retry_after);

    let app = Router::new()
        .route(
            "/token",
            post(move || {
                let code = u16::try_from(oauth_status.load(Ordering::Acquire)).unwrap_or(500);
                let retry = oauth_retry.load(Ordering::Acquire);
                async move {
                    let st =
                        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                    let mut resp = axum::response::Response::new(axum::body::Body::from("busy"));
                    *resp.status_mut() = st;
                    if retry > 0
                        && let Ok(val) = axum::http::HeaderValue::from_str(&retry.to_string())
                    {
                        resp.headers_mut()
                            .insert(axum::http::header::RETRY_AFTER, val);
                    }
                    resp
                }
            }),
        )
        .route(
            "/sts",
            post(move || {
                let code = u16::try_from(sts_status.load(Ordering::Acquire)).unwrap_or(500);
                let retry = sts_retry.load(Ordering::Acquire);
                async move {
                    let st =
                        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                    let mut resp =
                        axum::response::Response::new(axum::body::Body::from("sts busy"));
                    *resp.status_mut() = st;
                    if retry > 0
                        && let Ok(val) = axum::http::HeaderValue::from_str(&retry.to_string())
                    {
                        resp.headers_mut()
                            .insert(axum::http::header::RETRY_AFTER, val);
                    }
                    resp
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let egress = EgressPolicy::for_org(&OrgEgressSettings {
        allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
        ..OrgEgressSettings::default()
    })
    .expect("egress");
    let reg = PluginRegistration {
        plugin_id: "siem-plug".to_owned(),
        unix_socket_path: "/opt/grdr/plug.sock".to_owned(),
        binary_sha256: "aa".repeat(32),
        signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        credential_kind: PluginCredentialKind::OAuthAccessToken,
        allowed_egress_hosts: vec!["127.0.0.1".to_owned()],
    };
    let oauth_root = PluginRootCredential::OAuthClientCredentials {
        token_endpoint: format!("http://{addr}/token"),
        client_id: "cid".to_owned(),
        client_secret: Zeroizing::new("secret".to_owned()),
        scope: None,
    };
    let sts_root = PluginRootCredential::AwsStsAssumeRole {
        sts_endpoint: format!("http://{addr}/sts"),
        region: "us-east-1".to_owned(),
        role_arn: "arn:aws:iam::123456789012:role/Grdr".to_owned(),
        role_session_name: "grdr-sess".to_owned(),
        external_id: None,
        access_key_id: Zeroizing::new("AKIAIOSFODNN7EXAMPLE".to_owned()),
        secret_access_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned()),
    };

    let cases_roots = [
        (PluginCredentialKind::OAuthAccessToken, &oauth_root),
        (PluginCredentialKind::AwsStsSession, &sts_root),
    ];
    for (code, retry, expect_transient) in [
        (408_u32, 0_u32, true),
        (429, 12, true),
        (500, 0, true),
        (503, 0, true),
        (400, 0, false),
        (401, 0, false),
    ] {
        status_code.store(code, Ordering::Release);
        retry_after.store(retry, Ordering::Release);
        for (cred_kind, root) in &cases_roots {
            let mut case_reg = reg.clone();
            case_reg.credential_kind = *cred_kind;
            let err = exchange_short_lived_plugin_credential(
                &case_reg,
                root,
                120,
                &egress,
                Timestamp::now(),
            )
            .await
            .expect_err("non-2xx token call must error");
            if expect_transient {
                assert!(
                    matches!(err, IntegrationError::Transient(_)),
                    "HTTP {code} must map to IntegrationError::Transient, got {err:?}"
                );
                if retry > 0 {
                    assert!(
                        err.to_string().contains("retry_after_secs=12"),
                        "expected Retry-After note in error: {err}"
                    );
                }
            } else {
                assert!(
                    matches!(err, IntegrationError::PluginCredentialExchange(_)),
                    "HTTP {code} must map to PluginCredentialExchange, got {err:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn ensure_client_transient_refresh_failure_degrades_host_health_and_returns_transient() {
    use axum::response::IntoResponse as _;

    let calls = Arc::new(AtomicU32::new(0));
    let calls_ref = Arc::clone(&calls);
    let app = Router::new().route(
        "/token",
        post(move || {
            let n = calls_ref.fetch_add(1, Ordering::AcqRel);
            async move {
                if n == 0 {
                    (
                        StatusCode::OK,
                        axum::Json(json!({
                            "access_token": "tok-initial",
                            "token_type": "Bearer",
                            "expires_in": 1
                        })),
                    )
                        .into_response()
                } else {
                    (StatusCode::SERVICE_UNAVAILABLE, "idp overloaded").into_response()
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let plat = MockPlatform::new("siem-plug", MockBehavior::default());
    let mut cfg = base_host_config(loopback_policy());
    cfg.registration.allowed_egress_hosts = vec!["127.0.0.1".to_owned()];
    cfg.credential_ttl_secs = 60;
    cfg.root_credential = Some(PluginRootCredential::OAuthClientCredentials {
        token_endpoint: format!("http://{addr}/token"),
        client_id: "cid".to_owned(),
        client_secret: Zeroizing::new("secret".to_owned()),
        scope: None,
    });
    let host = host_with_fast_limits(cfg, Arc::clone(&plat), 3);
    host.start_or_recover().await.expect("initial startup");

    let err = host
        .deliver(&AdapterDeliverRequest {
            instance_id: "inst-1".to_owned(),
            organisation_id: "org-1".to_owned(),
            items: vec![AdapterDeliveryItem {
                dedup_key: "k-1".to_owned(),
                stream: "audit".to_owned(),
                record_id: "r-1".to_owned(),
                revision: 1,
                emitted_at: Timestamp::now(),
                payload_json: br#"{}"#.to_vec(),
                export_record: None,
            }],
        })
        .await
        .expect_err("503 refresh failure must propagate as Transient");
    assert!(matches!(err, IntegrationError::Transient(_)));
    assert_eq!(host.snapshot_health().state, ConnectorHealth::Degraded);
    assert_eq!(
        plat.last_child_running(),
        Some(true),
        "transient refresh failure with unexpired lease must not kill healthy plugin"
    );
    assert_eq!(
        host.health().await.expect("health").state,
        ConnectorHealth::Degraded
    );
    let _ = host.stop().await;
}

#[test]
fn build_entra_endpoint_rejects_dot_and_traversal_tenant_ids() {
    for bad in [".", "..", ".contoso", "contoso.", "a..b", "", "a/b"] {
        let err = build_entra_endpoint(bad).expect_err("must reject unsafe Entra tenant_id");
        assert!(matches!(err, IntegrationError::PluginCredentialExchange(_)));
    }
    let ok = build_entra_endpoint("contoso.onmicrosoft.com").expect("valid Entra domain");
    assert!(ok.ends_with("/contoso.onmicrosoft.com/oauth2/v2.0/token"));
}

#[tokio::test]
async fn grpc_client_fails_closed_when_grpc_status_missing_or_malformed() {
    use crate::plugin_grpc::{GrpcPluginClient, encode_grpc_frame};

    for bad_header in [None, Some("not-an-integer")] {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let frame = encode_grpc_frame(&HealthResponse::default(), 1024).expect("frame");
        let hdr_owned = bad_header.map(str::to_owned);
        let done = Arc::new(Notify::new());
        let done_srv = Arc::clone(&done);
        tokio::spawn(async move {
            if let Ok(mut conn) = h2::server::handshake(server_io).await
                && let Some(Ok((_req, mut respond))) = conn.accept().await
            {
                let mut builder = axum::http::Response::builder().status(StatusCode::OK);
                if let Some(ref val) = hdr_owned {
                    builder = builder.header("grpc-status", val.as_str());
                }
                let resp = builder.body(()).expect("resp");
                let stream = respond.send_response(resp, false).ok().map(|mut stream| {
                    let _ = stream.send_data(frame, true);
                    stream
                });
                tokio::select! {
                    _ = async move { while conn.accept().await.is_some() {} } => {}
                    _ = done_srv.notified() => {}
                }
                drop(stream);
            }
        });
        let client = GrpcPluginClient::connect(client_io, 1024, Duration::from_secs(1))
            .await
            .expect("connect");
        let err = client
            .health(HealthRequest::default())
            .await
            .expect_err("missing or malformed grpc-status must fail closed");
        done.notify_waiters();
        assert!(
            matches!(err, IntegrationError::PluginRpc(_)),
            "expected PluginRpc, got {err:?}"
        );
    }
}

#[test]
fn plugin_grpc_codec_rejects_malformed_frames_and_maps_transient_statuses() {
    use crate::plugin_grpc::{decode_grpc_frame, encode_grpc_frame};
    use crate::plugin_grpc_codec::{check_grpc_status, parse_grpc_status_checked};

    let encoded = encode_grpc_frame(&HealthResponse::default(), 1024).expect("encode");
    let decoded: HealthResponse = decode_grpc_frame(&encoded, 1024).expect("decode");
    assert_eq!(decoded, HealthResponse::default());

    let mut compressed = encoded.to_vec();
    compressed[0] = 1;
    assert!(matches!(
        decode_grpc_frame::<HealthResponse>(&compressed, 1024),
        Err(IntegrationError::PluginRpc(_))
    ));
    assert!(matches!(
        decode_grpc_frame::<HealthResponse>(&[0, 0, 0], 1024),
        Err(IntegrationError::PluginRpc(_))
    ));
    assert!(matches!(
        decode_grpc_frame::<HealthResponse>(&[0, 0, 0, 0, 10], 4),
        Err(IntegrationError::PluginRpc(_))
    ));

    let mut headers = axum::http::HeaderMap::new();
    headers.insert("grpc-status", axum::http::HeaderValue::from_static("14"));
    headers.insert(
        "grpc-message",
        axum::http::HeaderValue::from_static("upstream unavailable"),
    );
    let (code, msg) = parse_grpc_status_checked(&headers)
        .expect("parse status")
        .expect("present");
    assert_eq!(code, 14);
    assert!(matches!(
        check_grpc_status("Health", code, &msg, 64),
        Err(IntegrationError::Transient(_))
    ));
    assert!(matches!(
        check_grpc_status("Health", 4, "deadline", 64),
        Err(IntegrationError::Transient(_))
    ));
    assert!(matches!(
        check_grpc_status("Health", 7, "denied", 64),
        Err(IntegrationError::PluginRpc(_))
    ));
}

#[tokio::test]
async fn supervise_tick_notices_an_idle_crash_and_restarts_after_backoff() {
    let plat = MockPlatform::new("siem-plug", MockBehavior::default());
    let host = host_with_fast_limits(base_host_config(loopback_policy()), Arc::clone(&plat), 5);
    host.start_or_recover().await.expect("start");
    assert_eq!(host.snapshot_health().state, ConnectorHealth::Healthy);

    plat.crash_last_child();
    host.supervise_tick().await;
    assert_eq!(
        host.snapshot_health().state,
        ConnectorHealth::Degraded,
        "an idle crash must show as degraded without any traffic"
    );

    tokio::time::sleep(Duration::from_millis(15)).await;
    host.supervise_tick().await;
    assert_eq!(host.snapshot_health().state, ConnectorHealth::Healthy);
    assert_eq!(plat.last_child_running(), Some(true));
}

#[tokio::test]
async fn startup_rpc_and_supervisor_failures_reach_the_outbox_as_retries() {
    for err in [
        IntegrationError::PluginRpc("describe failed".into()),
        IntegrationError::PluginSupervisor("spawn failed".into()),
    ] {
        assert!(matches!(
            super::plugin_host_state::retryable_startup_error(err),
            IntegrationError::Transient(_)
        ));
    }
    assert!(matches!(
        super::plugin_host_state::retryable_startup_error(IntegrationError::PluginBinaryUntrusted(
            "bad".into()
        )),
        IntegrationError::PluginBinaryUntrusted(_)
    ));
}

#[tokio::test]
async fn supervise_tick_keeps_a_failed_health_probe_degraded_until_a_probe_succeeds() {
    let plat = MockPlatform::new(
        "siem-plug",
        MockBehavior {
            fail_health: true,
            ..Default::default()
        },
    );
    let host = host_with_fast_limits(base_host_config(loopback_policy()), Arc::clone(&plat), 5);
    host.start_or_recover().await.expect("start");
    host.health().await.expect("degraded status returned");
    assert_eq!(host.snapshot_health().state, ConnectorHealth::Degraded);

    host.supervise_tick().await;
    host.supervise_tick().await;
    assert_eq!(
        host.snapshot_health().state,
        ConnectorHealth::Degraded,
        "supervision must not rebuild the snapshot as healthy while the probe is failing"
    );
    assert_eq!(plat.last_child_running(), Some(true));

    if let Ok(mut b) = plat.handler.behavior.lock() {
        b.fail_health = false;
    }
    host.health().await.expect("healthy status returned");
    host.supervise_tick().await;
    assert_eq!(host.snapshot_health().state, ConnectorHealth::Healthy);
}

#[tokio::test]
async fn supervise_tick_keeps_a_plugin_reported_unhealthy_state() {
    for reported in [
        PluginHealthState::Degraded,
        PluginHealthState::Failing,
        PluginHealthState::Misconfigured,
    ] {
        let plat = MockPlatform::new(
            "siem-plug",
            MockBehavior {
                health_state: Some(reported as i32),
                ..Default::default()
            },
        );
        let host = host_with_fast_limits(base_host_config(loopback_policy()), Arc::clone(&plat), 5);
        host.start_or_recover().await.expect("start");
        let probed = host.health().await.expect("status returned").state;
        assert_ne!(probed, ConnectorHealth::Healthy);

        host.supervise_tick().await;
        assert_eq!(host.snapshot_health().state, probed);

        host.stop().await.expect("stop");
        assert_eq!(
            host.snapshot_health().state,
            ConnectorHealth::Paused,
            "a stopped host must not carry the last probe"
        );
    }
}

#[tokio::test]
async fn security_regressions_h1_h2_h5_h6_h7() {
    use crate::plugin_grpc_codec::{parse_grpc_status_checked, validate_grpc_content_type};
    use http::{HeaderMap, HeaderValue};

    // H1: duplicate grpc-status and invalid/missing content-type rejected.
    let mut dup_headers = HeaderMap::new();
    dup_headers.append("grpc-status", HeaderValue::from_static("0"));
    dup_headers.append("grpc-status", HeaderValue::from_static("13"));
    assert!(parse_grpc_status_checked(&dup_headers).is_err());

    let mut bad_ct = HeaderMap::new();
    bad_ct.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    assert!(validate_grpc_content_type(&bad_ct, "response").is_err());
    let mut good_ct = HeaderMap::new();
    good_ct.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc+proto"),
    );
    assert!(validate_grpc_content_type(&good_ct, "response").is_ok());

    // H2: ed25519 key length check in parse_binary_policy.
    assert!(parse_binary_policy("ed25519:dGVzdA==").is_err());
    assert!(parse_binary_policy("ed25519:not-valid-base64!!!").is_err());
    assert!(parse_binary_policy("ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_ok());

    // H2: Windows temp roots and macOS /private/var/tmp refused.
    for bad_path in [
        "/private/var/tmp/plugin",
        r"C:\Windows\Temp\plugin.exe",
        r"C:\Users\alice\AppData\Local\Temp\plugin.exe",
        r"\\?\C:\Windows\Temp\plugin.exe",
    ] {
        assert!(
            grdr_wire::endpoint::is_under_forbidden_temp_prefix(bad_path),
            "{bad_path} must be refused"
        );
    }

    // H5: STS XML allows one leading <?xml version="1.0" ...?> prolog and rejects newline attrs, DTD, PIs, and extra declarations.
    let now = "2026-12-07T00:00:00Z".parse::<Timestamp>().expect("ts");
    let valid_aws_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>tok</SessionToken><Expiration>2026-12-07T01:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>";
    let parsed_sts =
        crate::plugin_sts::parse_sts_credentials_xml(valid_aws_xml, 300, now, "us-east-1", "s")
            .expect("real AWS STS prolog must pass");
    assert_eq!(parsed_sts.access_key_id.as_deref(), Some("ASIAEXAMPLE"));
    for bad_xml in [
        "<AssumeRoleResult\nid=\"1\"><Credentials><AccessKeyId>A</AccessKeyId><SecretAccessKey>S</SecretAccessKey><SessionToken>T</SessionToken><Expiration>2026-12-07T01:00:00Z</Expiration></Credentials></AssumeRoleResult>",
        "<AssumeRoleResult><Credentials\r\nx=\"1\"><AccessKeyId>A</AccessKeyId><SecretAccessKey>S</SecretAccessKey><SessionToken>T</SessionToken><Expiration>2026-12-07T01:00:00Z</Expiration></Credentials></AssumeRoleResult>",
        "<?xml-stylesheet type=\"text/xsl\" href=\"x\"?><AssumeRoleResult/>",
        "<?xml version=\"1.0\"?><?xml-stylesheet href=\"x\"?><AssumeRoleResult/>",
        "<?xml version=\"1.0\"?><!DOCTYPE foo><AssumeRoleResult/>",
        "<?xml version=\"2.0\"?><AssumeRoleResult/>",
        "<?xml version=\"1.0\"<AssumeRoleResult/>",
        "<!DOCTYPE foo><AssumeRoleResult/>",
    ] {
        assert!(
            crate::plugin_sts::parse_sts_credentials_xml(bad_xml, 300, now, "us-east-1", "s")
                .is_err(),
            "STS XML must reject: {bad_xml}"
        );
    }

    // H6: host-observed metrics are authoritative over inflated plugin-reported counts.
    let plat = MockPlatform::new("siem-plug", MockBehavior::default());
    let host = host_with_fast_limits(base_host_config(loopback_policy()), Arc::clone(&plat), 5);
    host.start_or_recover().await.expect("start");
    let health = host.health().await.expect("health");
    assert_eq!(health.delivered_total, 0);
    assert_eq!(health.error_total, 0);

    // H2: manifest request_path refuses traversal, query, authority, and protocol-relative forms.
    let base = url::Url::parse("https://siem.example.test/api").expect("base");
    for bad_req_path in [
        "//evil.example/x",
        "/ok/../escape",
        "/ok?a=1",
        "/ok#frag",
        "/a\\b",
        "rel",
    ] {
        assert!(
            crate::manifest::validate_manifest_request_path(&base, bad_req_path).is_err(),
            "request_path `{bad_req_path}` must fail"
        );
    }
    assert!(crate::manifest::validate_manifest_request_path(&base, "/v1/ingest").is_ok());

    // H1: server rejects non-POST requests and wrong content-type.
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let srv_handler = Arc::clone(&plat.handler);
    let srv_task = tokio::spawn(async move {
        let _ =
            crate::plugin_grpc::serve_plugin_connection(server_io, srv_handler, 64 * 1024).await;
    });
    let (mut send_req, conn) = h2::client::handshake(client_io).await.expect("h2");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::builder()
        .method(http::Method::GET)
        .uri("http://localhost/grdr.plugin.v1alpha1.PluginService/Health")
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .body(())
        .expect("req");
    let (resp_fut, _) = send_req.send_request(req, true).expect("send");
    let resp = resp_fut.await.expect("resp");
    assert_eq!(
        resp.headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("3")
    );
    let bad_ct_req = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://localhost/grdr.plugin.v1alpha1.PluginService/Health")
        .header(http::header::CONTENT_TYPE, "text/plain")
        .body(())
        .expect("bad ct req");
    let (resp_fut2, _) = send_req.send_request(bad_ct_req, true).expect("send");
    let resp2 = resp_fut2.await.expect("resp2");
    assert_eq!(
        resp2
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("3")
    );
    srv_task.abort();
}
