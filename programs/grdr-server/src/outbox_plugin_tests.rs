// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![cfg(test)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{Sha256Hasher, SigningKeypair};
use grdr_egress::{EgressPolicy, OrgEgressSettings};
use grdr_export::codecs::StreamExportEnvelope;
use grdr_export::mapping::MappingSchemaRef;
use grdr_integrations::adapter::{AdapterFuture, AdapterKind, IntegrationAdapter};
use grdr_integrations::manifest::{CaptureCeiling, ConnectorHealth, SecretRef};
use grdr_integrations::plugin_creds::{PluginCredentialKind, PluginRegistration};
use grdr_integrations::plugin_grpc::{GrpcPluginHandler, RpcFuture, serve_plugin_connection};
use grdr_integrations::plugin_host::{
    GrpcPluginConfig, GrpcPluginHost, PinnedPluginBinary, PluginLifecycleState, PluginPlatform,
    PluginProcessHandle, SpawnedPluginProcess, detached_sig_path,
};
use grdr_integrations::{CODE_PLUGIN_BINARY_UNTRUSTED, IntegrationError};
use grdr_model::IntegrationHealthState;
use grdr_ports::OrgId;
use grdr_proto::canonical::common_types::ProtoDuration;
use grdr_proto::canonical::plugin::{
    ActRequest, ActResponse, ConfigureRequest, ConfigureResponse, CredentialRequest,
    CredentialResponse, DeliverRequest, DeliverResponse, DescribeRequest, DescribeResponse,
    HealthRequest, HealthResponse, PluginHealthState, PollRequest, PollResponse,
};
use serde_json::json;
use tower::ServiceExt as _;

use super::OutboxWorker;
use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload};
use super::plugin::{GrpcPluginCredentialSpec, GrpcPluginManager, ManagedPluginEntry};
use super::plugin_creds::{DeclaredPluginEntry, GrpcPluginSpec};
use super::plugin_platform::ServerOsPluginPlatform;
use super::sink_spec::SinkSpec;
use crate::auth::{
    AuthContext, AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig,
};
use crate::routes;
use crate::store::{AppState, StorageBackend};

struct DummyProcessHandle {
    pid: u32,
    running: Arc<AtomicBool>,
}

impl PluginProcessHandle for DummyProcessHandle {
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

struct ServerTestPluginHandler {
    plugin_id: String,
    fail_next_deliver: AtomicBool,
    delivered_keys: Mutex<Vec<String>>,
    delivered_requests: Mutex<Vec<DeliverRequest>>,
}

impl GrpcPluginHandler for ServerTestPluginHandler {
    fn describe<'a>(&'a self, _req: DescribeRequest) -> RpcFuture<'a, DescribeResponse> {
        Box::pin(async move {
            Ok(DescribeResponse {
                plugin_id: self.plugin_id.clone(),
                version: "0.1.0".to_owned(),
                capabilities: vec!["deliver".to_owned(), "health".to_owned()],
                supported_credentials: Vec::new(),
                allowed_egress_hosts: Vec::new(),
            })
        })
    }

    fn configure<'a>(&'a self, _req: ConfigureRequest) -> RpcFuture<'a, ConfigureResponse> {
        Box::pin(async move {
            Ok(ConfigureResponse {
                accepted: true,
                message: "configured".to_owned(),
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
        Box::pin(async move {
            if self.fail_next_deliver.swap(false, Ordering::AcqRel) {
                return Err(IntegrationError::PluginTransport(
                    "simulated plugin process crash during deliver".into(),
                ));
            }
            let count = u32::try_from(req.items.len()).unwrap_or(u32::MAX);
            if let Ok(mut guard) = self.delivered_keys.lock() {
                for item in &req.items {
                    guard.push(item.dedup_key.clone());
                }
            }
            if let Ok(mut reqs) = self.delivered_requests.lock() {
                reqs.push(req);
            }
            Ok(DeliverResponse {
                accepted_count: count,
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
                summary: "acted".to_owned(),
                retryable: false,
            })
        })
    }

    fn health<'a>(&'a self, _req: HealthRequest) -> RpcFuture<'a, HealthResponse> {
        Box::pin(async move {
            let delivered = self
                .delivered_keys
                .lock()
                .map(|g| g.len() as u64)
                .unwrap_or(0);
            Ok(HealthResponse {
                state: PluginHealthState::Healthy as i32,
                detail: "plugin healthy".to_owned(),
                uptime: Some(ProtoDuration {
                    seconds: 1,
                    nanos: 0,
                }),
                delivered_total: delivered,
                error_total: 0,
            })
        })
    }
}

struct DuplexPluginPlatform {
    handler: Arc<ServerTestPluginHandler>,
    running: Mutex<Option<Arc<AtomicBool>>>,
    next_pid: AtomicU32,
    spawn_delay: Duration,
    verify_delay: Duration,
}

impl DuplexPluginPlatform {
    fn new(plugin_id: &str) -> Self {
        Self {
            handler: Arc::new(ServerTestPluginHandler {
                plugin_id: plugin_id.to_owned(),
                fail_next_deliver: AtomicBool::new(false),
                delivered_keys: Mutex::new(Vec::new()),
                delivered_requests: Mutex::new(Vec::new()),
            }),
            running: Mutex::new(None),
            next_pid: AtomicU32::new(4000),
            spawn_delay: Duration::ZERO,
            verify_delay: Duration::ZERO,
        }
    }

    fn with_spawn_delay(mut self, delay: Duration) -> Self {
        self.spawn_delay = delay;
        self
    }

    fn with_verify_delay(mut self, delay: Duration) -> Self {
        self.verify_delay = delay;
        self
    }

    fn is_active_running(&self) -> Option<bool> {
        self.running
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|f| f.load(Ordering::Acquire)))
    }

    fn crash_active(&self) {
        if let Ok(mut guard) = self.running.lock()
            && let Some(flag) = guard.take()
        {
            flag.store(false, Ordering::Release);
        }
    }
}

impl PluginPlatform for DuplexPluginPlatform {
    fn verify_binary(
        &self,
        path: &Path,
        expected_sha256: &str,
        expected_signing_identity: &str,
    ) -> Result<PinnedPluginBinary, IntegrationError> {
        std::thread::sleep(self.verify_delay);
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
        Box::pin(async move {
            tokio::time::sleep(self.spawn_delay).await;
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let handler = Arc::clone(&self.handler);
            let run_flag = Arc::new(AtomicBool::new(true));
            let run_watch = Arc::clone(&run_flag);
            if let Ok(mut guard) = self.running.lock() {
                *guard = Some(Arc::clone(&run_flag));
            }
            tokio::spawn(async move {
                tokio::select! {
                    _ = serve_plugin_connection(server_io, handler, 4 * 1024 * 1024) => {}
                    _ = async {
                        while run_watch.load(Ordering::Acquire) {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    } => {}
                }
            });
            let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
            Ok(SpawnedPluginProcess {
                process: Box::new(DummyProcessHandle {
                    pid,
                    running: run_flag,
                }),
                stream: Box::new(client_io),
            })
        })
    }
}

#[test]
fn server_os_platform_refuses_untrusted_digest_and_signing_identity_with_coded_error() {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-server-plugin-verify-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let bin_path = dir.join("plugin.bin");
    let payload = b"reference-plugin-image-bytes";
    {
        let mut f = grdr_peer_os::fs_open::open_nofollow_file(
            &bin_path,
            grdr_peer_os::fs_open::OpenNofollowAccess::TruncateCreate,
            0o700,
        )
        .expect("open test binary");
        f.write_all(payload).expect("write test binary");
        f.flush().expect("flush");
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle as _;
            grdr_peer_os::win_peer::restrict_windows_file_handle_dacl(f.as_handle())
                .expect("restrict windows file dacl");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(0o700))
                .expect("chmod 700");
        }
        f.sync_all().expect("sync");
    }
    let mut hasher = Sha256Hasher::new();
    hasher.update(payload);
    let actual_hex = hasher.finalize_hex();
    let kp = SigningKeypair::generate().expect("kp");
    let msg = format!("grdr.plugin.binary.v1:{actual_hex}");
    let sig = kp.sign_ed25519_raw(msg.as_bytes());
    std::fs::write(detached_sig_path(&bin_path), STANDARD.encode(sig)).expect("write sig");

    let platform = ServerOsPluginPlatform {
        plugin_id: "test-plugin".to_owned(),
        pgp_keyring_path: None,
        allow_partial_containment: false,
    };
    let good_id = format!("ed25519:{}", kp.public_key_b64());
    let pinned = platform
        .verify_binary(&bin_path, &actual_hex, &good_id)
        .expect("matching digest and ed25519 signature pass");
    assert_eq!(pinned.sha256_hex, actual_hex);

    let bad_digest_err = platform
        .verify_binary(&bin_path, &"00".repeat(32), &good_id)
        .expect_err("bad digest refused");
    assert!(
        bad_digest_err
            .to_string()
            .contains(CODE_PLUGIN_BINARY_UNTRUSTED)
    );
    assert!(bad_digest_err.to_string().contains("SHA-256"));

    let wrong_kp = SigningKeypair::generate().expect("wrong kp");
    let wrong_id = format!("ed25519:{}", wrong_kp.public_key_b64());
    let bad_sig_err = platform
        .verify_binary(&bin_path, &actual_hex, &wrong_id)
        .expect_err("wrong signing identity refused");
    assert!(
        bad_sig_err
            .to_string()
            .contains(CODE_PLUGIN_BINARY_UNTRUSTED)
    );
    assert!(bad_sig_err.to_string().contains("signature"));

    drop(pinned);
    let _ = std::fs::remove_dir_all(&dir);
}

fn test_binary_path(dir: &Path, name: &str) -> String {
    dir.join(name).display().to_string()
}

fn test_ipc_endpoint(dir: &Path, name: &str) -> String {
    if cfg!(windows) {
        format!(r"\\.\pipe\grdr-srv-{name}-{}", std::process::id())
    } else {
        dir.join(format!("{name}.sock")).display().to_string()
    }
}

#[tokio::test]
async fn grpc_plugin_destination_refuses_missing_secret_ref_and_propagates_health_surfaces() {
    let dir = crate::boot_config::private_test_base_dir()
        .join(format!("gpt-e2e-{}", uuid::Uuid::now_v7().simple()));
    crate::boot_config::create_private_scratch_dir(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), true).expect("init state");
    let org_id = OrgId::new(crate::auth::DEFAULT_TENANT).expect("org");
    let auth = AuthContext {
        principal_id: "console-admin".to_owned(),
        tenant_id: crate::auth::DEFAULT_TENANT.to_owned(),
        plane: AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: vec!["owner".to_owned()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    };
    let worker = OutboxWorker::for_app_state(&state).expect("worker");

    let missing_bin = test_binary_path(&dir, "plug-missing");
    let missing_ep = test_ipc_endpoint(&dir, "p1");
    let missing_secret_spec = OutboxDestinationSpec {
        destination_id: "plugin-secret-missing".to_owned(),
        endpoint_url: "unix://plugin-secret-missing".to_owned(),
        host_constraints: Vec::new(),
        sink_kind: SinkSpec::grpc_plugin(GrpcPluginSpec {
            plugin_id: "kafka-sink".to_owned(),
            binary_path: missing_bin,
            binary_sha256: "ab".repeat(32),
            signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            ipc_endpoint: missing_ep,
            pgp_keyring_path: None,
            credential_flow: Some(Box::new(GrpcPluginCredentialSpec::OAuthClientCredentials {
                token_endpoint: "https://idp.example.test/token".to_owned(),
                client_id: "cid".to_owned(),
                client_secret_ref: SecretRef {
                    store: "keystore".to_owned(),
                    key: "missing_plugin_oauth_secret".to_owned(),
                },
                scope: None,
                ttl_secs: Some(300),
            })),
            settings: BTreeMap::new(),
            capture_ceiling: CaptureCeiling::Metadata,
        }),
        paused: false,
        feed: Default::default(),
    };
    let refs = super::secrets::secret_refs(&missing_secret_spec);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].key, "missing_plugin_oauth_secret");
    worker
        .register_destination(&org_id, missing_secret_spec.clone())
        .expect("register missing secret spec");
    assert_eq!(missing_secret_spec.sink_kind.kind, "grpc_plugin");
    // Eagerly listed before any delivery attempt.
    let pre_list = state.list_integrations(org_id.as_str()).await;
    assert!(pre_list.iter().any(|e| e.id == "plugin-secret-missing"));
    let missing_err = super::plugin::dispatch_grpc_plugin(
        &worker.plugin_hosts,
        &org_id,
        &missing_secret_spec,
        &BTreeMap::new(),
        &EgressPolicy::for_org(&OrgEgressSettings::default()).expect("egress"),
        &super::dispatch::OutboxDispatchPayload::ExportEnvelopes {
            envelopes: Vec::new(),
        },
        jiff::Timestamp::now(),
    )
    .await;
    assert!(
        matches!(
            missing_err,
            Err(super::deliver::DispatchError::SecretUnresolved(_))
        ),
        "expected SecretUnresolved, got: {missing_err:?}"
    );

    let ref_bin = test_binary_path(&dir, "plug-ref");
    let ref_ep = test_ipc_endpoint(&dir, "p2");
    let spec = OutboxDestinationSpec {
        destination_id: "ciso-assistant".to_owned(),
        endpoint_url: "unix://ciso-plugin".to_owned(),
        host_constraints: vec!["127.0.0.1".to_owned()],
        sink_kind: SinkSpec::grpc_plugin(GrpcPluginSpec {
            plugin_id: "reference-plugin".to_owned(),
            binary_path: ref_bin.clone(),
            binary_sha256: "cd".repeat(32),
            signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            ipc_endpoint: ref_ep.clone(),
            pgp_keyring_path: None,
            credential_flow: None,
            settings: BTreeMap::from([("mode".to_owned(), "strict".to_owned())]),
            capture_ceiling: CaptureCeiling::Metadata,
        }),
        paused: false,
        feed: Default::default(),
    };
    worker
        .register_destination(&org_id, spec.clone())
        .expect("register ciso-assistant grpc plugin");

    let platform = Arc::new(DuplexPluginPlatform::new("reference-plugin"));
    let host = Arc::new(
        GrpcPluginHost::new(
            GrpcPluginConfig {
                instance_id: "ciso-assistant".to_owned(),
                organisation_id: org_id.as_str().to_owned(),
                registration: PluginRegistration {
                    plugin_id: "reference-plugin".to_owned(),
                    unix_socket_path: ref_ep,
                    binary_sha256: "cd".repeat(32),
                    signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                        .to_owned(),
                    credential_kind: PluginCredentialKind::OAuthAccessToken,
                    allowed_egress_hosts: vec!["127.0.0.1".to_owned()],
                },
                binary_path: PathBuf::from(ref_bin),
                settings: BTreeMap::from([("mode".to_owned(), "strict".to_owned())]),
                capture_ceiling: CaptureCeiling::Metadata,
                root_credential: None,
                credential_ttl_secs: 300,
                egress: EgressPolicy::for_org(&OrgEgressSettings::default()).expect("egress"),
            },
            Arc::clone(&platform) as Arc<dyn PluginPlatform>,
        )
        .expect("build GrpcPluginHost"),
    );
    assert_eq!(host.adapter_kind(), AdapterKind::GrpcPlugin);
    worker
        .plugin_hosts
        .insert_test_host(&org_id, &spec, "reference-plugin", Arc::clone(&host));

    let resp = state
        .push_grc_evidence("ciso-assistant", &auth)
        .await
        .expect("enqueue grc for plugin");
    assert_eq!(resp.outbox_state, "queued");
    let drain_ok = worker.drain_once().await.expect("drain plugin");
    assert_eq!(drain_ok.delivered, 1, "{drain_ok:?}");

    let snap_healthy = worker.snapshot_destination(&org_id, "ciso-assistant");
    assert_eq!(snap_healthy.plugin_health, Some(ConnectorHealth::Healthy));
    let integrations = state.list_integrations(org_id.as_str()).await;
    let listed = integrations
        .iter()
        .find(|e| e.id == "ciso-assistant")
        .expect("plugin entry listed");
    assert_eq!(listed.state, IntegrationHealthState::Connected);

    platform.crash_active();
    platform
        .handler
        .fail_next_deliver
        .store(true, Ordering::Release);
    let _ = host.health().await;
    let degraded_snap = worker.snapshot_destination(&org_id, "ciso-assistant");
    assert_eq!(
        degraded_snap.plugin_health,
        Some(ConnectorHealth::Degraded),
        "crashed plugin must expose Degraded destination health"
    );
    assert!(
        matches!(
            host.lifecycle_state().await,
            PluginLifecycleState::DegradedRestarting { .. }
        ),
        "expected DegradedRestarting after crash"
    );

    let degraded_ws = state.get_compliance_workspace(org_id.as_str()).await;
    let degraded_conn = degraded_ws
        .connectors
        .iter()
        .find(|c| c.id == "ciso-assistant")
        .expect("connector present");
    assert_eq!(degraded_conn.circuit_state, "degraded");

    let degraded_list = state.list_integrations(org_id.as_str()).await;
    let degraded_entry = degraded_list
        .iter()
        .find(|e| e.id == "ciso-assistant")
        .expect("listed while degraded");
    assert_eq!(degraded_entry.state, IntegrationHealthState::Degraded);

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut recovered = false;
    while Instant::now() < deadline {
        let checked = state
            .check_integration_readiness(
                org_id.as_str(),
                "ciso-assistant",
                "acc_test_administrator",
            )
            .await
            .expect("readiness probe");
        if checked.state == IntegrationHealthState::Connected {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        recovered,
        "plugin must recover to Connected via readiness probe"
    );

    let healthy_ws = state.get_compliance_workspace(org_id.as_str()).await;
    let healthy_conn = healthy_ws
        .connectors
        .iter()
        .find(|c| c.id == "ciso-assistant")
        .expect("connector present");
    assert_eq!(healthy_conn.circuit_state, "closed");
    host.stop().await.expect("stop plugin host");
    drop(worker);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn plugin_declaration_validation_endpoint_isolation_clamping_rotation_and_realm_denial() {
    let dir = crate::boot_config::private_test_base_dir()
        .join(format!("gpt-sec-{}", uuid::Uuid::now_v7().simple()));
    crate::boot_config::create_private_scratch_dir(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), true).expect("init state");
    let org_a = OrgId::new("org_alpha").expect("org_a");
    let org_b = OrgId::new("org_beta").expect("org_b");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");

    let valid_bin = test_binary_path(&dir, "pbin");
    let ep_a = test_ipc_endpoint(&dir, "shared");
    let make_spec = |dest_id: &str, ep: &str, ceiling: CaptureCeiling| OutboxDestinationSpec {
        destination_id: dest_id.to_owned(),
        endpoint_url: format!("unix://{dest_id}"),
        host_constraints: vec!["127.0.0.1".to_owned()],
        sink_kind: SinkSpec::grpc_plugin(GrpcPluginSpec {
            plugin_id: "siem-sync".to_owned(),
            binary_path: valid_bin.clone(),
            binary_sha256: "ab".repeat(32),
            signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            ipc_endpoint: ep.to_owned(),
            pgp_keyring_path: None,
            credential_flow: None,
            settings: BTreeMap::new(),
            capture_ceiling: ceiling,
        }),
        paused: false,
        feed: Default::default(),
    };

    // 1. Field validation rejects invalid sha256, relative path, invalid endpoint, http flow.
    for mut bad in [
        make_spec("bad-sha", &ep_a, CaptureCeiling::Metadata),
        make_spec("bad-bin", &ep_a, CaptureCeiling::Metadata),
        make_spec("bad-ep", &ep_a, CaptureCeiling::Metadata),
        make_spec("bad-url", &ep_a, CaptureCeiling::Metadata),
    ] {
        match bad.destination_id.as_str() {
            "bad-sha" => {
                if let Some(plugin) = &mut bad.sink_kind.settings.plugin {
                    plugin.binary_sha256 = "not-hex".to_owned();
                }
            }
            "bad-bin" => {
                if let Some(plugin) = &mut bad.sink_kind.settings.plugin {
                    plugin.binary_path = "relative/plugin".to_owned();
                }
            }
            "bad-ep" => {
                if let Some(plugin) = &mut bad.sink_kind.settings.plugin {
                    plugin.ipc_endpoint = if cfg!(windows) {
                        r"C:\wrong\pipe".to_owned()
                    } else {
                        "/tmp/bad.sock".to_owned()
                    };
                }
            }
            "bad-url" => {
                if let Some(plugin) = &mut bad.sink_kind.settings.plugin {
                    plugin.credential_flow =
                        Some(Box::new(GrpcPluginCredentialSpec::OAuthClientCredentials {
                            token_endpoint: "http://remote.example.com/token".to_owned(),
                            client_id: "cid".to_owned(),
                            client_secret_ref: SecretRef {
                                store: "keystore".to_owned(),
                                key: "k".to_owned(),
                            },
                            scope: None,
                            ttl_secs: Some(60),
                        }));
                }
            }
            _ => {}
        }
        assert!(
            worker.register_destination(&org_a, bad.clone()).is_err(),
            "expected validation failure for {}",
            bad.destination_id
        );
    }

    // parse_declared_outbox also rejects cross-org ipc_endpoint collision.
    let declared_colliding = json!({
        "destinations": [
            {
                "organisation_id": "org_alpha",
                "destination_id": "d1",
                "endpoint_url": "unix://d1",
                "host_constraints": [],
                "sink_kind": {
                    "kind": "grpc_plugin",
                    "plugin": {
                        "plugin_id": "p",
                        "binary_path": valid_bin,
                        "binary_sha256": "ab".repeat(32),
                        "signing_identity": "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        "ipc_endpoint": ep_a,
                        "capture_ceiling": "metadata"
                    }
                },
                "paused": false
            },
            {
                "organisation_id": "org_beta",
                "destination_id": "d2",
                "endpoint_url": "unix://d2",
                "host_constraints": [],
                "sink_kind": {
                    "kind": "grpc_plugin",
                    "plugin": {
                        "plugin_id": "p",
                        "binary_path": valid_bin,
                        "binary_sha256": "cd".repeat(32),
                        "signing_identity": "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        "ipc_endpoint": ep_a,
                        "capture_ceiling": "metadata"
                    }
                },
                "paused": false
            }
        ]
    });
    assert!(
        super::bootstrap::parse_declared_outbox(&declared_colliding.to_string()).is_err(),
        "parse_declared_outbox must refuse cross-org ipc_endpoint reuse"
    );

    // Register valid destination for org_a; org_b reusing ep_a must be refused.
    let spec_a = make_spec("dest-a", &ep_a, CaptureCeiling::Metadata);
    worker
        .register_destination(&org_a, spec_a.clone())
        .expect("register org_a");
    let dup_err = worker
        .register_destination(&org_b, make_spec("dest-b", &ep_a, CaptureCeiling::Metadata))
        .expect_err("org_b must not hijack org_a ipc_endpoint");
    assert_eq!(dup_err.code, grdr_model::error::CODE_INVALID_INPUT);

    // 2. Host-side capture_ceiling clamping & ExportRecord construction.
    let plat_meta = Arc::new(DuplexPluginPlatform::new("siem-sync"));
    let host_meta = Arc::new(
        GrpcPluginHost::new(
            GrpcPluginConfig {
                instance_id: "dest-a".to_owned(),
                organisation_id: org_a.as_str().to_owned(),
                registration: PluginRegistration {
                    plugin_id: "siem-sync".to_owned(),
                    unix_socket_path: ep_a.clone(),
                    binary_sha256: "ab".repeat(32),
                    signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                        .to_owned(),
                    credential_kind: PluginCredentialKind::OAuthAccessToken,
                    allowed_egress_hosts: vec!["127.0.0.1".to_owned()],
                },
                binary_path: PathBuf::from(&valid_bin),
                settings: BTreeMap::new(),
                capture_ceiling: CaptureCeiling::Metadata,
                root_credential: None,
                credential_ttl_secs: 120,
                egress: EgressPolicy::for_org(&OrgEgressSettings::default()).expect("egress"),
            },
            Arc::clone(&plat_meta) as Arc<dyn PluginPlatform>,
        )
        .expect("host"),
    );
    worker
        .plugin_hosts
        .insert_test_host(&org_a, &spec_a, "siem-sync", Arc::clone(&host_meta));
    let secret_payload = StreamExportEnvelope {
        grdr_export: "1".to_owned(),
        stream: "finding".to_owned(),
        record_id: "rec-meta-1".to_owned(),
        revision: 1,
        dedup_key: "dd-meta-1".to_owned(),
        emitted_at: jiff::Timestamp::now().to_string(),
        organisation: org_a.as_str().to_owned(),
        replay: false,
        schema: MappingSchemaRef {
            dialect: "native".to_owned(),
            version: "1.0".to_owned(),
            mapping_rev: "1".to_owned(),
        },
        record: json!({
            "verdict": "deny",
            "prompt": "TOP-SECRET-PROMPT-SHOULD-BE-REDACTED",
            "arguments": "--token=supersecret123",
            "severity": "high"
        }),
    };
    super::plugin::dispatch_grpc_plugin(
        &worker.plugin_hosts,
        &org_a,
        &spec_a,
        &BTreeMap::new(),
        &EgressPolicy::for_org(&OrgEgressSettings::default()).expect("egress"),
        &OutboxDispatchPayload::ExportEnvelopes {
            envelopes: vec![secret_payload],
        },
        jiff::Timestamp::now(),
    )
    .await
    .expect("clamped dispatch");
    let captured = plat_meta
        .handler
        .delivered_requests
        .lock()
        .expect("lock")
        .pop()
        .expect("delivered request");
    let delivered_json = String::from_utf8(captured.items[0].payload_json.clone()).expect("utf8");
    assert!(
        !delivered_json.contains("TOP-SECRET-PROMPT-SHOULD-BE-REDACTED"),
        "metadata ceiling leaked prompt body: {delivered_json}"
    );
    assert!(
        !delivered_json.contains("--token=supersecret123"),
        "metadata ceiling leaked arguments: {delivered_json}"
    );
    assert!(
        captured.items[0].export_record.is_some(),
        "ExportRecord must be populated for StreamExportEnvelope"
    );

    // 3. Healthy plugin must NOT wipe delivery last_error.
    worker.lock_engine().expect("lock").record_last_error(
        &org_a,
        "dest-a",
        "prior transient delivery failure".to_owned(),
    );
    let snap = worker.snapshot_destination(&org_a, "dest-a");
    assert_eq!(snap.plugin_health, Some(ConnectorHealth::Healthy));
    assert_eq!(
        snap.last_error.as_deref(),
        Some("prior transient delivery failure"),
        "healthy plugin snapshot must not erase delivery last_error"
    );

    // 4. Cache invalidation & child stop on secret / egress rotation and eviction.
    let ep_rot = test_ipc_endpoint(&dir, "rot");
    let mut spec_rot = make_spec("dest-rot", &ep_rot, CaptureCeiling::Metadata);
    if let Some(plugin) = &mut spec_rot.sink_kind.settings.plugin {
        plugin.credential_flow = Some(Box::new(GrpcPluginCredentialSpec::OAuthClientCredentials {
            token_endpoint: "https://127.0.0.1:8443/token".to_owned(),
            client_id: "cid".to_owned(),
            client_secret_ref: SecretRef {
                store: "keystore".to_owned(),
                key: "rot_key".to_owned(),
            },
            scope: None,
            ttl_secs: Some(120),
        }));
    }
    let refs = super::secrets::secret_refs(&spec_rot);
    let eg1 = EgressPolicy::for_org(&OrgEgressSettings::default()).expect("eg1");
    let d1 = super::plugin_payload::build_host_cache_digest(
        &spec_rot,
        &refs,
        &BTreeMap::from([("rot_key".to_owned(), "v1".to_owned())]),
        &eg1,
    );
    let d2 = super::plugin_payload::build_host_cache_digest(
        &spec_rot,
        &refs,
        &BTreeMap::from([("rot_key".to_owned(), "v2".to_owned())]),
        &eg1,
    );
    let eg2 = EgressPolicy::for_org(&OrgEgressSettings::default())
        .expect("eg2")
        .with_host_constraints(vec!["other.example.com".to_owned()]);
    let d3 = super::plugin_payload::build_host_cache_digest(
        &spec_rot,
        &refs,
        &BTreeMap::from([("rot_key".to_owned(), "v1".to_owned())]),
        &eg2,
    );
    assert_ne!(d1, d2, "secret rotation must change cache digest");
    assert_ne!(d1, d3, "egress rotation must change cache digest");

    // Syncing destination away from GrpcPlugin stops evicted host immediately.
    let ep_ev = test_ipc_endpoint(&dir, "evict");
    let spec_ev = make_spec("dest-evict", &ep_ev, CaptureCeiling::Metadata);
    worker
        .register_destination(&org_a, spec_ev.clone())
        .expect("reg evict");
    let plat_ev = Arc::new(DuplexPluginPlatform::new("siem-sync"));
    let host_ev = Arc::new(
        GrpcPluginHost::new(
            GrpcPluginConfig {
                instance_id: "dest-evict".to_owned(),
                organisation_id: org_a.as_str().to_owned(),
                registration: PluginRegistration {
                    plugin_id: "siem-sync".to_owned(),
                    unix_socket_path: ep_ev,
                    binary_sha256: "ab".repeat(32),
                    signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                        .to_owned(),
                    credential_kind: PluginCredentialKind::OAuthAccessToken,
                    allowed_egress_hosts: vec!["127.0.0.1".to_owned()],
                },
                binary_path: PathBuf::from(&valid_bin),
                settings: BTreeMap::new(),
                capture_ceiling: CaptureCeiling::Metadata,
                root_credential: None,
                credential_ttl_secs: 120,
                egress: EgressPolicy::for_org(&OrgEgressSettings::default()).expect("egress"),
            },
            Arc::clone(&plat_ev) as Arc<dyn PluginPlatform>,
        )
        .expect("host ev"),
    );
    worker
        .plugin_hosts
        .insert_test_host(&org_a, &spec_ev, "siem-sync", Arc::clone(&host_ev));
    host_ev.start_or_recover().await.expect("start host_ev");
    assert_eq!(plat_ev.is_active_running(), Some(true));
    worker.plugin_hosts.sync_destination(
        &org_a,
        &OutboxDestinationSpec {
            sink_kind: SinkSpec::otlp_http_json(),
            ..make_spec(
                "dest-evict",
                "https://example.test",
                CaptureCeiling::Metadata,
            )
        },
    );
    assert_eq!(
        plat_ev.is_active_running(),
        Some(false),
        "evicting host via sync_destination must kill active child"
    );

    // 5. Multi-org visibility + AuthPlane::Operator rejection on integration RPCs.
    let org_a_list = state.list_integrations(org_a.as_str()).await;
    assert!(org_a_list.iter().any(|e| e.id == "dest-a"));
    let org_b_list = state.list_integrations(org_b.as_str()).await;
    assert!(!org_b_list.iter().any(|e| e.id == "dest-a"));

    let security = ServerSecurityConfig {
        operator_token: Some("opr-tok".to_owned().into()),
        principal_tokens: BTreeMap::from([
            (
                "opr-principal-tok".to_owned(),
                PrincipalIdentity {
                    principal_id: "opr_admin".to_owned(),
                    tenant_id: org_a.as_str().to_owned(),
                    plane: AuthPlane::Operator,
                    kind: crate::auth::PrincipalKind::ServiceAccount,
                    roles: vec!["platform-operator".to_owned()],
                    assurance: ConfirmAssertion::ConfirmedIntent,
                },
            ),
            (
                "con-b-tok".to_owned(),
                PrincipalIdentity {
                    principal_id: "acc_b".to_owned(),
                    tenant_id: org_b.as_str().to_owned(),
                    plane: AuthPlane::Console,
                    kind: crate::auth::PrincipalKind::Person,
                    roles: vec!["owner".to_owned()],
                    assurance: ConfirmAssertion::ConfirmedIntent,
                },
            ),
        ]),
        ..ServerSecurityConfig::default()
    };
    let router = routes::build_router_with_security(state.clone(), None, security);
    for path in [
        "/grdr.api.inventory.v1alpha1.InventoryService/ListIntegrations",
        "/grdr.api.inventory.v1alpha1.InventoryService/CheckIntegrationReadiness",
    ] {
        let resp_token = router
            .clone()
            .oneshot(
                Request::post(path)
                    .header(header::AUTHORIZATION, "Bearer opr-tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"id":"dest-a"}"#))
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(
            resp_token.status(),
            StatusCode::UNAUTHORIZED,
            "Operator token must be refused on Console origin for {path}"
        );
        let resp_principal = router
            .clone()
            .oneshot(
                Request::post(path)
                    .header(header::AUTHORIZATION, "Bearer opr-principal-tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"id":"dest-a"}"#))
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert!(
            matches!(
                resp_principal.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ),
            "Operator plane principal must be rejected on {path}, got {}",
            resp_principal.status()
        );
    }
    let opr_ctx = AuthContext {
        principal_id: "opr_admin".to_owned(),
        tenant_id: org_a.as_str().to_owned(),
        plane: AuthPlane::Operator,
        kind: crate::auth::PrincipalKind::ServiceAccount,
        roles: vec!["platform-operator".to_owned()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    };
    let opr_push_err = state
        .push_grc_evidence("dest-a", &opr_ctx)
        .await
        .expect_err("Operator plane must be refused on plugin evidence export");
    assert_eq!(opr_push_err.code, grdr_model::error::CODE_POLICY_DENIED);

    let cross_org_resp = router
        .oneshot(
            Request::post(
                "/grdr.api.inventory.v1alpha1.InventoryService/CheckIntegrationReadiness",
            )
            .header(header::AUTHORIZATION, "Bearer con-b-tok")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"id":"dest-a"}"#))
            .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(cross_org_resp.status(), StatusCode::NOT_FOUND);

    let _ = host_meta.stop().await;
    drop(worker);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pgp_keyring_path_validation_and_platform_attested_binary_check() {
    let dir = crate::boot_config::private_test_base_dir()
        .join(format!("grdr-srv-pgp-{}", uuid::Uuid::now_v7().simple()));
    crate::boot_config::create_private_scratch_dir(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.join("state")), true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_pgp").expect("org");

    let bin_path = test_binary_path(&dir, "plug");
    let ep = test_ipc_endpoint(&dir, "pgp");
    let make_pgp_spec = |id: &str, kr: Option<&str>| OutboxDestinationSpec {
        destination_id: id.to_owned(),
        endpoint_url: "unix://pgp".to_owned(),
        host_constraints: vec!["127.0.0.1".to_owned()],
        sink_kind: SinkSpec::grpc_plugin(GrpcPluginSpec {
            plugin_id: "siem".to_owned(),
            binary_path: bin_path.clone(),
            binary_sha256: "ab".repeat(32),
            signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            ipc_endpoint: ep.clone(),
            pgp_keyring_path: kr.map(str::to_owned),
            credential_flow: None,
            settings: BTreeMap::new(),
            capture_ceiling: CaptureCeiling::Metadata,
        }),
        paused: false,
        feed: Default::default(),
    };

    assert!(
        worker
            .register_destination(&org, make_pgp_spec("rel", Some("relative/keyring.pgp")))
            .is_err(),
        "relative pgp_keyring_path must be rejected"
    );
    let dotdot_kr = dir.join("..").join("keyring.pgp").display().to_string();
    assert!(
        worker
            .register_destination(&org, make_pgp_spec("dotdot", Some(&dotdot_kr)))
            .is_err(),
        "parent-dir pgp_keyring_path must be rejected"
    );
    let clean_kr = dir.join("keyring.pgp").display().to_string();
    worker
        .register_destination(&org, make_pgp_spec("ok", Some(&clean_kr)))
        .expect("clean absolute pgp_keyring_path allowed");

    #[cfg(windows)]
    {
        let candidates = [
            r"C:\Program Files\Git\cmd\git.exe",
            r"C:\Program Files\nodejs\node.exe",
        ];
        if let Some(src) = candidates.iter().map(Path::new).find(|p| p.is_file()) {
            use std::os::windows::io::AsHandle as _;
            let dst = dir.join("signed-plugin.exe");
            let bytes = std::fs::read(src).expect("read signed exe");
            {
                let mut f = grdr_peer_os::fs_open::open_nofollow_file(
                    &dst,
                    grdr_peer_os::fs_open::OpenNofollowAccess::TruncateCreate,
                    0o700,
                )
                .expect("create signed plugin copy");
                f.write_all(&bytes).expect("write");
                f.flush().expect("flush");
                grdr_peer_os::win_peer::restrict_windows_file_handle_dacl(f.as_handle())
                    .expect("dacl");
                f.sync_all().expect("sync");
            }
            let mut h = Sha256Hasher::new();
            h.update(&bytes);
            let actual_hex = h.finalize_hex();
            let ps = grdr_peer_os::trusted_windows_powershell().expect("trusted powershell");
            let escaped = dst.display().to_string().replace('\'', "''");
            let ps_out = std::process::Command::new(ps)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!(
                        "[Convert]::ToBase64String((Get-AuthenticodeSignature -LiteralPath '{escaped}').SignerCertificate.RawData)"
                    ),
                ])
                .output()
                .expect("query Authenticode cert DER");
            assert!(
                ps_out.status.success(),
                "failed reading Authenticode cert DER: {}",
                String::from_utf8_lossy(&ps_out.stderr)
            );
            let cert_der = STANDARD
                .decode(String::from_utf8_lossy(&ps_out.stdout).trim())
                .expect("decode cert DER");
            let mut cert_hasher = Sha256Hasher::new();
            cert_hasher.update(&cert_der);
            let thumb = cert_hasher.finalize_hex();
            let signing_identity = format!("authenticode:sha256:{thumb}");
            let platform = ServerOsPluginPlatform {
                plugin_id: "siem".to_owned(),
                pgp_keyring_path: None,
                allow_partial_containment: false,
            };
            let pinned = platform
                .verify_binary(&dst, &actual_hex, &signing_identity)
                .expect("PlatformAttested with real Authenticode thumbprint passes");
            assert_eq!(pinned.sha256_hex, actual_hex);
            let wrong_pin = format!("authenticode:sha256:{}", "00".repeat(32));
            let wrong_err = platform
                .verify_binary(&dst, &actual_hex, &wrong_pin)
                .expect_err("wrong Authenticode thumbprint pin must be rejected");
            assert!(wrong_err.to_string().contains(CODE_PLUGIN_BINARY_UNTRUSTED));
            let path_identity = dst.display().to_string();
            let err = platform
                .verify_binary(&dst, &actual_hex, &path_identity)
                .expect_err("path as signing_identity must be rejected");
            assert!(err.to_string().contains(CODE_PLUGIN_BINARY_UNTRUSTED));
        }
    }

    let _ = super::plugin_sandbox::plan_plugin_linux_landlock(&dir.join("plug"), &ep)
        .expect("landlock planner succeeds cleanly");
    drop(worker);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_server_plugin_sandbox_allows_unix_socket_bind_in_ipc_dir() {
    use grdr_sandbox_engine::linux_landlock::LANDLOCK_ACCESS_FS_MAKE_SOCK;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::net::UnixListener;

    if let Some(bind_sock) = std::env::var_os("GRDR_TEST_PLUGIN_BIND_SOCK") {
        let _listener = UnixListener::bind(&bind_sock)
            .expect("contained child must bind AF_UNIX inside ipc_dir");
        if let Some(outside_sock) = std::env::var_os("GRDR_TEST_PLUGIN_OUTSIDE_SOCK") {
            let err = UnixListener::bind(&outside_sock)
                .expect_err("contained child must not bind AF_UNIX outside ipc_dir");
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }
        return;
    }

    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-srv-ll-sock-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let ipc_dir = dir.join("ipc");
    crate::boot_config::create_private_scratch_dir(&ipc_dir);
    let sock_path = ipc_dir.join("plugin.sock");
    let outside_sock = dir.join("outside.sock");
    let current_exe = std::env::current_exe().expect("current_exe");

    let (abi, entries) = super::plugin_sandbox::plan_plugin_linux_landlock(
        &current_exe,
        &sock_path.display().to_string(),
    )
    .expect("plan plugin landlock");
    if abi.is_some() {
        let ipc_bytes = ipc_dir.as_os_str().as_bytes();
        let ipc_entry = entries
            .iter()
            .find(|e| e.c_path.as_bytes() == ipc_bytes)
            .expect("ipc_dir Landlock entry present");
        assert_ne!(
            ipc_entry.access & LANDLOCK_ACCESS_FS_MAKE_SOCK,
            0,
            "ipc_dir Landlock entry must include LANDLOCK_ACCESS_FS_MAKE_SOCK"
        );
    }

    let mod_rel = module_path!()
        .strip_prefix("grdr_server::")
        .expect("grdr_server module path");
    let exact_name =
        format!("{mod_rel}::linux_server_plugin_sandbox_allows_unix_socket_bind_in_ipc_dir");
    let mut cmd = std::process::Command::new(&current_exe);
    cmd.args(["--exact", &exact_name, "--test-threads=1", "--nocapture"])
        .env("GRDR_TEST_PLUGIN_BIND_SOCK", &sock_path);
    if abi.is_some() {
        cmd.env("GRDR_TEST_PLUGIN_OUTSIDE_SOCK", &outside_sock);
    }
    super::plugin_sandbox::install_linux_sandbox_pre_exec(
        &mut cmd,
        &current_exe,
        &sock_path.display().to_string(),
        abi.is_none(),
    )
    .expect("install linux sandbox pre_exec");
    let out = cmd.output().expect("spawn sandboxed child");
    assert!(
        out.status.success(),
        "contained child failed AF_UNIX bind check: status={} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawned_child_guard_kills_child_process_immediately_on_drop() {
    let mut cmd = if cfg!(windows) {
        let mut c = std::process::Command::new("ping");
        c.args(["-n", "30", "127.0.0.1"]);
        c
    } else {
        let mut c = std::process::Command::new("sleep");
        c.arg("30");
        c
    };
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let child = cmd.spawn().expect("spawn test child");
    let pid = child.id();
    let mut guard = super::plugin_platform::SpawnedChildGuard::new(child);
    assert!(
        guard
            .child_mut()
            .expect("child")
            .try_wait()
            .expect("try_wait")
            .is_none(),
        "child should be running prior to drop"
    );
    drop(guard);

    #[cfg(unix)]
    assert!(
        !grdr_peer_os::unix_parent_death::is_unix_process_alive(pid)
            .expect("probe unix child exit"),
        "SpawnedChildGuard drop must kill unix child PID {pid}"
    );
    #[cfg(windows)]
    {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()
            .expect("tasklist");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains(&format!("\"{pid}\"")),
            "SpawnedChildGuard drop must kill windows child PID {pid}: {stdout}"
        );
    }
}

#[tokio::test]
async fn disjoint_egress_and_secret_removal_evicts_cached_host_and_reports_degraded_readiness() {
    let err = super::engine::egress_policy_for_hosts(
        &OrgEgressSettings::default(),
        &["siem-a.example.test".to_owned()],
    )
    .expect("first constraint")
    .try_narrow_host_constraints(&["siem-b.example.test".to_owned()])
    .expect_err("disjoint host constraint narrowing must fail closed");
    assert!(err.to_string().contains("intersect"));

    let dir = crate::boot_config::private_test_base_dir()
        .join(format!("grdr-srv-evict-{}", uuid::Uuid::now_v7().simple()));
    crate::boot_config::create_private_scratch_dir(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.join("state")), true).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = OrgId::new("org_cache_evict").expect("org");
    let bin = test_binary_path(&dir, "evict-plug");
    let ep = test_ipc_endpoint(&dir, "evict-cache");
    let spec = OutboxDestinationSpec {
        destination_id: "rot-plug".to_owned(),
        endpoint_url: "unix://rot-plug".to_owned(),
        host_constraints: vec!["idp.example.test".to_owned()],
        sink_kind: SinkSpec::grpc_plugin(GrpcPluginSpec {
            plugin_id: "rot-siem".to_owned(),
            binary_path: bin,
            binary_sha256: "ef".repeat(32),
            signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            ipc_endpoint: ep,
            pgp_keyring_path: None,
            credential_flow: Some(Box::new(GrpcPluginCredentialSpec::OAuthClientCredentials {
                token_endpoint: "https://idp.example.test/token".to_owned(),
                client_id: "cid".to_owned(),
                client_secret_ref: SecretRef {
                    store: "keystore".to_owned(),
                    key: "rot_secret".to_owned(),
                },
                scope: None,
                ttl_secs: Some(300),
            })),
            settings: BTreeMap::new(),
            capture_ceiling: CaptureCeiling::Metadata,
        }),
        paused: false,
        feed: Default::default(),
    };
    worker
        .register_destination(&org, spec.clone())
        .expect("register destination");
    let egress = worker
        .lock_engine()
        .expect("engine")
        .egress_policy(&org, &spec)
        .expect("egress");
    let _cached = worker
        .plugin_hosts
        .get_or_build_host_async(
            &org,
            &spec,
            &BTreeMap::from([("rot_secret".to_owned(), "v1".to_owned())]),
            &egress,
        )
        .await
        .expect("build cached host with v1 secret");
    let before = worker.plugin_hosts.integration_snapshots_for_org(&org);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].2.detail, "plugin host stopped");

    let blocked = egress
        .clone()
        .with_host_constraints(vec!["disjoint.example.test".to_owned()]);
    assert!(blocked.host_constraints_blocked());
    let blocked_err = worker
        .plugin_hosts
        .get_or_build_host_async(
            &org,
            &spec,
            &BTreeMap::from([("rot_secret".to_owned(), "v1".to_owned())]),
            &blocked,
        )
        .await
        .err()
        .expect("blocked egress policy must fail closed");
    assert!(matches!(
        blocked_err,
        super::deliver::DispatchError::Permanent(_)
    ));

    let _cached_again = worker
        .plugin_hosts
        .get_or_build_host_async(
            &org,
            &spec,
            &BTreeMap::from([("rot_secret".to_owned(), "v1".to_owned())]),
            &egress,
        )
        .await
        .expect("rebuild cached host");

    // Probe when `rot_secret` is absent must evict stale entry and surface Degraded readiness.
    let snap = worker.probe_destination_health(&org, "rot-plug").await;
    assert_eq!(snap.plugin_health, Some(ConnectorHealth::Degraded));
    assert!(
        snap.last_error
            .as_deref()
            .is_some_and(|m| m.contains("rot_secret")),
        "expected missing secret error in snapshot: {:?}",
        snap.last_error
    );
    let after = worker.plugin_hosts.integration_snapshots_for_org(&org);
    assert_eq!(after[0].2.state, ConnectorHealth::Degraded);
    assert!(after[0].2.detail.contains("rot_secret"));

    let entry = state
        .check_integration_readiness(org.as_str(), "rot-plug", "acc_test_administrator")
        .await
        .expect("readiness check");
    assert_eq!(entry.state, IntegrationHealthState::Degraded);
    assert!(entry.detail.contains("rot_secret"));

    drop(worker);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn plugin_spec_validation_enforces_ttl_bounds_temp_paths_and_entra_dot_segments() {
    use super::dispatch::OutboxDestinationSpec;

    let base_spec = |bin_path: &str,
                     keyring: Option<&str>,
                     flow: Option<GrpcPluginCredentialSpec>| {
        OutboxDestinationSpec {
            destination_id: "plug-validate".to_owned(),
            endpoint_url: "unix://plug-validate".to_owned(),
            host_constraints: vec!["idp.example.test".to_owned()],
            sink_kind: SinkSpec::grpc_plugin(GrpcPluginSpec {
                plugin_id: "siem".to_owned(),
                binary_path: bin_path.to_owned(),
                binary_sha256: "aa".repeat(32),
                signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
                ipc_endpoint: if cfg!(windows) {
                    r"\\.\pipe\grdr-plug-validate-test".to_owned()
                } else {
                    "/opt/grdr/plug-validate.sock".to_owned()
                },
                pgp_keyring_path: keyring.map(str::to_owned),
                credential_flow: flow.map(Box::new),
                settings: BTreeMap::new(),
                capture_ceiling: CaptureCeiling::Metadata,
            }),
            paused: false,
            feed: Default::default(),
        }
    };

    let good_bin = if cfg!(windows) {
        r"C:\opt\grdr\plug.exe"
    } else {
        "/opt/grdr/plug"
    };
    let good_oauth = |ttl: i64| GrpcPluginCredentialSpec::OAuthClientCredentials {
        token_endpoint: "https://idp.example.test/token".to_owned(),
        client_id: "cid".to_owned(),
        client_secret_ref: SecretRef {
            store: "keystore".to_owned(),
            key: "k1".to_owned(),
        },
        scope: None,
        ttl_secs: Some(ttl),
    };

    for bad_ttl in [-5, 0, 59, 901] {
        let spec = base_spec(good_bin, None, Some(good_oauth(bad_ttl)));
        assert!(
            super::plugin_validate::validate_grpc_plugin_spec(&spec).is_err(),
            "ttl_secs={bad_ttl} outside limits must be rejected"
        );
    }
    for ok_ttl in [60, 900] {
        let spec = base_spec(good_bin, None, Some(good_oauth(ok_ttl)));
        assert!(
            super::plugin_validate::validate_grpc_plugin_spec(&spec).is_ok(),
            "ttl_secs={ok_ttl} at limit boundary must pass"
        );
    }

    for bad_tenant in [".", "..", ".contoso", "contoso.", "a..b"] {
        let flow = GrpcPluginCredentialSpec::EntraClientCredentials {
            tenant_id: bad_tenant.to_owned(),
            token_endpoint_override: None,
            client_id: "cid".to_owned(),
            client_secret_ref: SecretRef {
                store: "keystore".to_owned(),
                key: "k1".to_owned(),
            },
            scope: "https://graph.microsoft.com/.default".to_owned(),
            ttl_secs: Some(120),
        };
        assert!(
            super::plugin_validate::validate_grpc_plugin_spec(&base_spec(
                good_bin,
                None,
                Some(flow)
            ))
            .is_err(),
            "Entra tenant_id `{bad_tenant}` must be rejected"
        );
    }
    let good_entra = GrpcPluginCredentialSpec::EntraClientCredentials {
        tenant_id: "contoso.onmicrosoft.com".to_owned(),
        token_endpoint_override: None,
        client_id: "cid".to_owned(),
        client_secret_ref: SecretRef {
            store: "keystore".to_owned(),
            key: "k1".to_owned(),
        },
        scope: "https://graph.microsoft.com/.default".to_owned(),
        ttl_secs: Some(120),
    };
    assert!(
        super::plugin_validate::validate_grpc_plugin_spec(&base_spec(
            good_bin,
            None,
            Some(good_entra)
        ))
        .is_ok()
    );

    for bad_prefix in [
        "/tmp/plug",
        "//tmp/plug",
        "///tmp///plug",
        "/TMP/plug",
        "/var/tmp/plug",
        "/Var//Tmp/plug",
        "/private/tmp/plug",
        "/Private/Tmp/plug",
        "/dev/shm/plug",
        "/DEV/SHM/plug",
    ] {
        assert!(
            super::plugin_validate::validate_grpc_plugin_spec(&base_spec(bad_prefix, None, None))
                .is_err(),
            "shared temp binary_path `{bad_prefix}` must be rejected"
        );
        assert!(
            super::plugin_validate::validate_grpc_plugin_spec(&base_spec(
                good_bin,
                Some(bad_prefix),
                None,
            ))
            .is_err(),
            "shared temp pgp_keyring_path `{bad_prefix}` must be rejected"
        );
    }

    let empty_seg_paths: &[&str] = if cfg!(windows) {
        &[
            r"C:\",
            r"C:\\opt\plug.exe",
            r"C:\opt\\plug.exe",
            r"C:\opt\plug.exe\",
            r"\\server\share\plug.exe",
            "//opt/plug.exe",
        ]
    } else {
        &["/", "//opt/plug", "/opt//plug", "/opt/plug/", r"/opt/\plug"]
    };
    for bad_clean in empty_seg_paths {
        assert!(
            super::plugin_validate::validate_grpc_plugin_spec(&base_spec(bad_clean, None, None))
                .is_err(),
            "empty segment or UNC binary_path `{bad_clean}` must be rejected"
        );
        assert!(
            super::plugin_validate::validate_grpc_plugin_spec(&base_spec(
                good_bin,
                Some(bad_clean),
                None,
            ))
            .is_err(),
            "empty segment or UNC pgp_keyring_path `{bad_clean}` must be rejected"
        );
    }

    let clean_valid_paths: &[&str] = if cfg!(windows) {
        &[r"C:\opt\grdr\plug.exe", "C:/opt/grdr/plug.exe"]
    } else {
        &["/opt/grdr/plug", "/opt/tmp/plug", "/tmpfs/plug"]
    };
    for valid_path in clean_valid_paths {
        assert!(
            super::plugin_validate::validate_grpc_plugin_spec(&base_spec(
                valid_path,
                Some(valid_path),
                None,
            ))
            .is_ok(),
            "clean absolute path `{valid_path}` must remain accepted"
        );
    }

    let dot_bin = if cfg!(windows) {
        r"C:\opt\.\plug.exe"
    } else {
        "/opt/./plug"
    };
    assert!(
        super::plugin_validate::validate_grpc_plugin_spec(&base_spec(dot_bin, None, None)).is_err(),
        "dot segment binary_path `{dot_bin}` must be rejected"
    );
}

#[test]
fn plugin_dispatch_error_mapping_and_windows_pipe_diagnostics() {
    let transient = super::plugin_creds::map_plugin_dispatch_err(IntegrationError::Transient(
        "token endpoint returned HTTP 503".into(),
    ));
    assert!(matches!(
        transient,
        super::deliver::DispatchError::Transient(_)
    ));

    let perm = super::plugin_creds::map_plugin_dispatch_err(
        IntegrationError::PluginCredentialExchange("token endpoint returned HTTP 401".into()),
    );
    assert!(matches!(perm, super::deliver::DispatchError::Permanent(_)));

    let foreign = super::plugin_ipc::format_windows_pipe_peer_error(
        4242,
        &grdr_peer_os::PeerError::ServerForeign,
    );
    assert!(matches!(foreign, IntegrationError::PluginTransport(_)));
    let msg = foreign.to_string();
    assert!(
        msg.contains("O:<user_sid>") && msg.contains("BUILTIN\\Administrators"),
        "expected actionable Windows SDDL owner hint, got: {msg}"
    );
    let mismatch = super::plugin_ipc::format_windows_pipe_sid_mismatch(4242, 9999);
    assert!(mismatch.to_string().contains("O:<user_sid>"));
}

#[test]
fn build_pinned_command_rejects_unpinned_or_swapped_binary_handle() {
    #[cfg(not(target_os = "linux"))]
    use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};

    let dir = crate::boot_config::private_test_base_dir()
        .join(format!("grdr-pin-cmd-{}", uuid::Uuid::now_v7().simple()));
    crate::boot_config::create_private_scratch_dir(&dir);
    let bin_a = dir.join("plug-a");
    let bin_b = dir.join("plug-b");
    std::fs::write(&bin_a, b"binary-a").expect("write a");
    std::fs::write(&bin_b, b"binary-b").expect("write b");

    let missing_pin = super::plugin_platform::build_pinned_command(&bin_a, None)
        .expect_err("missing pinned handle must fail closed");
    assert!(matches!(
        missing_pin,
        IntegrationError::PluginBinaryUntrusted(_)
    ));

    #[cfg(not(target_os = "linux"))]
    {
        let pinned_a =
            open_nofollow_file(&bin_a, OpenNofollowAccess::ExecuteImage, 0).expect("open a");
        let swapped = super::plugin_platform::build_pinned_command(&bin_b, Some(&pinned_a))
            .expect_err("swapped binary identity must fail closed");
        assert!(matches!(
            swapped,
            IntegrationError::PluginBinaryUntrusted(_)
        ));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn supervisor_failures_are_retried_not_dead_lettered() {
    use super::deliver::DispatchError;
    use super::plugin_creds::map_plugin_dispatch_err;
    assert!(matches!(
        map_plugin_dispatch_err(IntegrationError::PluginSupervisor("crash loop".into())),
        DispatchError::Transient(_)
    ));
    assert!(matches!(
        map_plugin_dispatch_err(IntegrationError::PluginBinaryUntrusted("bad".into())),
        DispatchError::Permanent(_)
    ));
}

#[test]
fn an_unknown_capture_ceiling_is_rejected_when_the_spec_is_parsed() {
    let spec = |ceiling: &str| {
        json!({
            "destination_id": "d1",
            "endpoint_url": "unix://d1",
            "host_constraints": [],
            "sink_kind": {
                "kind": "grpc_plugin",
                "plugin": {
                    "plugin_id": "p",
                    "binary_path": "/opt/p",
                    "binary_sha256": "ab".repeat(32),
                    "signing_identity": "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "ipc_endpoint": "/run/p.sock",
                    "capture_ceiling": ceiling
                }
            },
            "paused": false
        })
    };
    let parsed: OutboxDestinationSpec =
        serde_json::from_value(spec("redacted_arguments")).expect("known ceiling");
    assert_eq!(
        parsed
            .sink_kind
            .settings
            .plugin
            .as_ref()
            .map(|p| p.capture_ceiling),
        Some(CaptureCeiling::RedactedArguments)
    );
    assert!(serde_json::from_value::<OutboxDestinationSpec>(spec("full_raw_dump")).is_err());
}

#[tokio::test]
async fn supervision_restarts_slow_plugins_concurrently() {
    let launch_delay = Duration::from_millis(500);
    assert_supervision_restarts_concurrently(launch_delay, |plugin_id| {
        DuplexPluginPlatform::new(plugin_id).with_spawn_delay(launch_delay)
    })
    .await;
}

#[tokio::test]
async fn supervision_restarts_slow_verifications_concurrently() {
    let launch_delay = Duration::from_millis(500);
    assert_supervision_restarts_concurrently(launch_delay, |plugin_id| {
        DuplexPluginPlatform::new(plugin_id).with_verify_delay(launch_delay)
    })
    .await;
}

async fn assert_supervision_restarts_concurrently(
    launch_delay: Duration,
    build_platform: impl Fn(&str) -> DuplexPluginPlatform,
) {
    let manager = GrpcPluginManager::default();
    let mut platforms = Vec::new();
    for n in 0..2 {
        let org = OrgId::new(format!("org_slow{n}")).expect("org");
        let plugin_id = format!("slow-plug-{n}");
        let platform = Arc::new(build_platform(&plugin_id));
        let host = Arc::new(
            GrpcPluginHost::new(
                GrpcPluginConfig {
                    instance_id: format!("slow-{n}"),
                    organisation_id: org.as_str().to_owned(),
                    registration: PluginRegistration {
                        plugin_id: plugin_id.clone(),
                        unix_socket_path: format!("/run/slow-{n}.sock"),
                        binary_sha256: "cd".repeat(32),
                        signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                            .to_owned(),
                        credential_kind: PluginCredentialKind::OAuthAccessToken,
                        allowed_egress_hosts: Vec::new(),
                    },
                    binary_path: PathBuf::from("/opt/slow"),
                    settings: BTreeMap::new(),
                    capture_ceiling: CaptureCeiling::Metadata,
                    root_credential: None,
                    credential_ttl_secs: 300,
                    egress: EgressPolicy::for_org(&OrgEgressSettings::default()).expect("egress"),
                },
                Arc::clone(&platform) as Arc<dyn PluginPlatform>,
            )
            .expect("build host"),
        );
        let spec = OutboxDestinationSpec {
            destination_id: format!("slow-{n}"),
            endpoint_url: format!("unix://slow-{n}"),
            host_constraints: Vec::new(),
            sink_kind: SinkSpec::grpc_plugin(GrpcPluginSpec {
                plugin_id: plugin_id.clone(),
                binary_path: "/opt/slow".to_owned(),
                binary_sha256: "cd".repeat(32),
                signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
                ipc_endpoint: format!("/run/slow-{n}.sock"),
                pgp_keyring_path: None,
                credential_flow: None,
                settings: BTreeMap::new(),
                capture_ceiling: CaptureCeiling::Metadata,
            }),
            paused: false,
            feed: Default::default(),
        };
        manager.insert_test_host(&org, &spec, &plugin_id, Arc::clone(&host));
        host.start_or_recover().await.expect("first launch");
        platform.crash_active();
        platforms.push((platform, host));
    }

    manager.supervise(2).await;
    let backoff_ceiling = Duration::from_millis(400);
    tokio::time::sleep(backoff_ceiling).await;

    let started = std::time::Instant::now();
    manager.supervise(2).await;
    let elapsed = started.elapsed();
    for (platform, host) in &platforms {
        assert_eq!(platform.is_active_running(), Some(true));
        assert_eq!(host.snapshot_health().state, ConnectorHealth::Healthy);
    }
    assert!(
        elapsed < launch_delay * 2,
        "two {launch_delay:?} launches took {elapsed:?}: they ran one after the other"
    );
}

#[test]
fn security_regressions_b3_b5_h2_h3() {
    use super::dispatch::OutboxDestinationSpec;

    // B3: Unix peer verification must fail closed when PID is None or mismatched.
    assert!(super::plugin_ipc::verify_unix_peer_claims(1000, 1000, Some(42), 42).is_ok());
    assert!(super::plugin_ipc::verify_unix_peer_claims(1000, 1000, None, 42).is_err());
    assert!(super::plugin_ipc::verify_unix_peer_claims(1000, 1000, Some(99), 42).is_err());
    assert!(super::plugin_ipc::verify_unix_peer_claims(1001, 1000, Some(42), 42).is_err());

    // B5: Strict structural allowlist drops unknown sensitive fields under Metadata and RedactedArguments.
    for ceiling in [CaptureCeiling::Metadata, CaptureCeiling::RedactedArguments] {
        let env = StreamExportEnvelope {
            grdr_export: "1".to_owned(),
            stream: "finding".to_owned(),
            record_id: "rec-sec-1".to_owned(),
            revision: 1,
            dedup_key: "dd-sec-1".to_owned(),
            emitted_at: jiff::Timestamp::now().to_string(),
            organisation: "org-1".to_owned(),
            replay: false,
            schema: MappingSchemaRef {
                dialect: "native".to_owned(),
                version: "1.0".to_owned(),
                mapping_rev: "1".to_owned(),
            },
            record: json!({
                "verdict": "deny",
                "severity": "high",
                "password": "pw-secret-value",
                "api_key": "ak-secret-value",
                "headers": {"Authorization": "Bearer secret-tok"},
                "env": {"AWS_SECRET_ACCESS_KEY": "aws-sec"},
                "request_body": "raw-body-secret",
                "sql": "SELECT password FROM users"
            }),
        };
        let dest = OutboxDestinationSpec {
            destination_id: "dest-sec".to_owned(),
            endpoint_url: "unix://dest-sec".to_owned(),
            host_constraints: vec![],
            sink_kind: SinkSpec::grpc_plugin(GrpcPluginSpec {
                plugin_id: "siem".to_owned(),
                binary_path: if cfg!(windows) {
                    r"C:\opt\grdr\plug.exe".to_owned()
                } else {
                    "/opt/grdr/plug".to_owned()
                },
                binary_sha256: "aa".repeat(32),
                signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
                ipc_endpoint: if cfg!(windows) {
                    r"\\.\pipe\grdr-dest-sec".to_owned()
                } else {
                    "/opt/grdr/ipc-sec/dest.sock".to_owned()
                },
                pgp_keyring_path: None,
                credential_flow: None,
                settings: BTreeMap::new(),
                capture_ceiling: ceiling,
            }),
            paused: false,
            feed: Default::default(),
        };
        let items = super::plugin_payload::build_delivery_items(
            &OutboxDispatchPayload::ExportEnvelopes {
                envelopes: vec![env],
            },
            &dest,
            jiff::Timestamp::now(),
        )
        .expect("build delivery items");
        let text = String::from_utf8(items[0].payload_json.clone()).expect("utf8");
        for (idx, secret) in [
            "pw-secret-value",
            "ak-secret-value",
            "secret-tok",
            "aws-sec",
            "raw-body-secret",
            "SELECT password FROM users",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                !text.contains(secret),
                "{ceiling:?} leaked fixture secret index {idx}"
            );
        }
        assert!(text.contains("\"verdict\":\"deny\""));
        assert!(text.contains("\"severity\":\"high\""));
    }

    // H2: GrpcPluginCredentialSpec denies unknown fields.
    let unknown_cred = json!({
        "flow": "oauth_client_credentials",
        "token_endpoint": "https://idp.example.test/token",
        "client_id": "cid",
        "client_secret_ref": {"store": "keystore", "key": "k1"},
        "unexpected_extra": "boom"
    });
    assert!(serde_json::from_value::<GrpcPluginCredentialSpec>(unknown_cred).is_err());

    // H2: plugin.settings rejects control characters and oversized keys/values.
    let mut bad_settings = OutboxDestinationSpec {
        destination_id: "dest-settings".to_owned(),
        endpoint_url: "unix://dest-settings".to_owned(),
        host_constraints: vec![],
        sink_kind: SinkSpec::grpc_plugin(GrpcPluginSpec {
            plugin_id: "siem".to_owned(),
            binary_path: if cfg!(windows) {
                r"C:\opt\grdr\plug.exe".to_owned()
            } else {
                "/opt/grdr/plug".to_owned()
            },
            binary_sha256: "aa".repeat(32),
            signing_identity: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            ipc_endpoint: if cfg!(windows) {
                r"\\.\pipe\grdr-dest-settings".to_owned()
            } else {
                "/opt/grdr/ipc-settings/dest.sock".to_owned()
            },
            pgp_keyring_path: None,
            credential_flow: None,
            settings: BTreeMap::from([("mode".to_owned(), "bad\nval".to_owned())]),
            capture_ceiling: CaptureCeiling::Metadata,
        }),
        paused: false,
        feed: Default::default(),
    };
    assert!(super::plugin_validate::validate_grpc_plugin_spec(&bad_settings).is_err());
    if let Some(p) = &mut bad_settings.sink_kind.settings.plugin {
        p.settings = BTreeMap::from([("mode".to_owned(), "x".repeat(2_000))]);
    }
    assert!(super::plugin_validate::validate_grpc_plugin_spec(&bad_settings).is_err());

    // H3: rotating custom CA bytes (both non-empty) changes build_host_cache_digest.
    let make_test_ca_pem = |cn: &str| -> String {
        let mut params = rcgen::CertificateParams::new(vec![cn.to_owned()]).expect("ca params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let key_pair = rcgen::KeyPair::generate().expect("ca key");
        params.self_signed(&key_pair).expect("ca cert").pem()
    };
    let ca1 = make_test_ca_pem("ca1.example.test");
    let ca2 = make_test_ca_pem("ca2.example.test");
    let eg_ca1 = EgressPolicy::for_org(&OrgEgressSettings::default())
        .expect("eg")
        .with_custom_ca_pem(ca1.as_bytes())
        .expect("ca1 pem");
    let eg_ca2 = EgressPolicy::for_org(&OrgEgressSettings::default())
        .expect("eg")
        .with_custom_ca_pem(ca2.as_bytes())
        .expect("ca2 pem");
    let refs = super::secrets::secret_refs(&bad_settings);
    let d1 = super::plugin_payload::build_host_cache_digest(
        &bad_settings,
        &refs,
        &BTreeMap::new(),
        &eg_ca1,
    );
    let d2 = super::plugin_payload::build_host_cache_digest(
        &bad_settings,
        &refs,
        &BTreeMap::new(),
        &eg_ca2,
    );
    assert_ne!(d1, d2, "rotating custom CA PEM must change cache digest");
}

#[cfg(windows)]
#[test]
fn windows_private_plugin_cwd_fails_closed_and_uses_random_leaf() {
    assert!(super::plugin_sandbox::create_private_plugin_cwd_in(None).is_err());
    assert!(
        super::plugin_sandbox::create_private_plugin_cwd_in(Some(Path::new("relative\\dir")))
            .is_err()
    );
    let base = crate::boot_config::private_test_base_dir()
        .join(format!("plugin-cwd-test-{}", uuid::Uuid::now_v7().simple()));
    crate::boot_config::create_private_scratch_dir(&base);
    let cwd = super::plugin_sandbox::create_private_plugin_cwd_in(Some(&base))
        .expect("private cwd created");
    let leaf = cwd
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("utf8 leaf");
    assert_eq!(leaf.len(), 32);
    assert!(leaf.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(
        std::fs::read_dir(&cwd.path)
            .expect("read_dir")
            .next()
            .is_none()
    );
    let path = cwd.path.clone();
    drop(cwd);
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&base);
}

impl GrpcPluginManager {
    pub(crate) fn insert_test_host(
        &self,
        org_id: &OrgId,
        spec: &OutboxDestinationSpec,
        plugin_id: &str,
        host: Arc<GrpcPluginHost>,
    ) {
        let key = (org_id.clone(), spec.destination_id.clone());
        let fp = spec.route_fingerprint();
        if let Ok(mut declared) = self.declared.lock() {
            declared.insert(
                key.clone(),
                DeclaredPluginEntry {
                    route_fingerprint: fp.clone(),
                    plugin_id: plugin_id.to_owned(),
                    spec: spec.clone(),
                    probe_error: None,
                },
            );
        }
        let mut stopped_old = None;
        if let Ok(mut guard) = self.entries.lock() {
            stopped_old = guard.insert(
                key,
                ManagedPluginEntry {
                    cache_digest: fp.clone(),
                    route_fingerprint: fp,
                    plugin_id: plugin_id.to_owned(),
                    host,
                    test_override: true,
                },
            );
        }
        if let Some(old) = stopped_old {
            let _ = old.host.stop_sync();
        }
    }
}
