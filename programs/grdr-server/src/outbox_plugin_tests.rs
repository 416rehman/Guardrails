// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![cfg(test)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{Sha256Hasher, SigningKeypair};
use grdr_egress::{EgressPolicy, OrgEgressSettings};
use grdr_integrations::adapter::{AdapterFuture, AdapterKind, IntegrationAdapter};
use grdr_integrations::manifest::{ConnectorHealth, SecretRef};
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

use super::OutboxWorker;
use super::dispatch::{OutboxDestinationSpec, OutboxSinkKind};
use super::plugin::GrpcPluginCredentialSpec;
use super::plugin_platform::ServerOsPluginPlatform;
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion};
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
                for item in req.items {
                    guard.push(item.dedup_key);
                }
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
}

impl DuplexPluginPlatform {
    fn new(plugin_id: &str) -> Self {
        Self {
            handler: Arc::new(ServerTestPluginHandler {
                plugin_id: plugin_id.to_owned(),
                fail_next_deliver: AtomicBool::new(false),
                delivered_keys: Mutex::new(Vec::new()),
            }),
            running: Mutex::new(None),
            next_pid: AtomicU32::new(4000),
        }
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

#[tokio::test]
async fn grpc_plugin_destination_refuses_missing_secret_ref_and_propagates_health_surfaces() {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-server-plugin-e2e-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), true).expect("init state");
    let org_id = OrgId::new(crate::auth::DEFAULT_TENANT).expect("org");
    let auth = AuthContext {
        principal_id: "console-admin".to_owned(),
        tenant_id: crate::auth::DEFAULT_TENANT.to_owned(),
        plane: AuthPlane::Console,
        scopes: vec!["*".to_owned()],
        confirmation: ConfirmAssertion::ConfirmedIntent,
    };
    let worker = OutboxWorker::for_app_state(&state).expect("worker");

    let missing_secret_spec = OutboxDestinationSpec {
        destination_id: "plugin-secret-missing".to_owned(),
        endpoint_url: "unix://plugin-secret-missing".to_owned(),
        host_constraints: Vec::new(),
        sink_kind: OutboxSinkKind::GrpcPlugin {
            plugin_id: "kafka-sink".to_owned(),
            binary_path: "/nonexistent/plugin".to_owned(),
            binary_sha256: "ab".repeat(32),
            signing_identity: "ed25519:test".to_owned(),
            ipc_endpoint: "/tmp/nonexistent-plugin.sock".to_owned(),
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
            capture_ceiling: "metadata".to_owned(),
        },
        paused: false,
        feed: Default::default(),
    };
    let refs = super::secrets::secret_refs(&missing_secret_spec);
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].key, "missing_plugin_oauth_secret");
    worker
        .register_destination(&org_id, missing_secret_spec.clone())
        .expect("register missing secret spec");
    assert_eq!(missing_secret_spec.sink_kind.label(), "grpc_plugin");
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

    let spec = OutboxDestinationSpec {
        destination_id: "ciso-assistant".to_owned(),
        endpoint_url: "unix://ciso-plugin".to_owned(),
        host_constraints: vec!["127.0.0.1".to_owned()],
        sink_kind: OutboxSinkKind::GrpcPlugin {
            plugin_id: "reference-plugin".to_owned(),
            binary_path: "/nonexistent/plugin".to_owned(),
            binary_sha256: "cd".repeat(32),
            signing_identity: "ed25519:test".to_owned(),
            ipc_endpoint: "/tmp/reference-plugin.sock".to_owned(),
            credential_flow: None,
            settings: BTreeMap::from([("mode".to_owned(), "strict".to_owned())]),
            capture_ceiling: "metadata".to_owned(),
        },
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
                    unix_socket_path: "/tmp/reference-plugin.sock".to_owned(),
                    binary_sha256: "cd".repeat(32),
                    signing_identity: "ed25519:test".to_owned(),
                    credential_kind: PluginCredentialKind::OAuthAccessToken,
                    allowed_egress_hosts: vec!["127.0.0.1".to_owned()],
                },
                binary_path: PathBuf::from("/nonexistent/plugin"),
                settings: BTreeMap::from([("mode".to_owned(), "strict".to_owned())]),
                capture_ceiling: "metadata".to_owned(),
                root_credential: None,
                credential_ttl_secs: 300,
                egress: EgressPolicy::for_org(&OrgEgressSettings::default()).expect("egress"),
                extra_args: Vec::new(),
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
            .check_integration_readiness(org_id.as_str(), "ciso-assistant")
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
