// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! End-to-end OS test covering `ServerOsPluginPlatform`, `outbox_plugin_ipc`, and `GrpcPluginManager`.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{Sha256Hasher, SigningKeypair};
use grdr_egress::{EgressPolicy, OrgEgressSettings};
use grdr_export::codecs::StreamExportEnvelope;
use grdr_export::mapping::MappingSchemaRef;
use grdr_integrations::IntegrationError;
use grdr_integrations::adapter::{
    AdapterDeliverRequest, AdapterDeliveryItem, IntegrationAdapter as _,
};
use grdr_integrations::manifest::{CaptureCeiling, ConnectorHealth};
use grdr_integrations::plugin_creds::{PluginCredentialKind, PluginRegistration};
use grdr_integrations::plugin_grpc::{GrpcPluginHandler, RpcFuture, serve_plugin_connection};
use grdr_integrations::plugin_host::{
    GrpcPluginConfig, GrpcPluginHost, PluginPlatform, detached_sig_path,
};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, create_private_dir_all, open_nofollow_dir,
    open_nofollow_file, verify_open_dir_trust,
};
use grdr_ports::OrgId;
use grdr_proto::canonical::common_types::ProtoDuration;
use grdr_proto::canonical::plugin::{
    ActRequest, ActResponse, ConfigureRequest, ConfigureResponse, CredentialRequest,
    CredentialResponse, DeliverRequest, DeliverResponse, DescribeRequest, DescribeResponse,
    HealthRequest, HealthResponse, PluginCredentialKind as ProtoCredKind, PluginHealthState,
    PollRequest, PollResponse,
};
use grdr_schema::limits::load_embedded_limits;
use grdr_server::outbox_plugin_e2e::{
    FeedSubscription, GrpcPluginManager, GrpcPluginSpec, OutboxDestinationSpec,
    OutboxDispatchPayload, ServerOsPluginPlatform, SinkSettings, SinkSpec,
    connect_peer_verified_plugin_ipc, dispatch_grpc_plugin, validate_and_build_endpoint,
};
use jiff::Timestamp;
use serde_json::json;

type TestRes<T = ()> = Result<T, Box<dyn Error>>;
static SEQ: AtomicU32 = AtomicU32::new(1);

fn check(cond: bool, msg: &str) -> TestRes {
    if !cond {
        return Err(msg.into());
    }
    Ok(())
}

struct TempScratch(PathBuf);

impl TempScratch {
    fn new(label: &str) -> TestRes<Self> {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = private_test_base_dir().join(format!("gsp_{label}_{}_{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        create_private_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn private_test_base_dir() -> PathBuf {
    #[cfg(unix)]
    let keys = ["XDG_RUNTIME_DIR", "HOME"];
    #[cfg(windows)]
    let keys = ["LOCALAPPDATA", "USERPROFILE"];
    #[cfg(any(unix, windows))]
    for key in keys {
        if let Some(val) = std::env::var_os(key) {
            let candidate = PathBuf::from(val);
            if candidate.is_absolute()
                && check_no_ancestor_symlinks(&candidate).is_ok()
                && open_nofollow_dir(&candidate)
                    .and_then(|dir| verify_open_dir_trust(&dir, &candidate, false))
                    .is_ok()
            {
                return candidate;
            }
        }
    }
    std::env::temp_dir()
}

struct ReferenceServerPlugin {
    plugin_id: String,
    started: Instant,
    delivered: AtomicU64,
}

impl GrpcPluginHandler for ReferenceServerPlugin {
    fn describe<'a>(&'a self, _req: DescribeRequest) -> RpcFuture<'a, DescribeResponse> {
        Box::pin(async move {
            Ok(DescribeResponse {
                plugin_id: self.plugin_id.clone(),
                version: "0.1.0".to_owned(),
                capabilities: vec![
                    "deliver".to_owned(),
                    "poll".to_owned(),
                    "act".to_owned(),
                    "health".to_owned(),
                ],
                supported_credentials: vec![ProtoCredKind::OAuthAccessToken as i32],
                allowed_egress_hosts: vec!["siem.example.test".to_owned()],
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
                message: "accepted".to_owned(),
            })
        })
    }

    fn deliver<'a>(&'a self, req: DeliverRequest) -> RpcFuture<'a, DeliverResponse> {
        Box::pin(async move {
            let n = u32::try_from(req.items.len()).unwrap_or(u32::MAX);
            self.delivered.fetch_add(u64::from(n), Ordering::Relaxed);
            Ok(DeliverResponse {
                accepted_count: n,
                rejected_count: 0,
                rejected_keys: Vec::new(),
                retryable: false,
                error_message: String::new(),
            })
        })
    }

    fn poll<'a>(&'a self, _req: PollRequest) -> RpcFuture<'a, PollResponse> {
        Box::pin(async move {
            Ok(PollResponse {
                events: Vec::new(),
                next_cursor: String::new(),
                has_more: false,
            })
        })
    }

    fn act<'a>(&'a self, _req: ActRequest) -> RpcFuture<'a, ActResponse> {
        Box::pin(async move {
            Ok(ActResponse {
                succeeded: true,
                external_action_id: "act-1".to_owned(),
                summary: "ok".to_owned(),
                retryable: false,
            })
        })
    }

    fn health<'a>(&'a self, _req: HealthRequest) -> RpcFuture<'a, HealthResponse> {
        Box::pin(async move {
            Ok(HealthResponse {
                state: PluginHealthState::Healthy as i32,
                detail: "ok".to_owned(),
                uptime: Some(ProtoDuration {
                    seconds: i64::try_from(self.started.elapsed().as_secs()).unwrap_or(0),
                    nanos: 0,
                }),
                delivered_total: self.delivered.load(Ordering::Relaxed),
                error_total: 0,
            })
        })
    }
}

fn parse_server_args() -> Result<(String, String), String> {
    let mut args = std::env::args().skip(1);
    let mut endpoint = None;
    let mut plugin_id = "server-ref-plugin".to_owned();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--endpoint" => {
                endpoint = Some(args.next().ok_or("--endpoint requires value")?);
            }
            "--plugin-id" => {
                plugin_id = args.next().ok_or("--plugin-id requires value")?;
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    let ep = endpoint.ok_or("--endpoint is required")?;
    Ok((ep, plugin_id))
}

#[cfg(unix)]
async fn serve_endpoint(
    endpoint: &str,
    plugin: Arc<ReferenceServerPlugin>,
    max_bytes: usize,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    use tokio::net::UnixListener;

    if let Ok(meta) = std::fs::symlink_metadata(endpoint)
        && !meta.is_dir()
    {
        let _ = std::fs::remove_file(endpoint);
    }
    let listener = UnixListener::bind(endpoint).map_err(|e| format!("bind {endpoint}: {e}"))?;
    let _ = std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o600));
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|e| format!("accept {endpoint}: {e}"))?;
        let plugin = Arc::clone(&plugin);
        tokio::spawn(async move {
            let _ = serve_plugin_connection(stream, plugin, max_bytes).await;
        });
    }
}

#[cfg(windows)]
async fn serve_endpoint(
    endpoint: &str,
    plugin: Arc<ReferenceServerPlugin>,
    max_bytes: usize,
) -> Result<(), String> {
    use grdr_ipc_os::IpcError;
    use grdr_ipc_os::windows_pipe_server::WindowsNamedPipeAcceptor;
    use grdr_os_service::pipe_dacl::{
        NamedPipeAccessRight, PipeSecurityProfile, build_named_pipe_dacl,
    };
    use grdr_server::outbox_plugin_e2e::bridge_windows_pipe_link_async;

    let limits = load_embedded_limits()
        .map_err(|e| e.to_string())?
        .server
        .integrations;
    let user_sid =
        grdr_peer_os::win_peer::current_process_sid().map_err(|e| format!("current SID: {e}"))?;
    // Explicitly pin SDDL owner `O:{user_sid}` so elevated tokens satisfy `Profile::User`.
    let spec = build_named_pipe_dacl(
        endpoint,
        &PipeSecurityProfile::UserSession { user_sid },
        &[
            NamedPipeAccessRight::FileReadData,
            NamedPipeAccessRight::FileWriteData,
            NamedPipeAccessRight::FileReadAttributes,
            NamedPipeAccessRight::ReadControl,
            NamedPipeAccessRight::Synchronize,
        ],
    )
    .map_err(|e| format!("pipe DACL for {endpoint}: {e}"))?;
    let handle = tokio::runtime::Handle::current();
    let endpoint_owned = endpoint.to_owned();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let mut acceptor = WindowsNamedPipeAcceptor::bind(&endpoint_owned, &spec.sddl)
            .map_err(|e| format!("bind {endpoint_owned}: {e}"))?;
        loop {
            match acceptor.accept(Duration::from_secs(1)) {
                Ok(stream) => {
                    let link = stream.into_link();
                    let io = bridge_windows_pipe_link_async(link, &limits);
                    let plugin = Arc::clone(&plugin);
                    handle.spawn(async move {
                        let _ = serve_plugin_connection(io, plugin, max_bytes).await;
                    });
                }
                Err(IpcError::DeadlineExceeded { .. }) => continue,
                Err(IpcError::Stopped) => return Ok(()),
                Err(err) => return Err(format!("accept {endpoint_owned}: {err}")),
            }
        }
    })
    .await
    .map_err(|e| format!("pipe server task join: {e}"))?
}

fn run_server_from_args() -> ExitCode {
    let (endpoint, plugin_id) = match parse_server_args() {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("outbox-plugin-e2e child: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let Ok(limits) = load_embedded_limits() else {
        return ExitCode::FAILURE;
    };
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    let plugin = Arc::new(ReferenceServerPlugin {
        plugin_id,
        started: Instant::now(),
        delivered: AtomicU64::new(0),
    });
    rt.block_on(async move {
        if let Err(err) = serve_endpoint(
            &endpoint,
            plugin,
            limits.server.integrations.plugin_max_message_bytes,
        )
        .await
        {
            eprintln!("outbox-plugin-e2e serve error: {err}");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    })
}

fn prepare_signed_self_copy(dir: &Path) -> TestRes<(PathBuf, String, String)> {
    use std::io::Write as _;

    let src = std::env::current_exe()?;
    let name = src.file_name().ok_or("missing executable filename")?;
    let dst = dir.join(name);
    let bytes = std::fs::read(&src)?;
    {
        let mut out = open_nofollow_file(&dst, OpenNofollowAccess::TruncateCreate, 0o700)?;
        out.write_all(&bytes)?;
        out.flush()?;
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle as _;
            grdr_peer_os::win_peer::restrict_windows_file_handle_dacl(out.as_handle())?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            out.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
        out.sync_all()?;
    }
    let mut hasher = Sha256Hasher::new();
    hasher.update(&bytes);
    let sha_hex = hasher.finalize_hex();
    let kp = SigningKeypair::generate()?;
    let msg = format!("grdr.plugin.binary.v1:{sha_hex}");
    let sig_path = detached_sig_path(&dst);
    {
        let mut sig_file =
            open_nofollow_file(&sig_path, OpenNofollowAccess::TruncateCreate, 0o600)?;
        sig_file.write_all(
            STANDARD
                .encode(kp.sign_ed25519_raw(msg.as_bytes()))
                .as_bytes(),
        )?;
        sig_file.flush()?;
        #[cfg(windows)]
        {
            use std::os::windows::io::AsHandle as _;
            grdr_peer_os::win_peer::restrict_windows_file_handle_dacl(sig_file.as_handle())?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            sig_file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        sig_file.sync_all()?;
    }
    let identity = format!("ed25519:{}", kp.public_key_b64());
    Ok((dst, sha_hex, identity))
}

fn test_endpoint(dir: &Path, label: &str) -> TestRes<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let ipc_dir = dir.join(format!("ipc-{label}"));
        std::fs::create_dir_all(&ipc_dir)?;
        std::fs::set_permissions(&ipc_dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(ipc_dir.join(format!("{label}.sock")).display().to_string())
    }
    #[cfg(windows)]
    {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let _ = dir;
        Ok(format!(
            r"\\.\pipe\grdr-srv-os-e2e-{label}-{}-{seq}",
            std::process::id()
        ))
    }
}

fn loopback_egress() -> TestRes<EgressPolicy> {
    Ok(EgressPolicy::for_org(&OrgEgressSettings {
        allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
        ..OrgEgressSettings::default()
    })?)
}

async fn server_os_plugin_platform_end_to_end_host_and_manager() -> TestRes {
    let scratch = TempScratch::new("host")?;
    let (bin_path, sha_hex, signing_identity) = prepare_signed_self_copy(scratch.path())?;
    let endpoint = test_endpoint(scratch.path(), "host")?;

    let platform = Arc::new(ServerOsPluginPlatform {
        plugin_id: "server-ref-plugin".to_owned(),
        pgp_keyring_path: None,
        // Non-delegated Linux/macOS CI runners lack cgroup v2 or Seatbelt; Windows still enforces Job Object limits.
        allow_partial_containment: cfg!(not(windows)),
    });
    let host = GrpcPluginHost::new(
        GrpcPluginConfig {
            instance_id: "srv-inst-1".to_owned(),
            organisation_id: "org-1".to_owned(),
            registration: PluginRegistration {
                plugin_id: "server-ref-plugin".to_owned(),
                unix_socket_path: endpoint.clone(),
                binary_sha256: sha_hex.clone(),
                signing_identity: signing_identity.clone(),
                credential_kind: PluginCredentialKind::OAuthAccessToken,
                allowed_egress_hosts: vec![],
            },
            binary_path: bin_path.clone(),
            settings: BTreeMap::from([("mode".to_owned(), "strict".to_owned())]),
            capture_ceiling: CaptureCeiling::Metadata,
            root_credential: None,
            credential_ttl_secs: 120,
            egress: loopback_egress()?,
        },
        Arc::clone(&platform) as Arc<dyn PluginPlatform>,
    )?;

    host.start_or_recover().await?;
    let delivered = host
        .deliver(&AdapterDeliverRequest {
            instance_id: "srv-inst-1".to_owned(),
            organisation_id: "org-1".to_owned(),
            items: vec![AdapterDeliveryItem {
                dedup_key: "k-1".to_owned(),
                stream: "decision".to_owned(),
                record_id: "rec-1".to_owned(),
                revision: 1,
                emitted_at: Timestamp::now(),
                payload_json: br#"{"ok":true}"#.to_vec(),
                export_record: None,
            }],
        })
        .await?;
    check(
        delivered.accepted_count == 1,
        "expected accepted_count == 1",
    )?;

    let health = host.health().await?;
    check(health.state == ConnectorHealth::Healthy, "expected Healthy")?;
    check(health.delivered_total >= 1, "expected delivered_total >= 1")?;
    host.stop().await?;

    // Exercise real GrpcPluginManager -> ServerOsPluginPlatform -> dispatch_grpc_plugin.
    let mgr_endpoint = test_endpoint(scratch.path(), "mgr")?;
    let manager = GrpcPluginManager::default();
    let org = OrgId::new("org-srv-os-e2e")?;
    let spec = OutboxDestinationSpec {
        destination_id: "dest-srv-os-e2e".to_owned(),
        endpoint_url: "unix://srv-plugin".to_owned(),
        host_constraints: vec!["127.0.0.1".to_owned(), "siem.example.test".to_owned()],
        sink_kind: SinkSpec {
            kind: "grpc_plugin".to_owned(),
            auth: Default::default(),
            settings: SinkSettings {
                plugin: Some(GrpcPluginSpec {
                    plugin_id: "server-ref-plugin".to_owned(),
                    binary_path: bin_path.display().to_string(),
                    binary_sha256: sha_hex,
                    signing_identity,
                    ipc_endpoint: mgr_endpoint,
                    pgp_keyring_path: None,
                    credential_flow: None,
                    settings: BTreeMap::new(),
                    capture_ceiling: CaptureCeiling::Metadata,
                }),
                ..SinkSettings::default()
            },
        },
        paused: false,
        feed: FeedSubscription::default(),
    };
    manager.sync_destination(&org, &spec);
    let env = StreamExportEnvelope {
        grdr_export: "1".to_owned(),
        stream: "finding".to_owned(),
        record_id: "rec-os-1".to_owned(),
        revision: 1,
        dedup_key: "dd-os-1".to_owned(),
        emitted_at: Timestamp::now().to_string(),
        organisation: org.as_str().to_owned(),
        replay: false,
        schema: MappingSchemaRef {
            dialect: "native".to_owned(),
            version: "1.0".to_owned(),
            mapping_rev: "1".to_owned(),
        },
        record: json!({"verdict": "deny", "severity": "high"}),
    };
    let outcome = dispatch_grpc_plugin(
        &manager,
        &org,
        &spec,
        &BTreeMap::new(),
        &loopback_egress()?,
        &OutboxDispatchPayload::ExportEnvelopes {
            envelopes: vec![env],
        },
        Timestamp::now(),
    )
    .await;
    if cfg!(windows) {
        let delivered = outcome.map_err(|e| format!("dispatch_grpc_plugin failed: {e:?}"))?;
        check(
            matches!(delivered, grdr_egress::DeliveryOutcome::Delivered { .. }),
            "expected Delivered outcome from real OS plugin child",
        )?;
    } else if cfg!(target_os = "macos") {
        check(
            outcome.is_err(),
            "macOS manager must fail closed without allow_partial_containment",
        )?;
    } else if let Err(err) = outcome {
        // Non-delegated Linux CI runners without writable cgroup v2 or Landlock must fail closed.
        check(
            format!("{err:?}").contains("containment") || format!("{err:?}").contains("Landlock"),
            "unexpected Linux manager failure",
        )?;
    }
    manager.evict_org_hosts_async(&org).await;
    Ok(())
}

async fn server_os_plugin_platform_refuses_untrusted_parent_dir_and_bad_pin() -> TestRes {
    let scratch = TempScratch::new("neg")?;
    let (bin_path, _sha_hex, signing_identity) = prepare_signed_self_copy(scratch.path())?;
    let platform = ServerOsPluginPlatform {
        plugin_id: "server-ref-plugin".to_owned(),
        pgp_keyring_path: None,
        allow_partial_containment: false,
    };
    let bad_sha = platform.verify_binary(&bin_path, &"00".repeat(32), &signing_identity);
    check(
        matches!(bad_sha, Err(IntegrationError::PluginBinaryUntrusted(_))),
        "mismatched sha must fail verify_binary",
    )?;

    // Also test `connect_peer_verified_plugin_ipc` directly against a real child.
    let endpoint = test_endpoint(scratch.path(), "direct")?;
    let addr = validate_and_build_endpoint(&endpoint)?;
    let limits = load_embedded_limits()?.server.integrations;
    let mut child: Child = Command::new(&bin_path)
        .args(["--endpoint", &endpoint, "--plugin-id", "server-ref-plugin"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let pid = child.id();
    let res =
        connect_peer_verified_plugin_ipc(&mut child, pid, &addr, Duration::from_secs(5), &limits)
            .await;
    let _ = child.kill();
    let _ = child.wait();
    check(
        res.is_ok(),
        &format!(
            "connect_peer_verified_plugin_ipc should succeed: {:?}",
            res.err()
        ),
    )?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o777))?;
        let dir_err = platform.verify_binary(&bin_path, &_sha_hex, &signing_identity);
        let _ = std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700));
        check(
            matches!(dir_err, Err(IntegrationError::PluginBinaryUntrusted(_))),
            "world-writable parent directory must fail verify_binary",
        )?;
    }
    Ok(())
}

fn main() -> ExitCode {
    if std::env::args().any(|a| a == "--endpoint") {
        return run_server_from_args();
    }
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    type Case = (&'static str, fn(&tokio::runtime::Runtime) -> TestRes);
    let cases: [Case; 2] = [
        (
            "server_os_plugin_platform_end_to_end_host_and_manager",
            |rt| rt.block_on(server_os_plugin_platform_end_to_end_host_and_manager()),
        ),
        (
            "server_os_plugin_platform_refuses_untrusted_parent_dir_and_bad_pin",
            |rt| rt.block_on(server_os_plugin_platform_refuses_untrusted_parent_dir_and_bad_pin()),
        ),
    ];
    for (name, f) in cases {
        if let Err(err) = f(&rt) {
            eprintln!("FAILED {name}: {err}");
            return ExitCode::FAILURE;
        }
        println!("test {name} ... ok");
    }
    ExitCode::SUCCESS
}
