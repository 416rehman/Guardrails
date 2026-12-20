// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A session started by `grdr-run` with inspection on trusts the proxy's exported bundle and
//! nothing else, and a launch whose export fails does not start.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig};

use grdr_model::InstallProfile;
use grdr_peer_os::fs_open::create_private_dir_all;
use grdr_proxy::control_ipc_server::{bind_local_control_endpoint, serve_local_control_once};
use grdr_proxy::egress::EgressGuardConfig;
use grdr_proxy::router::ProxyGatewayState;
use grdr_proxy::tls_ca::TlsInterceptionMode;
use grdr_proxy::tls_policy::load_swg_coexistence_manifest;
use grdr_proxy::{ProxyDecideFuture, ProxyDecisionClient, ProxyError};
use grdr_run::RunError;
use grdr_run::executor::build_os_containment_spec;
use grdr_run::planner::{ContainmentStrategy, HostOsKind, LaunchRequestSpec, build_launch_plan};
use grdr_run::trust_bundle::{
    ProxyControl, TrustBundleGrant, export_trust_bundle, trust_bundle_dir,
};
use grdr_wire::peer_auth::Profile;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

const HOST: &str = "api.anthropic.com";
const PROXY_PORT: u16 = 18080;

struct NoDaemon;

impl ProxyDecisionClient for NoDaemon {
    fn decide<'a>(&'a self, _attempt: &'a grdr_model::ActionAttempt) -> ProxyDecideFuture<'a> {
        Box::pin(async { Err(ProxyError::DaemonDegraded("no daemon in this test".into())) })
    }
}

struct TestRoot(PathBuf);

impl TestRoot {
    fn new() -> TestResult<Self> {
        let keys = if cfg!(windows) {
            ["LOCALAPPDATA", "USERPROFILE"]
        } else {
            ["XDG_RUNTIME_DIR", "HOME"]
        };
        let base = keys
            .into_iter()
            .find_map(|key| {
                std::env::var_os(key)
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
            })
            .ok_or("a private base directory for test roots")?;
        let id = format!("{:012x}", uuid::Uuid::now_v7().as_u128() & 0xFFFF_FFFF_FFFF);
        let root = base.join(format!(".tbh-{id}"));
        create_private_dir_all(&root.join("ws"))?;
        let canon = std::fs::canonicalize(&root)?;
        let text = canon.to_string_lossy();
        Ok(Self(PathBuf::from(
            text.strip_prefix("\\\\?\\").unwrap_or(&text),
        )))
    }

    fn workspace(&self) -> String {
        self.0.join("ws").to_string_lossy().into_owned()
    }

    fn control_endpoint(&self) -> String {
        if cfg!(windows) {
            format!(r"\\.\pipe\grdr-run-tbh-{}", uuid::Uuid::now_v7().simple())
        } else {
            self.0.join("ctrl.sock").to_string_lossy().into_owned()
        }
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn proxy_state(interception: bool) -> TestResult<Arc<ProxyGatewayState<NoDaemon>>> {
    let state = Arc::new(ProxyGatewayState::new_with_profile(
        Profile::Protected,
        NoDaemon,
        PROXY_PORT,
        EgressGuardConfig::default(),
    )?);
    if interception {
        let now_s = jiff::Timestamp::now().as_second();
        state
            .enable_selective_tls_interception(TlsInterceptionMode::Selective, now_s)
            .await?;
    }
    Ok(state)
}

/// The outer error is the test harness failing; the inner one is the export's own outcome.
async fn export_through_proxy(
    state: &Arc<ProxyGatewayState<NoDaemon>>,
    root: &TestRoot,
) -> TestResult<Result<TrustBundleGrant, RunError>> {
    let endpoint = root.control_endpoint();
    let bound = bind_local_control_endpoint(Profile::User, Some(&endpoint))?;
    let served = Arc::clone(state);
    let server = tokio::spawn(async move { serve_local_control_once(&bound, served, 8_000).await });
    tokio::time::sleep(Duration::from_millis(60)).await;

    let directory = trust_bundle_dir(Profile::User, Some(&root.0))?;
    let control = ProxyControl {
        profile: Profile::User,
        endpoint: Some(endpoint),
        timeout: Duration::from_secs(5),
    };
    let grant =
        tokio::task::spawn_blocking(move || export_trust_bundle(&control, &directory)).await?;
    let _ = server.await;
    Ok(grant)
}

fn launch_request_with_strategy(
    root: &TestRoot,
    strategy: ContainmentStrategy,
    grant: Option<TrustBundleGrant>,
) -> LaunchRequestSpec {
    LaunchRequestSpec {
        session_id: "sess-tbh-01".into(),
        tool_call_id: (strategy == ContainmentStrategy::WrapTools).then(|| "tool-1".into()),
        agent_name: "agent-x".into(),
        program: "echo".into(),
        args: vec!["ok".into()],
        workspace_root: root.workspace(),
        protected_paths: Vec::new(),
        state_dirs: Vec::new(),
        strategy,
        agent_has_native_sandbox: false,
        host_os: HostOsKind::current(),
        profile: InstallProfile::Protected,
        proxy_port: PROXY_PORT,
        decide_socket_path: "/var/run/grdr/decide.sock".into(),
        sandbox_sid: "S-1-15-2-1001".into(),
        extra_allow_env: Vec::new(),
        macos_supervise: None,
        trust_bundle: grant,
    }
}

fn launch_request(root: &TestRoot, grant: Option<TrustBundleGrant>) -> LaunchRequestSpec {
    // Profiled macOS sessions cannot grant Seatbelt read access to the bundle yet (#1260).
    let strategy = if cfg!(target_os = "macos") {
        ContainmentStrategy::RequestOnly
    } else {
        ContainmentStrategy::WrapTools
    };
    launch_request_with_strategy(root, strategy, grant)
}

fn session_env(cmd: &std::process::Command) -> BTreeMap<String, String> {
    cmd.get_envs()
        .filter_map(|(key, value)| Some((key.to_str()?.to_owned(), value?.to_str()?.to_owned())))
        .collect()
}

fn bundle_certs(path: &str) -> TestResult<Vec<CertificateDer<'static>>> {
    Ok(CertificateDer::pem_file_iter(path)?.collect::<Result<_, _>>()?)
}

fn client_trusting(certs: Vec<CertificateDer<'static>>) -> TestResult<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err("a client needs at least one root".into());
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

fn pump(from: &mut Connection, to: &mut Connection) -> Result<usize, rustls::Error> {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
    }
    let mut unread = wire.as_slice();
    while !unread.is_empty() {
        to.read_tls(&mut unread)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        to.process_new_packets()?;
    }
    Ok(wire.len())
}

fn handshake(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> Result<(), rustls::Error> {
    let name = ServerName::try_from(HOST)
        .map_err(|e| rustls::Error::General(format!("host name: {e}")))?;
    let mut client = Connection::from(ClientConnection::new(client, name)?);
    let mut server = Connection::from(rustls::ServerConnection::new(server)?);
    while client.is_handshaking() || server.is_handshaking() {
        let moved = pump(&mut client, &mut server)?.saturating_add(pump(&mut server, &mut client)?);
        if moved == 0 {
            return Err(rustls::Error::General("handshake stalled".into()));
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_session_trusts_exactly_the_exported_bundle_and_passes_the_proxy_leaf() {
    let root = TestRoot::new().unwrap();
    let state = proxy_state(true).await.unwrap();
    let grant = export_through_proxy(&state, &root)
        .await
        .unwrap()
        .expect("export succeeds");

    let (cmd, plan) = build_launch_plan(
        &launch_request(&root, Some(grant.clone())),
        &BTreeMap::new(),
    )
    .expect("launch plan");
    let env = session_env(&cmd);

    let declared = load_swg_coexistence_manifest(Profile::Protected)
        .expect("coexistence pack")
        .trust_bundle_env_vars;
    assert!(!declared.is_empty());
    for name in &declared {
        assert_eq!(env.get(name), Some(&grant.path), "{name} in the session");
        assert_eq!(
            plan.proxy_env.get(name),
            Some(&grant.path),
            "{name} in the plan"
        );
    }
    let session_bundle = env.get(&declared[0]).expect("a trust variable is set");
    assert!(std::fs::metadata(session_bundle).expect("file").is_file());

    let ca = state.mitm_ca.lock().await.clone().expect("proxy CA");
    let ca_der = ca.ca_cert_der().expect("CA certificate");
    let now_s = jiff::Timestamp::now().as_second();
    let leaf_config = Arc::new(
        ca.server_config_for_host(HOST, vec![b"http/1.1".to_vec()], now_s)
            .expect("leaf for the host"),
    );

    let certs = bundle_certs(session_bundle).unwrap();
    assert!(
        certs.len() > 1,
        "bundle carries the OS roots and the proxy CA"
    );
    handshake(
        client_trusting(certs.clone()).unwrap(),
        Arc::clone(&leaf_config),
    )
    .expect("a client trusting the exported bundle accepts the leaf");

    let without_proxy_ca: Vec<_> = certs
        .into_iter()
        .filter(|cert| cert.as_ref() != ca_der.as_ref())
        .collect();
    assert!(
        handshake(client_trusting(without_proxy_ca).unwrap(), leaf_config).is_err(),
        "the leaf passes only because the bundle carries the proxy CA"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_bundle_is_readable_inside_the_session_container_and_nothing_else_is_granted() {
    let root = TestRoot::new().unwrap();
    let state = proxy_state(true).await.unwrap();
    let grant = export_through_proxy(&state, &root)
        .await
        .unwrap()
        .expect("export succeeds");
    let req = launch_request(&root, Some(grant.clone()));
    let (_cmd, plan) = build_launch_plan(&req, &BTreeMap::new()).expect("launch plan");

    let spec = build_os_containment_spec(&req, &plan).expect("containment spec");
    assert_eq!(spec.read_only_paths, vec![PathBuf::from(&grant.path)]);
    assert!(spec.writable_paths.is_empty());

    let plain = launch_request(&root, None);
    let (_cmd, plain_plan) = build_launch_plan(&plain, &BTreeMap::new()).expect("launch plan");
    assert!(
        build_os_containment_spec(&plain, &plain_plan)
            .expect("containment spec")
            .read_only_paths
            .is_empty()
    );
    assert!(!plain_plan.proxy_env.contains_key("SSL_CERT_FILE"));
}

#[tokio::test(flavor = "multi_thread")]
async fn export_fails_and_no_bundle_is_written_when_interception_is_off() {
    let root = TestRoot::new().unwrap();
    let state = proxy_state(false).await.unwrap();
    let err = export_through_proxy(&state, &root)
        .await
        .unwrap()
        .expect_err("no CA, no bundle");
    assert!(matches!(err, RunError::TrustBundle(_)), "{err}");
    assert!(err.to_string().starts_with("GRDR-RUN-0008"));

    let dir = trust_bundle_dir(Profile::User, Some(&root.0)).expect("bundle dir");
    assert_eq!(std::fs::read_dir(dir).expect("dir").count(), 0);
}

#[test]
fn export_fails_when_no_proxy_is_listening() {
    let root = TestRoot::new().unwrap();
    let directory = trust_bundle_dir(Profile::User, Some(&root.0)).expect("bundle dir");
    let control = ProxyControl {
        profile: Profile::User,
        endpoint: Some(root.control_endpoint()),
        timeout: Duration::from_millis(500),
    };
    let err = export_trust_bundle(&control, &directory).expect_err("nothing listens");
    assert!(matches!(err, RunError::TrustBundle(_)), "{err}");
}

#[test]
fn a_grant_that_does_not_point_at_its_own_file_stops_the_launch() {
    let root = TestRoot::new().unwrap();
    let bundle = root.0.join("bundle.pem");
    let path = bundle.to_string_lossy().into_owned();
    let elsewhere = TrustBundleGrant {
        path: path.clone(),
        env: BTreeMap::from([("SSL_CERT_FILE".to_owned(), "/etc/passwd".to_owned())]),
    };
    let err = build_launch_plan(&launch_request(&root, Some(elsewhere)), &BTreeMap::new())
        .expect_err("a variable must name the bundle");
    assert!(matches!(err, RunError::TrustBundle(_)), "{err}");

    let relative = TrustBundleGrant {
        path: "bundle.pem".into(),
        env: BTreeMap::from([("SSL_CERT_FILE".to_owned(), "bundle.pem".to_owned())]),
    };
    let err = build_launch_plan(&launch_request(&root, Some(relative)), &BTreeMap::new())
        .expect_err("the bundle path must be absolute");
    assert!(matches!(err, RunError::InvalidPlan(_)), "{err}");
}

#[cfg(unix)]
#[test]
fn a_profiled_macos_session_refuses_a_trust_bundle() {
    let root = TestRoot::new().unwrap();
    let bundle = root.0.join("bundle.pem").to_string_lossy().into_owned();
    let grant = TrustBundleGrant {
        path: bundle.clone(),
        env: BTreeMap::from([("SSL_CERT_FILE".to_owned(), bundle)]),
    };
    let mut req = launch_request_with_strategy(&root, ContainmentStrategy::WrapTools, Some(grant));
    req.host_os = HostOsKind::MacOs;
    let err =
        build_launch_plan(&req, &BTreeMap::new()).expect_err("Seatbelt cannot read the bundle");
    assert!(matches!(err, RunError::TrustBundle(_)), "{err}");
    assert!(err.to_string().starts_with("GRDR-RUN-0008"));
}
