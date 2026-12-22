// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use grdr_crypto::FipsStartupMode;
use grdr_egress::PinnedTarget;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, create_private_dir_all, open_nofollow_file, set_private_file_mode,
};
use grdr_wire::enrolment_file::{ENROLMENT_CREDENTIAL_HEADER, ENROLMENT_VERIFY_PATH};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertifiedIssuer, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::auth::ServerSecurityConfig;
use crate::routes;
use crate::store::{AppState, StorageBackend};
use crate::tls_listener::{Transport, server_crypto_provider};

pub(crate) const HOST: &str = "localhost";
const TENANT_RPC: &str = "/grdr.api.activity.v1alpha1.SessionService/ListSessions";

fn private_test_base_dir() -> PathBuf {
    #[cfg(unix)]
    {
        for key in ["XDG_RUNTIME_DIR", "HOME"] {
            if let Some(val) = std::env::var_os(key) {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute()
                    && grdr_peer_os::fs_open::check_no_ancestor_symlinks(&candidate).is_ok()
                    && grdr_peer_os::fs_open::open_nofollow_dir(&candidate)
                        .and_then(|dir| {
                            grdr_peer_os::fs_open::verify_open_dir_trust(&dir, &candidate, false)
                        })
                        .is_ok()
                {
                    return candidate;
                }
            }
        }
    }
    #[cfg(windows)]
    {
        for key in ["LOCALAPPDATA", "USERPROFILE"] {
            if let Some(val) = std::env::var_os(key) {
                let candidate = PathBuf::from(val);
                if candidate.is_absolute() && candidate.is_dir() {
                    return candidate;
                }
            }
        }
    }
    std::env::temp_dir()
}

pub(crate) struct TestFiles(PathBuf);

impl TestFiles {
    pub(crate) fn new() -> Self {
        let dir = private_test_base_dir().join(format!("grdr-tls-{}", uuid::Uuid::now_v7()));
        create_private_dir_all(&dir).expect("private test directory");
        Self(dir)
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub(crate) fn write(&self, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        let mut file = open_nofollow_file(&path, OpenNofollowAccess::TruncateCreate, 0o600)
            .expect("open private test PEM");
        set_private_file_mode(&file).expect("restrict test PEM");
        file.write_all(content.as_ref()).expect("write test PEM");
        file.sync_all().expect("sync test PEM");
        path
    }
}

impl Drop for TestFiles {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn issuer(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().expect("CA key")).expect("CA cert")
}

pub(crate) fn leaf(
    issuer: &CertifiedIssuer<'_, KeyPair>,
    host: &str,
    usage: ExtendedKeyUsagePurpose,
) -> (Certificate, KeyPair) {
    let mut params = CertificateParams::new(vec![host.into()]).expect("test SAN");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![usage];
    let key = KeyPair::generate().expect("leaf key");
    (params.signed_by(&key, issuer).expect("leaf cert"), key)
}

pub(crate) async fn bind() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test listener");
    let address = listener.local_addr().expect("test address");
    (listener, address)
}

pub(crate) async fn open_tls(address: SocketAddr, roots: &RootCertStore) -> TlsStream<TcpStream> {
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_root_certificates(roots.clone())
    .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from(HOST).expect("server name"),
            TcpStream::connect(address).await.expect("TCP"),
        )
        .await
        .expect("TLS")
}

async fn get_status(stream: &mut BufReader<TlsStream<TcpStream>>) {
    stream
        .get_mut()
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("send HTTP request");
    let mut line = String::new();
    stream.read_line(&mut line).await.expect("status line");
    assert!(line.starts_with("HTTP/1.1 204 "));
    while line != "\r\n" {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.expect("header"), 0);
    }
}

fn cert_client(ca: &CertifiedIssuer<'_, KeyPair>) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .tls_certs_only(
            [reqwest::Certificate::from_pem(ca.pem().as_bytes()).expect("client roots")],
        )
}

#[test]
fn plaintext_requires_local_address_and_complete_absence_of_tls_settings() {
    let local = "127.0.0.1:8443".parse().expect("address");
    for nonlocal in ["0.0.0.0:8443", "192.168.1.2:8443", "[::]:8443"] {
        assert!(
            Transport::configure(
                nonlocal.parse().expect("address"),
                None,
                None,
                None,
                None,
                None,
                FipsStartupMode::BestEffort,
            )
            .is_err()
        );
    }
    assert!(matches!(
        Transport::configure(
            local,
            None,
            None,
            None,
            None,
            None,
            FipsStartupMode::BestEffort
        ),
        Ok(Transport::LoopbackHttp)
    ));
    assert!(
        Transport::configure(
            local,
            Some("cert.pem".into()),
            None,
            None,
            None,
            None,
            FipsStartupMode::BestEffort,
        )
        .is_err()
    );
    assert!(
        Transport::configure(
            local,
            None,
            None,
            Some("ca.pem".as_ref()),
            None,
            None,
            FipsStartupMode::BestEffort,
        )
        .is_err()
    );
}

#[tokio::test]
async fn reload_requires_a_matching_pair_and_keeps_established_connections() {
    let files = TestFiles::new();
    let ca = issuer("rotation CA");
    let (old, old_key) = leaf(&ca, HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let (new, new_key) = leaf(&ca, HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let mut expired = CertificateParams::new(vec![HOST.into()]).expect("test SAN");
    expired.not_before = rcgen::date_time_ymd(1999, 1, 1);
    expired.not_after = rcgen::date_time_ymd(2000, 1, 1);
    let expired = expired.signed_by(&new_key, &ca).expect("expired leaf");
    let cert_path = files.write("tls.crt", old.pem());
    let key_path = files.write("tls.key", old_key.serialize_pem());
    let (tcp, address) = bind().await;
    let transport = Transport::configure(
        address,
        Some(cert_path),
        Some(key_path),
        None,
        Some(ServerName::try_from(HOST).expect("server name")),
        None,
        FipsStartupMode::BestEffort,
    )
    .expect("TLS");
    let app = Router::new().route("/", get(|| async { StatusCode::NO_CONTENT }));
    let serve = tokio::spawn(transport.serve(tcp, app, "rotation", std::future::pending()));
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).expect("root store");
    let mut established = BufReader::new(open_tls(address, &roots).await);
    get_status(&mut established).await;

    files.write("tls.crt", new.pem());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let rejected = open_tls(address, &roots).await;
    assert_eq!(
        rejected
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first()),
        Some(old.der())
    );

    files.write("tls.crt", expired.pem());
    files.write("tls.key", new_key.serialize_pem());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let still_valid = open_tls(address, &roots).await;
    assert_eq!(
        still_valid
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first()),
        Some(old.der())
    );

    let wrong_name = CertificateParams::new(vec!["other.example".into()])
        .expect("test SAN")
        .signed_by(&new_key, &ca)
        .expect("wrong server name");
    files.write("tls.crt", wrong_name.pem());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let still_valid = open_tls(address, &roots).await;
    assert_eq!(
        still_valid
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first()),
        Some(old.der())
    );

    files.write("tls.crt", new.pem());
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let replacement = open_tls(address, &roots).await;
            if replacement
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                == Some(new.der())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("certificate rotated");
    get_status(&mut established).await;
    serve.abort();
}

#[tokio::test]
async fn https_keeps_operator_mtls_and_enrolment_credentials_in_their_realms() {
    let files = TestFiles::new();
    let ca = issuer("server CA");
    let client_ca = issuer("Operator client CA");
    let client_ca_path = files.write("client-ca.pem", client_ca.pem());
    let (console_tcp, console_addr) = bind().await;
    let (operator_tcp, operator_addr) = bind().await;
    let (console_cert, console_key) = leaf(&ca, HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let (operator_cert, operator_key) = leaf(&ca, HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let console_transport = Transport::configure(
        console_addr,
        Some(files.write("console.pem", console_cert.pem())),
        Some(files.write("console-key.pem", console_key.serialize_pem())),
        None,
        None,
        None,
        FipsStartupMode::BestEffort,
    )
    .expect("Console HTTPS");
    let operator_transport = Transport::configure(
        operator_addr,
        Some(files.write("operator.pem", operator_cert.pem())),
        Some(files.write("operator-key.pem", operator_key.serialize_pem())),
        Some(&client_ca_path),
        None,
        None,
        FipsStartupMode::BestEffort,
    )
    .expect("Operator mTLS");

    let state = AppState::init(StorageBackend::Memory, false)
        .expect("initial state")
        .with_placed_fleet_key();
    state
        .register_bootstrap_deployment_key("enrolment-test-token")
        .expect("bootstrap enrolment key");
    let fleet_root = state.trusted_keys()[0].clone();
    let deployment_id = state.fleet_replies.deployment_id().to_owned();
    let security = ServerSecurityConfig {
        api_token: Some("console-test-token".into()),
        operator_token: Some("operator-test-token".into()),
        enroll_token: Some("enrolment-test-token".into()),
        ..Default::default()
    };
    let console = routes::build_console_router_with_security(state.clone(), None, security.clone());
    let operator = routes::build_operator_router_with_security(state, None, security);
    let console_task = tokio::spawn(console_transport.serve(
        console_tcp,
        console,
        "console",
        std::future::pending(),
    ));
    let operator_task = tokio::spawn(operator_transport.serve(
        operator_tcp,
        operator,
        "operator",
        std::future::pending(),
    ));
    let console_url = format!("https://{HOST}:{}", console_addr.port());
    let operator_url = format!("https://{HOST}:{}", operator_addr.port());
    let no_client_cert = cert_client(&ca).build().expect("HTTPS client");
    let url = format!("{console_url}{ENROLMENT_VERIFY_PATH}");
    let target = PinnedTarget {
        url: console_url.parse().expect("Console origin"),
        host: HOST.into(),
        port: console_addr.port(),
        addrs: vec![console_addr],
    };
    let verify = |roots: String| {
        let target = target.clone();
        async move {
            grdr_egress::verify_enrolment(
                target,
                "enrolment-test-token",
                grdr_egress::EnrolmentTlsTrust {
                    anchors: Some(&roots),
                    spki_pins: &[],
                },
                Duration::from_secs(5),
                64 * 1024,
            )
            .await
        }
    };
    let grdr_egress::EnrolmentVerdict::Offered(signed) =
        verify(ca.pem()).await.expect("trusted enrolment")
    else {
        panic!("an active enrolment key receives a signed offer");
    };
    let offer = signed.verify(&fleet_root).expect("signed by the fleet key");
    assert_eq!(offer.deployment_id, deployment_id);
    assert_eq!(offer.org_id, crate::store::organisation_tests::FIXTURE_ID);
    assert!(verify(client_ca.pem()).await.is_err());
    let tls12 = cert_client(&ca)
        .max_tls_version(reqwest::tls::Version::TLS_1_2)
        .build()
        .expect("TLS 1.2 client");
    assert!(tls12.post(&url).send().await.is_err());
    let wrong_ca = cert_client(&client_ca).build().expect("other trust store");
    assert!(wrong_ca.post(&url).send().await.is_err());
    let wrong_name = format!(
        "https://127.0.0.1:{}{ENROLMENT_VERIFY_PATH}",
        console_addr.port()
    );
    assert!(no_client_cert.post(wrong_name).send().await.is_err());
    for (credential, status) in [
        ("enrolment-test-token", StatusCode::OK),
        ("console-test-token", StatusCode::UNAUTHORIZED),
        ("operator-test-token", StatusCode::UNAUTHORIZED),
        ("", StatusCode::UNAUTHORIZED),
    ] {
        let reply = no_client_cert
            .post(&url)
            .header(ENROLMENT_CREDENTIAL_HEADER, credential)
            .send()
            .await
            .expect("console HTTPS");
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[reqwest::header::CACHE_CONTROL], "no-store");
    }
    let duplicate = no_client_cert
        .post(&url)
        .header(ENROLMENT_CREDENTIAL_HEADER, "enrolment-test-token")
        .header(ENROLMENT_CREDENTIAL_HEADER, "enrolment-test-token")
        .send()
        .await
        .expect("Console HTTPS");
    assert_eq!(duplicate.status(), StatusCode::UNAUTHORIZED);
    let tenant_on_console = no_client_cert
        .post(format!("{console_url}{TENANT_RPC}"))
        .bearer_auth("console-test-token")
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("Console HTTPS");
    assert_eq!(tenant_on_console.status(), StatusCode::OK);
    let cross_tenant = no_client_cert
        .post(format!(
            "{console_url}/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance"
        ))
        .bearer_auth("console-test-token")
        .json(&serde_json::json!({
            "org_id": "org-other",
            "local_agi_id": "agi_other"
        }))
        .send()
        .await
        .expect("Console HTTPS");
    assert_eq!(cross_tenant.status(), StatusCode::FORBIDDEN);
    for token in ["enrolment-test-token", "operator-test-token"] {
        let denied = no_client_cert
            .post(format!("{console_url}{TENANT_RPC}"))
            .bearer_auth(token)
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("Console HTTPS");
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    }

    let operator_rpc =
        format!("{operator_url}/grdr.operator.v1alpha1.OperatorService/GetOperatorState");
    let call_operator = |client: reqwest::Client, token: &'static str| {
        client
            .post(&operator_rpc)
            .bearer_auth(token)
            .json(&serde_json::json!({}))
            .send()
    };
    assert!(
        call_operator(no_client_cert, "operator-test-token")
            .await
            .is_err()
    );

    let client_for = |issuer| {
        let (cert, key) = leaf(issuer, "client", ExtendedKeyUsagePurpose::ClientAuth);
        let pem = format!("{}{}", cert.pem(), key.serialize_pem());
        let identity = reqwest::Identity::from_pem(pem.as_bytes()).expect("client identity");
        cert_client(&ca)
            .identity(identity)
            .build()
            .expect("mTLS client")
    };
    assert!(
        call_operator(client_for(&ca), "operator-test-token")
            .await
            .is_err()
    );
    let trusted_client = client_for(&client_ca);
    for token in ["console-test-token", "enrolment-test-token"] {
        let denied = call_operator(trusted_client.clone(), token)
            .await
            .expect("authenticated TLS");
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    }
    let enrol_on_operator = trusted_client
        .post(format!("{operator_url}{ENROLMENT_VERIFY_PATH}"))
        .header(ENROLMENT_CREDENTIAL_HEADER, "enrolment-test-token")
        .send()
        .await
        .expect("Operator mTLS");
    assert_eq!(enrol_on_operator.status(), StatusCode::NOT_FOUND);
    let tenant_on_operator = trusted_client
        .post(format!("{operator_url}{TENANT_RPC}"))
        .bearer_auth("operator-test-token")
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("Operator mTLS");
    assert_eq!(tenant_on_operator.status(), StatusCode::NOT_FOUND);
    let allowed = call_operator(trusted_client, "operator-test-token")
        .await
        .expect("authenticated TLS");
    assert_eq!(allowed.status(), StatusCode::OK);
    console_task.abort();
    operator_task.abort();
}

#[tokio::test]
async fn enrolment_credential_verification_is_disabled_on_loopback_http() {
    let (tcp, address) = bind().await;
    let state = AppState::init(StorageBackend::Memory, false)
        .expect("initial state")
        .with_placed_fleet_key();
    let security = ServerSecurityConfig {
        enroll_token: Some("enrolment-test-token".into()),
        ..Default::default()
    };
    let router = routes::build_console_router_with_security(state, None, security);
    let serve = tokio::spawn(Transport::LoopbackHttp.serve(
        tcp,
        router,
        "development",
        std::future::pending(),
    ));
    let reply = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("HTTP client")
        .post(format!("http://{address}{ENROLMENT_VERIFY_PATH}"))
        .header("x-forwarded-proto", "https")
        .header(ENROLMENT_CREDENTIAL_HEADER, "enrolment-test-token")
        .send()
        .await
        .expect("Console HTTP");
    assert_eq!(reply.status(), StatusCode::NOT_FOUND);
    serve.abort();
}

#[test]
fn empty_and_leaf_operator_client_ca_bundles_fail_closed() {
    let files = TestFiles::new();
    let ca = issuer("operator-test CA");
    let (op_cert, op_key) = leaf(&ca, HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let cert_path = files.write("op.pem", op_cert.pem());
    let key_path = files.write("op-key.pem", op_key.serialize_pem());
    let empty_ca = files.write("empty-ca.pem", "");
    let comment_ca = files.write("comment-ca.pem", "# no certificates here\n");
    let leaf_as_ca = files.write("leaf-ca.pem", op_cert.pem());
    let addr = "127.0.0.1:44444".parse().expect("address");
    for bad_ca in [&empty_ca, &comment_ca, &leaf_as_ca] {
        assert!(
            Transport::configure(
                addr,
                Some(cert_path.clone()),
                Some(key_path.clone()),
                Some(bad_ca),
                None,
                None,
                FipsStartupMode::BestEffort,
            )
            .is_err(),
            "expected rejection for {}",
            bad_ca.display()
        );
    }
}

#[tokio::test]
async fn fips_require_validated_strips_non_fips_ciphers_and_kx_groups() {
    let strict = server_crypto_provider(FipsStartupMode::RequireValidated)
        .expect("strict FIPS TLS provider");
    assert!(
        !strict
            .cipher_suites
            .iter()
            .any(|s| s.suite() == rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
    );
    assert!(
        !strict
            .kx_groups
            .iter()
            .any(|k| k.name() == rustls::NamedGroup::X25519)
    );
    assert!(!strict.cipher_suites.is_empty());
    assert!(!strict.kx_groups.is_empty());

    let files = TestFiles::new();
    let ca = issuer("FIPS TLS CA");
    let (site_cert, site_key) = leaf(&ca, HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let (tcp, address) = bind().await;
    let transport = Transport::configure(
        address,
        Some(files.write("fips-site.pem", site_cert.pem())),
        Some(files.write("fips-site.key", site_key.serialize_pem())),
        None,
        Some(ServerName::try_from(HOST).expect("server name")),
        None,
        FipsStartupMode::RequireValidated,
    )
    .expect("strict FIPS HTTPS transport");
    let app = Router::new().route("/", get(|| async { "ok" }));
    let server = tokio::spawn(transport.serve(tcp, app, "console", std::future::pending()));

    let mut non_fips_provider = rustls::crypto::aws_lc_rs::default_provider();
    non_fips_provider
        .cipher_suites
        .retain(|s| s.suite() == rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    non_fips_provider
        .kx_groups
        .retain(|k| k.name() == rustls::NamedGroup::X25519);

    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).expect("CA root");
    let non_fips_cfg = ClientConfig::builder_with_provider(Arc::new(non_fips_provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(non_fips_cfg));
    let tcp_stream = tokio::net::TcpStream::connect(address).await.expect("tcp");
    assert!(
        connector
            .connect(ServerName::try_from(HOST).expect("name"), tcp_stream)
            .await
            .is_err(),
        "strict FIPS server must reject ChaCha20/X25519-only client"
    );

    let ok_client = cert_client(&ca)
        .resolve(HOST, address)
        .build()
        .expect("FIPS-compatible client");
    let resp = ok_client
        .get(format!("https://{HOST}:{}/", address.port()))
        .send()
        .await
        .expect("FIPS TLS GET");
    assert_eq!(resp.status(), StatusCode::OK);
    server.abort();
}

#[tokio::test]
async fn operator_client_ca_rotation_reloads_and_keeps_valid_config_on_bad_ca() {
    let files = TestFiles::new();
    let server_ca = issuer("Operator server CA");
    let client_ca_1 = issuer("Operator client CA v1");
    let client_ca_2 = issuer("Operator client CA v2");
    let (op_cert, op_key) = leaf(&server_ca, HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let ca_path = files.write("op-client-ca.pem", client_ca_1.pem());
    let (tcp, address) = bind().await;
    let transport = Transport::configure(
        address,
        Some(files.write("op-srv.pem", op_cert.pem())),
        Some(files.write("op-srv.key", op_key.serialize_pem())),
        Some(&ca_path),
        None,
        None,
        FipsStartupMode::BestEffort,
    )
    .expect("Operator mTLS");
    let app = Router::new().route("/", get(|| async { "ok" }));
    let server = tokio::spawn(transport.serve(tcp, app, "operator", std::future::pending()));
    let url = format!("https://{HOST}:{}/", address.port());

    let client_with = |client_ca: &CertifiedIssuer<'_, KeyPair>| {
        let (cert, key) = leaf(client_ca, "ops", ExtendedKeyUsagePurpose::ClientAuth);
        let pem = format!("{}{}", cert.pem(), key.serialize_pem());
        let identity = reqwest::Identity::from_pem(pem.as_bytes()).expect("client identity");
        cert_client(&server_ca)
            .resolve(HOST, address)
            .identity(identity)
            .build()
            .expect("client")
    };
    let c1 = client_with(&client_ca_1);
    let c2 = client_with(&client_ca_2);
    assert_eq!(
        c1.get(&url).send().await.expect("c1").status(),
        StatusCode::OK
    );
    assert!(c2.get(&url).send().await.is_err());

    files.write("op-client-ca.pem", "");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        c1.get(&url).send().await.expect("c1 kept").status(),
        StatusCode::OK
    );

    files.write("op-client-ca.pem", client_ca_2.pem());
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        c2.get(&url).send().await.expect("c2 rotated").status(),
        StatusCode::OK
    );
    assert!(
        client_with(&client_ca_1).get(&url).send().await.is_err(),
        "new handshakes with rotated-out client CA must be rejected"
    );
    server.abort();
}

#[tokio::test]
async fn omitted_extensions_and_bad_intermediate_chains_fail_closed() {
    let files = TestFiles::new();
    let root = issuer("Root CA");
    let addr = "127.0.0.1:8443".parse().expect("address");
    let host_name = Some(ServerName::try_from(HOST).expect("server name"));

    let mut no_eku = CertificateParams::new(vec![HOST.into()]).expect("SAN");
    no_eku.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let k1 = KeyPair::generate().expect("k1");
    let c1 = no_eku.signed_by(&k1, &root).expect("c1");
    assert!(
        Transport::configure(
            addr,
            Some(files.write("no-eku.pem", c1.pem())),
            Some(files.write("no-eku.key", k1.serialize_pem())),
            None,
            host_name.clone(),
            None,
            FipsStartupMode::BestEffort,
        )
        .is_err()
    );

    let mut no_ku = CertificateParams::new(vec![HOST.into()]).expect("SAN");
    no_ku.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let k2 = KeyPair::generate().expect("k2");
    let c2 = no_ku.signed_by(&k2, &root).expect("c2");
    assert!(
        Transport::configure(
            addr,
            Some(files.write("no-ku.pem", c2.pem())),
            Some(files.write("no-ku.key", k2.serialize_pem())),
            None,
            host_name.clone(),
            None,
            FipsStartupMode::BestEffort,
        )
        .is_err()
    );

    let (valid_cert, valid_key) = leaf(&root, HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let mut ca_no_ku = CertificateParams::default();
    ca_no_ku.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let ca_no_ku_cert = ca_no_ku
        .self_signed(&KeyPair::generate().expect("k"))
        .expect("ca");
    assert!(
        Transport::configure(
            addr,
            Some(files.write("valid.pem", valid_cert.pem())),
            Some(files.write("valid.key", valid_key.serialize_pem())),
            Some(&files.write("ca-no-ku.pem", ca_no_ku_cert.pem())),
            host_name.clone(),
            None,
            FipsStartupMode::BestEffort,
        )
        .is_err()
    );

    let mut int_params = CertificateParams::default();
    int_params
        .distinguished_name
        .push(DnType::CommonName, "Intermediate CA");
    int_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    int_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let int_key = KeyPair::generate().expect("int key");
    let int_issuer = CertifiedIssuer::signed_by(int_params, int_key, &root).expect("int CA");
    let (chain_leaf, chain_key) = leaf(&int_issuer, HOST, ExtendedKeyUsagePurpose::ServerAuth);

    let forged_chain = format!("{}{}", chain_leaf.pem(), issuer("Unrelated CA").pem());
    assert!(
        Transport::configure(
            addr,
            Some(files.write("forged-chain.pem", forged_chain)),
            Some(files.write("forged-chain.key", chain_key.serialize_pem())),
            None,
            host_name.clone(),
            None,
            FipsStartupMode::BestEffort,
        )
        .is_err()
    );

    let good_chain = format!("{}{}", chain_leaf.pem(), int_issuer.pem());
    let (tcp, bound) = bind().await;
    let transport = Transport::configure(
        bound,
        Some(files.write("good-chain.pem", good_chain)),
        Some(files.write("good-chain.key", chain_key.serialize_pem())),
        None,
        host_name,
        None,
        FipsStartupMode::BestEffort,
    )
    .expect("valid leaf + intermediate chain");
    let app = Router::new().route("/", get(|| async { StatusCode::NO_CONTENT }));
    let serve = tokio::spawn(transport.serve(tcp, app, "chain", std::future::pending()));
    let mut roots = RootCertStore::empty();
    roots.add(root.der().clone()).expect("root");
    let mut client = BufReader::new(open_tls(bound, &roots).await);
    get_status(&mut client).await;
    serve.abort();
}

#[tokio::test]
async fn enrolment_verify_enforces_per_ip_rate_limit_over_https() {
    let files = TestFiles::new();
    let ca = issuer("Rate Limit CA");
    let (cert, key) = leaf(&ca, HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let (tcp, addr) = bind().await;
    let transport = Transport::configure(
        addr,
        Some(files.write("rl.pem", cert.pem())),
        Some(files.write("rl.key", key.serialize_pem())),
        None,
        None,
        None,
        FipsStartupMode::BestEffort,
    )
    .expect("HTTPS");
    let state = AppState::init(StorageBackend::Memory, false)
        .expect("state")
        .with_placed_fleet_key();
    let limit = state.limits.server.enrolment.verify_rate_per_min_per_ip;
    let security = ServerSecurityConfig {
        enroll_token: Some("enrolment-test-token".into()),
        ..Default::default()
    };
    let console = routes::build_console_router_with_security(state, None, security);
    let server = tokio::spawn(transport.serve(tcp, console, "console", std::future::pending()));
    let client = cert_client(&ca).build().expect("client");
    let url = format!("https://{HOST}:{}{ENROLMENT_VERIFY_PATH}", addr.port());

    for _ in 0..limit {
        let resp = client
            .post(&url)
            .header(ENROLMENT_CREDENTIAL_HEADER, "wrong-guess")
            .send()
            .await
            .expect("request");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let blocked = client
        .post(&url)
        .header(ENROLMENT_CREDENTIAL_HEADER, "enrolment-test-token")
        .send()
        .await
        .expect("throttled request");
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    server.abort();
}

#[test]
fn boot_rejects_bad_public_url_operator_tls_without_host_and_traversal_in_toml() {
    use clap::Parser as _;

    let files = TestFiles::new();
    let ca = issuer("Boot CA");
    let (cert, key) = leaf(&ca, HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let cert_p = files.write("srv.pem", cert.pem());
    let key_p = files.write("srv.key", key.serialize_pem());

    let bad_url_args = crate::Args::parse_from([
        "grdr-server",
        "--public-url",
        "not a valid url",
        "--tls-cert-file",
        cert_p.to_str().expect("utf8"),
        "--tls-key-file",
        key_p.to_str().expect("utf8"),
    ]);
    assert!(bad_url_args.boot.resolve(&|_| None).is_err());

    let no_op_host = crate::Args::parse_from([
        "grdr-server",
        "--operator-tls-cert-file",
        cert_p.to_str().expect("utf8"),
        "--operator-tls-key-file",
        key_p.to_str().expect("utf8"),
    ]);
    assert!(
        no_op_host
            .boot
            .resolve(&|_| None)
            .expect("parses pairs")
            .validate_server_support()
            .is_err()
    );

    let toml_path = files.write(
        "server.toml",
        "[tls]\ncert_file = \"../escape.pem\"\nkey_file = \"key.pem\"\n",
    );
    let cfg_args =
        crate::Args::parse_from(["grdr-server", "--config", toml_path.to_str().expect("utf8")]);
    assert!(cfg_args.boot.resolve(&|_| None).is_err());

    let sub_toml = files.0.join("nested/server.toml");
    grdr_peer_os::fs_open::create_private_dir_all(sub_toml.parent().expect("parent"))
        .expect("private subdir");
    let sub_cert = files.write("nested/cert.pem", cert.pem());
    let sub_key = files.write("nested/key.pem", key.serialize_pem());
    let _ = (sub_cert, sub_key);
    let sub_toml = files.write(
        "nested/server.toml",
        "[server.api]\nlisten = \"127.0.0.1:8443\"\n[tls]\ncert_file = \"cert.pem\"\nkey_file = \"key.pem\"\n",
    );
    let sub_args =
        crate::Args::parse_from(["grdr-server", "--config", sub_toml.to_str().expect("utf8")]);
    let boot = sub_args
        .boot
        .resolve(&|_| None)
        .expect("relative subpaths resolve against parent");
    assert!(matches!(
        boot.tls.server,
        grdr_server_config::ServerTlsConfig::KeyPair { ref cert_file, .. } if cert_file.is_absolute()
    ));
}

#[test]
fn tampered_self_signed_leaf_cert_fails_validation() {
    let mut params = CertificateParams::new([HOST.to_owned()]).expect("params");
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().expect("key");
    let cert = params.self_signed(&key).expect("self-signed");
    let mut tampered = cert.der().as_ref().to_vec();
    let last = tampered.len().saturating_sub(1);
    tampered[last] ^= 0x01;
    let provider =
        crate::tls_listener::server_crypto_provider(FipsStartupMode::BestEffort).expect("provider");
    let bad = vec![rustls_pki_types::CertificateDer::from(tampered)];
    assert!(
        crate::tls_verify::validate_server_chain(
            &bad,
            Some(&ServerName::try_from(HOST.to_owned()).expect("name")),
            None,
            &provider,
        )
        .is_err()
    );

    let console_name = ServerName::try_from("console.example.invalid".to_owned()).expect("name");
    let operator_name = ServerName::try_from("ops.example.invalid".to_owned()).expect("name");
    let wildcard_params = CertificateParams::new(vec!["*.example.invalid".into()]).expect("params");
    let mut wildcard = wildcard_params;
    wildcard.is_ca = IsCa::NoCa;
    wildcard.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    wildcard.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let w_key = KeyPair::generate().expect("key");
    let w_cert = wildcard.self_signed(&w_key).expect("wildcard");
    let w_chain = vec![w_cert.der().clone()];
    assert!(
        crate::tls_verify::validate_server_chain(
            &w_chain,
            Some(&console_name),
            Some(&operator_name),
            &provider,
        )
        .is_err(),
        "wildcard leaf cert covering both planes must be rejected (D-70)"
    );

    let mut dual = CertificateParams::new(vec![
        "console.example.invalid".into(),
        "ops.example.invalid".into(),
    ])
    .expect("params");
    dual.is_ca = IsCa::NoCa;
    dual.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    dual.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let d_cert = dual.self_signed(&w_key).expect("dual SAN");
    let d_chain = vec![d_cert.der().clone()];
    assert!(
        crate::tls_verify::validate_server_chain(
            &d_chain,
            Some(&console_name),
            Some(&operator_name),
            &provider,
        )
        .is_err(),
        "dual-SAN leaf cert covering both planes must be rejected (D-70)"
    );

    let mut split = CertificateParams::new(vec!["console.example.invalid".into()]).expect("params");
    split.is_ca = IsCa::NoCa;
    split.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    split.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let s_cert = split.self_signed(&w_key).expect("split SAN");
    assert!(
        crate::tls_verify::validate_server_chain(
            &[s_cert.der().clone()],
            Some(&console_name),
            Some(&operator_name),
            &provider,
        )
        .is_ok()
    );
}

#[test]
fn projected_secret_symlinks_resolve_while_other_leaf_symlinks_fail() {
    let files = TestFiles::new();
    let ca = issuer("K8s CA");
    let (cert, _) = leaf(&ca, HOST, ExtendedKeyUsagePurpose::ServerAuth);
    let ts_dir = files.0.join("..2026_12_04");
    grdr_peer_os::fs_open::create_private_dir_all(&ts_dir).expect("ts_dir");
    let real_cert = files.write("..2026_12_04/tls.crt", cert.pem());
    let link_data = files.0.join("..data");
    let link_cert = files.0.join("tls.crt");
    let link_bad = files.0.join("bad.crt");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("..2026_12_04", &link_data).expect("symlink ..data");
        std::os::unix::fs::symlink("..data/tls.crt", &link_cert).expect("symlink tls.crt");
        std::os::unix::fs::symlink(&real_cert, &link_bad).expect("symlink bad.crt");
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir("..2026_12_04", &link_data).is_err()
            || std::os::windows::fs::symlink_file("..data/tls.crt", &link_cert).is_err()
            || std::os::windows::fs::symlink_file(&real_cert, &link_bad).is_err()
        {
            return;
        }
    }

    let loaded = crate::tls_verify::read_pem_verified(&link_cert, 65_536, false)
        .expect("projected Secret leaf symlink should succeed");
    assert_eq!(loaded.as_slice(), cert.pem().as_bytes());
    assert!(
        crate::tls_verify::read_pem_verified(&link_bad, 65_536, false).is_err(),
        "non-projected leaf symlink must fail closed"
    );
}
