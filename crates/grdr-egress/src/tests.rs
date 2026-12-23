// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, post};
use grdr_schema::limits::load_embedded_limits;

use super::*;
use crate::retry_after::{parse_retry_after, retry_after_from_headers};

fn allowing(ranges: &[&str]) -> EgressPolicy {
    EgressPolicy::for_org(&OrgEgressSettings {
        allowed_internal_ranges: ranges.iter().map(|r| (*r).to_owned()).collect(),
        ..OrgEgressSettings::default()
    })
    .expect("settings")
}

fn sock(ip: &str) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), 443)
}

#[test]
fn internal_destination_is_refused_by_default_and_accepted_once_allowed() {
    let strict = EgressPolicy::embedded().expect("policy");
    let onsite = allowing(&["10.20.0.0/16"]);
    for url in ["https://10.20.1.5/ingest", "http://10.20.1.5/ingest"] {
        assert!(matches!(
            validate_url(url, &strict),
            Err(EgressError::Denied(_))
        ));
        validate_url(url, &onsite).expect("allowed range");
    }
    assert!(validate_url("https://10.21.0.1/", &onsite).is_err());
    assert!(validate_host_port("10.20.1.5", 6514, &strict).is_err());
    assert_eq!(
        validate_host_port("10.20.1.5", 6514, &onsite).expect("syslog"),
        "10.20.1.5"
    );
    assert!(check_resolved(&[sock("10.20.9.9")], &strict).is_err());
    check_resolved(&[sock("10.20.9.9")], &onsite).expect("allowed");
    assert!(check_resolved(&[sock("10.20.9.9"), sock("10.30.0.1")], &onsite).is_err());
    assert!(plaintext_permitted(&[sock("10.20.9.9")], &onsite));
    assert!(!plaintext_permitted(&[sock("93.184.216.34")], &onsite));
}

#[test]
fn metadata_and_special_hosts_stay_refused_even_inside_allowed_ranges() {
    let wide = allowing(&["169.254.0.0/16", "127.0.0.0/8", "fc00::/7"]);
    for url in [
        "https://169.254.169.254/latest",
        "https://[::ffff:169.254.169.254]/",
        "https://[64:ff9b::a9fe:a9fe]/",
        "https://[fd00:ec2::254]/",
        "https://metadata.google.internal/",
        "https://0.0.0.0/",
    ] {
        assert!(validate_url(url, &wide).is_err(), "{url} must be refused");
    }
    let strict = EgressPolicy::embedded().expect("policy");
    for url in [
        "https://localhost/",
        "https://siem.corp.internal/",
        "https://2130706433/",
        "https://0x7f.0.0.1/",
        "https://[::1]/",
        "https://[2001:2::1]/",
        "https://user:pw@example.com/",
        "https://example.com/#frag",
        "http://example.com/",
        "ftp://example.com/",
        "https://bad_label.example.com/",
    ] {
        assert!(validate_url(url, &strict).is_err(), "{url} must be refused");
    }
    validate_url("https://siem.corp.internal/", &wide).expect("named on-site host");
    validate_url("https://hec.example.com:8088/services?x=1", &strict).expect("public");
}

#[test]
fn org_settings_are_held_inside_the_limits_bounds() {
    let limits = load_embedded_limits().expect("limits").egress.delivery;
    let base = EgressPolicy::from_limits(&limits);
    assert_eq!(
        base.request_timeout(),
        Duration::from_millis(limits.request_timeout_ms)
    );
    let tuned = base
        .clone()
        .with_org_settings(
            &OrgEgressSettings {
                request_timeout_ms: Some(limits.max_timeout_ms),
                smtp_timeout_ms: Some(limits.min_timeout_ms),
                ..OrgEgressSettings::default()
            },
            &limits,
        )
        .expect("in bounds");
    assert_eq!(
        tuned.request_timeout(),
        Duration::from_millis(limits.max_timeout_ms)
    );
    for bad in [
        OrgEgressSettings {
            request_timeout_ms: Some(limits.max_timeout_ms.saturating_add(1)),
            ..OrgEgressSettings::default()
        },
        OrgEgressSettings {
            smtp_timeout_ms: Some(limits.min_timeout_ms.saturating_sub(1)),
            ..OrgEgressSettings::default()
        },
        OrgEgressSettings {
            allowed_internal_ranges: vec!["0.0.0.0/0".to_owned()],
            ..OrgEgressSettings::default()
        },
        OrgEgressSettings {
            allowed_internal_ranges: vec!["8.8.8.0/24".to_owned()],
            ..OrgEgressSettings::default()
        },
        OrgEgressSettings {
            allowed_internal_ranges: vec!["not-a-cidr".to_owned()],
            ..OrgEgressSettings::default()
        },
        OrgEgressSettings {
            allowed_internal_ranges: vec!["10.0.0.0/8".to_owned(); 65],
            ..OrgEgressSettings::default()
        },
    ] {
        assert!(matches!(
            base.clone().with_org_settings(&bad, &limits),
            Err(EgressError::Settings(_))
        ));
    }
}

#[test]
fn allowed_ranges_cannot_cover_public_addresses_between_internal_ends() {
    for range in [
        "::/7",
        "::/96",
        "::ffff:0:0/96",
        "::ffff:10.0.0.0/104",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2001::/32",
        "2002::/16",
        "2002:a00::/24",
    ] {
        let err = EgressPolicy::for_org(&OrgEgressSettings {
            allowed_internal_ranges: vec![range.to_owned()],
            ..OrgEgressSettings::default()
        })
        .expect_err(range);
        assert!(
            matches!(&err, EgressError::Settings(m) if m.contains("reaches public")),
            "{range}: {err:?}"
        );
    }
    let ula = allowing(&["fc00::/7", "10.0.0.0/8"]);
    assert!(ula.allows_internal("fd00::1".parse().expect("ip")));
    assert!(plaintext_permitted(
        &[sock("fd12::5"), sock("10.1.2.3")],
        &ula
    ));
    for public in ["8.8.8.8", "2606:4700::1111", "::ffff:8.8.8.8"] {
        let ip: IpAddr = public.parse().expect("ip");
        assert!(!ula.allows_internal(ip), "{public}");
        assert!(!plaintext_permitted(&[SocketAddr::new(ip, 514)], &ula));
    }
    assert!(is_internal_ip("2001:2::1".parse().expect("ip")));
}

#[test]
fn host_constraints_and_dns_suffixes_match_whole_labels() {
    let constrained = EgressPolicy::embedded()
        .expect("policy")
        .with_host_constraints(vec!["acme.example".to_owned()]);
    validate_url("https://grc.acme.example/api", &constrained).expect("inside");
    assert!(validate_url("https://evilacme.example/", &constrained).is_err());
    assert!(matches_dns_suffix("a.b.example", ".b.example"));
    assert!(!matches_dns_suffix("ab.example", "b.example"));
    assert!(!is_valid_dns_suffix(""));
    assert!(!is_valid_dns_suffix("a..b"));

    let intersected = constrained
        .clone()
        .with_host_constraints(vec!["grc.acme.example".to_owned()]);
    assert_eq!(intersected.host_constraints(), ["grc.acme.example"]);
    validate_url("https://grc.acme.example/api", &intersected).expect("narrowed allowed");
    assert!(validate_url("https://other.acme.example/api", &intersected).is_err());

    let disjoint = constrained
        .clone()
        .with_host_constraints(vec!["other.example".to_owned()]);
    assert!(disjoint.host_constraints_blocked());
    assert!(validate_url("https://grc.acme.example/api", &disjoint).is_err());
    assert!(
        constrained
            .try_narrow_host_constraints(&["other.example".to_owned()])
            .is_err()
    );
}

#[test]
fn http_answers_map_to_one_delivery_outcome() {
    let resp = |status: u16| HttpResponse {
        http_status: status,
        retry_after_secs: Some(7),
        headers: BTreeMap::new(),
        body: b"nope".to_vec(),
    };
    assert!(matches!(
        DeliveryOutcome::from_http(&resp(204), 3),
        DeliveryOutcome::Delivered { bytes_sent: 3, .. }
    ));
    for status in [408, 425, 429, 503] {
        assert!(matches!(
            DeliveryOutcome::from_http(&resp(status), 3),
            DeliveryOutcome::RetryableFailure {
                retry_after_secs: Some(7),
                ..
            }
        ));
    }
    assert!(matches!(
        DeliveryOutcome::from_http(&resp(400), 3),
        DeliveryOutcome::DeadLetter {
            http_status: 400,
            ..
        }
    ));
}

async fn serve(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    addr
}

fn request(url: String) -> HttpRequest {
    HttpRequest {
        method: "POST".to_owned(),
        url,
        content_type: "application/json".to_owned(),
        headers: BTreeMap::from([("x-probe".to_owned(), "1".to_owned())]),
        body: b"{}".to_vec(),
    }
}

#[tokio::test]
async fn send_pins_refuses_redirects_and_caps_bodies() {
    let app = Router::new()
        .route(
            "/ok",
            post(|headers: HeaderMap| async move {
                let probe = headers.get("x-probe").is_some();
                (StatusCode::OK, if probe { "seen" } else { "missing" })
            }),
        )
        .route(
            "/redirect",
            post(|| async { (StatusCode::FOUND, [(header::LOCATION, "http://10.0.0.1/")]) }),
        )
        .route("/big", get(|| async { "x".repeat(64) }));
    let addr = serve(app).await;
    let strict = EgressPolicy::embedded().expect("policy");
    let local = allowing(&["127.0.0.0/8"]);

    assert!(matches!(
        send(&request(format!("http://{addr}/ok")), &strict).await,
        Err(EgressError::Denied(_))
    ));
    let ok = send(&request(format!("http://{addr}/ok")), &local)
        .await
        .expect("delivered");
    assert_eq!(ok.http_status, 200);
    assert_eq!(ok.body, b"seen");
    assert!(matches!(
        send(&request(format!("http://{addr}/redirect")), &local).await,
        Err(EgressError::Denied(_))
    ));

    let limits = load_embedded_limits().expect("limits").egress.delivery;
    let tiny = EgressPolicy::from_limits(&grdr_schema::limits::EgressDeliveryLimits {
        max_response_bytes: 8,
        ..limits.clone()
    })
    .with_org_settings(
        &OrgEgressSettings {
            allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
            ..OrgEgressSettings::default()
        },
        &limits,
    )
    .expect("settings");
    let mut get_big = request(format!("http://{addr}/big"));
    get_big.method = "GET".to_owned();
    assert!(matches!(
        send(&get_big, &tiny).await,
        Err(EgressError::ResponseRejected(_))
    ));

    let target = pin_url(&format!("http://{addr}/ok"), &local)
        .await
        .expect("pinned");
    assert!(matches!(
        send_pinned(&target, &request(format!("http://{addr}/other")), &local).await,
        Err(EgressError::InvalidRequest(_))
    ));
}

#[tokio::test]
async fn fips_provider_filters_unapproved_algorithms_and_enrolment_rejects_non_ca_anchor() {
    use grdr_wire::tls_fips::FipsStartupMode;

    let strict = rustls_provider_for_mode(FipsStartupMode::RequireValidated).expect("FIPS");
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

    let target = PinnedTarget {
        host: "guardrails.example".to_owned(),
        url: "https://guardrails.example:8443".parse().expect("url"),
        port: 8443,
        addrs: vec![SocketAddr::from(([198, 51, 100, 1], 8443))],
    };
    let non_ca = pem_cert(include_bytes!(
        "../../../programs/grdr-uplink/tests/fixtures/test-leaf.der"
    ));
    assert!(matches!(
        verify_enrolment(
            target,
            "enrol-tok",
            crate::EnrolmentTlsTrust {
                anchors: Some(&non_ca),
                spki_pins: &[],
            },
            Duration::from_secs(2),
            64 * 1024
        )
        .await,
        Err(EgressError::Settings(_))
    ));
}

#[test]
fn proxy_applies_to_respects_scheme_empty_values_and_no_proxy_rules() {
    let env_with = |pairs: &[(&str, &str)]| {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| map.get(key).cloned()
    };
    let fleet = url::Url::parse("https://fleet.corp.example:8443/v1").expect("url");
    let ip_url = url::Url::parse("https://10.20.1.5:8443/v1").expect("url");

    assert!(!crate::http::proxy_applies_to_with(&fleet, env_with(&[])));
    assert!(!crate::http::proxy_applies_to_with(
        &fleet,
        env_with(&[("HTTPS_PROXY", "   ")]),
    ));
    assert!(crate::http::proxy_applies_to_with(
        &fleet,
        env_with(&[("HTTPS_PROXY", "http://proxy.internal:8080")]),
    ));
    assert!(crate::http::proxy_applies_to_with(
        &fleet,
        env_with(&[("all_proxy", "http://proxy.internal:8080")]),
    ));
    assert!(!crate::http::proxy_applies_to_with(
        &fleet,
        env_with(&[
            ("HTTPS_PROXY", "http://proxy.internal:8080"),
            ("NO_PROXY", ".corp.example"),
        ]),
    ));
    assert!(crate::http::proxy_applies_to_with(
        &fleet,
        env_with(&[
            ("HTTPS_PROXY", "http://proxy.internal:8080"),
            ("NO_PROXY", "corp.example:9443"),
        ]),
    ));
    assert!(!crate::http::proxy_applies_to_with(
        &ip_url,
        env_with(&[
            ("HTTPS_PROXY", "http://proxy.internal:8080"),
            ("no_proxy", "10.20.0.0/16"),
        ]),
    ));
    assert!(!crate::http::proxy_applies_to_with(
        &fleet,
        env_with(&[
            ("HTTPS_PROXY", "http://proxy.internal:8080"),
            ("NO_PROXY", "*"),
        ]),
    ));
}

#[tokio::test]
async fn verify_enrolment_through_proxy_skips_local_dns_and_rejects_empty_direct_addrs() {
    use std::sync::Arc;

    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, KeyUsagePurpose,
    };
    use rustls::ServerConfig;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate().expect("ca key");
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("ca");
    let leaf_key = KeyPair::generate().expect("leaf key");
    let mut leaf_params =
        CertificateParams::new(vec!["no-local-dns.invalid".to_owned()]).expect("params");
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca).expect("cert");
    let ca_pem = ca.pem();
    let provider = crate::fips_rustls_provider().expect("provider");
    let tls_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("server config"),
    );

    let target = PinnedTarget {
        host: "no-local-dns.invalid".to_owned(),
        url: "https://no-local-dns.invalid:8443".parse().expect("url"),
        port: 8443,
        addrs: Vec::new(),
    };

    // Direct invocation with empty addrs fails closed before calling into unpinned DNS.
    let direct_err = crate::enrol_verify::verify_enrolment_with_proxy(
        target.clone(),
        "enrol-tok",
        EnrolmentTlsTrust {
            anchors: Some(&ca_pem),
            spki_pins: &[],
        },
        Duration::from_secs(2),
        64 * 1024,
        None,
    )
    .await;
    assert!(matches!(direct_err, Err(EgressError::Denied(_))));

    // Through an HTTP CONNECT tunnel, empty addrs succeeds without resolving the domain locally.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let proxy_port = listener.local_addr().expect("addr").port();
    let acceptor = TlsAcceptor::from(Arc::clone(&tls_cfg));
    let srv = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let mut connect_buf = vec![0u8; 2048];
        let n = tcp.read(&mut connect_buf).await.expect("read connect");
        let connect_head = String::from_utf8_lossy(connect_buf.get(..n).unwrap_or(&[]));
        assert!(
            connect_head.starts_with("CONNECT no-local-dns.invalid:8443 "),
            "unexpected CONNECT: {connect_head}"
        );
        tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .expect("write 200");
        tcp.flush().await.expect("flush");
        let mut tls_stream = acceptor.accept(tcp).await.expect("tls accept");
        let mut req_buf = vec![0u8; 2048];
        let m = tls_stream.read(&mut req_buf).await.expect("read req");
        assert!(m > 0);
        tls_stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .await
            .expect("write resp");
        tls_stream.shutdown().await.expect("shutdown");
    });

    let proxy = reqwest::Proxy::https(format!("http://127.0.0.1:{proxy_port}")).expect("proxy");
    let verdict = crate::enrol_verify::verify_enrolment_with_proxy(
        target,
        "enrol-tok",
        EnrolmentTlsTrust {
            anchors: Some(&ca_pem),
            spki_pins: &[],
        },
        Duration::from_secs(5),
        64 * 1024,
        Some(proxy),
    )
    .await
    .expect("proxied request completes");
    assert_eq!(verdict, EnrolmentVerdict::Refused(403));
    srv.await.expect("server join");

    let unavailable_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let unavailable_port = unavailable_listener.local_addr().expect("addr").port();
    let unavailable_acceptor = TlsAcceptor::from(tls_cfg);
    let unavailable_srv = tokio::spawn(async move {
        let (tcp, _) = unavailable_listener.accept().await.expect("accept");
        let mut tls_stream = unavailable_acceptor.accept(tcp).await.expect("tls accept");
        let mut req_buf = vec![0u8; 2048];
        let m = tls_stream.read(&mut req_buf).await.expect("read req");
        assert!(m > 0);
        tls_stream
            .write_all(
                b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            )
            .await
            .expect("write 503");
        tls_stream.shutdown().await.expect("shutdown");
    });
    let direct_target = PinnedTarget {
        host: "no-local-dns.invalid".to_owned(),
        url: format!("https://no-local-dns.invalid:{unavailable_port}")
            .parse()
            .expect("url"),
        port: unavailable_port,
        addrs: vec![SocketAddr::from(([127, 0, 0, 1], unavailable_port))],
    };
    let unavailable = crate::enrol_verify::verify_enrolment_with_proxy(
        direct_target,
        "enrol-tok",
        EnrolmentTlsTrust {
            anchors: Some(&ca_pem),
            spki_pins: &[],
        },
        Duration::from_secs(5),
        64 * 1024,
        None,
    )
    .await
    .expect("503 request completes");
    assert_eq!(unavailable, EnrolmentVerdict::Unavailable(503));
    unavailable_srv.await.expect("503 server join");
}

#[test]
fn custom_ca_pem_rejects_invalid_and_non_ca_inputs_and_defaults_to_none() {
    let base = EgressPolicy::embedded().expect("policy");
    assert!(base.tls_client_config().expect("default").is_none());
    assert!(matches!(
        base.clone().with_custom_ca_pem(b""),
        Err(EgressError::Settings(_))
    ));
    assert!(matches!(
        base.clone().with_custom_ca_pem(b"not a pem block"),
        Err(EgressError::Settings(_))
    ));
    assert!(matches!(
        base.clone()
            .with_custom_ca_pem(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",),
        Err(EgressError::Settings(_))
    ));
    let non_ca = pem_cert(include_bytes!(
        "../../../programs/grdr-uplink/tests/fixtures/test-leaf.der"
    ));
    assert!(matches!(
        base.clone().with_custom_ca_pem(non_ca.as_bytes()),
        Err(EgressError::Settings(_))
    ));
    let max_pem_bytes = usize::try_from(
        load_embedded_limits()
            .expect("limits")
            .server
            .tls
            .max_pem_bytes,
    )
    .expect("max_pem_bytes");
    let oversized = vec![b'A'; max_pem_bytes.saturating_add(1)];
    assert!(matches!(
        base.clone().with_custom_ca_pem(&oversized),
        Err(EgressError::Settings(_))
    ));

    let root_pem = pem_cert(include_bytes!(
        "../../../programs/grdr-uplink/tests/fixtures/test-root.der"
    ));
    let with_root = base
        .with_custom_ca_pem(root_pem.as_bytes())
        .expect("valid root CA");
    assert!(with_root.tls_client_config().expect("tls cfg").is_some());
}

#[tokio::test]
async fn connect_tls_and_https_send_trust_custom_ca_and_reject_without_it() {
    use std::sync::Arc;

    use rustls::ServerConfig;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    let root_pem = pem_cert(include_bytes!(
        "../../../programs/grdr-uplink/tests/fixtures/test-root.der"
    ));
    let leaf_der = include_bytes!("../../../programs/grdr-uplink/tests/fixtures/test-leaf.der");
    let leaf_key = include_bytes!("../../../programs/grdr-uplink/tests/fixtures/test-leaf.key.der");
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(crate::fips_rustls_provider().expect("fips"))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_der.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.to_vec())),
            )
            .expect("server cert"),
    );
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");

    let srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0_u8; 1024];
                    if let Ok(n) = tls.read(&mut buf).await
                        && n > 0
                        && buf.get(..n).is_some_and(|b| b.starts_with(b"POST "))
                    {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                            .await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
        }
    });

    let untrusted = allowing(&["127.0.0.0/8"]);
    let trusted = untrusted
        .clone()
        .with_custom_ca_pem(root_pem.as_bytes())
        .expect("custom CA");
    let sock = pin_host_port("127.0.0.1", addr.port(), &untrusted, Duration::from_secs(2))
        .await
        .expect("pin");

    let tcp1 = connect_tcp(&sock, Duration::from_secs(2))
        .await
        .expect("tcp1");
    let untrusted_tls = connect_tls(&sock, tcp1, None, Duration::from_secs(2)).await;
    assert!(matches!(untrusted_tls, Err(EgressError::Transient(_))));

    let tcp2 = connect_tcp(&sock, Duration::from_secs(2))
        .await
        .expect("tcp2");
    let custom_cfg = trusted.tls_client_config().expect("cfg");
    let mut tls2 = connect_tls(&sock, tcp2, custom_cfg, Duration::from_secs(2))
        .await
        .expect("trusted TLS");
    tls2.write_all(b"PING\n").await.expect("write");
    tls2.shutdown().await.expect("close_notify");

    let url = format!("https://127.0.0.1:{}/hook", addr.port());
    assert!(matches!(
        send(&request(url.clone()), &untrusted).await,
        Err(EgressError::Transient(_))
    ));
    let ok = send(&request(url), &trusted)
        .await
        .expect("https send with custom CA");
    assert_eq!(ok.http_status, 200);
    assert_eq!(ok.body, b"ok");
    srv.abort();
}

fn pem_cert(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(der.len().div_ceil(3).saturating_mul(4));
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    format!("-----BEGIN CERTIFICATE-----\n{out}\n-----END CERTIFICATE-----\n")
}

#[test]
fn retry_after_accepts_seconds_and_http_dates() {
    let now = httpdate::parse_http_date("Sun, 06 Nov 1994 08:49:07 GMT").expect("http date");
    assert_eq!(parse_retry_after("2", now), Some(2));
    assert_eq!(parse_retry_after(" \t120\t ", now), Some(120));
    assert_eq!(
        parse_retry_after("999999999999999999999999", now),
        Some(u64::MAX)
    );
    assert_eq!(
        parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT", now),
        Some(30)
    );
    assert_eq!(
        parse_retry_after("Sunday, 06-Nov-94 08:49:37 GMT", now),
        Some(30)
    );
    assert_eq!(parse_retry_after("Sun Nov  6 08:49:37 1994", now), Some(30));
    assert_eq!(
        parse_retry_after("Sun, 06 Nov 1994 08:00:00 GMT", now),
        Some(0),
        "a date in the past means retry now"
    );
    assert_eq!(
        parse_retry_after("Sun, 06 Nov 1994 08:49:37 +0000", now),
        None
    );
    assert_eq!(
        parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT (comment)", now),
        None
    );
    assert_eq!(parse_retry_after(&"9".repeat(129), now), None);
    assert_eq!(parse_retry_after("\u{00a0}2", now), None);
    assert_eq!(parse_retry_after("soon", now), None);
    assert_eq!(parse_retry_after("+5", now), None);
    assert_eq!(parse_retry_after("-5", now), None);
    assert_eq!(parse_retry_after("", now), None);
}

#[test]
fn retry_after_rejects_duplicates_and_uses_date_header() {
    let fallback = httpdate::parse_http_date("Sun, 06 Nov 1994 08:00:00 GMT").expect("fallback");
    let mut dup = HeaderMap::new();
    dup.append(header::RETRY_AFTER, "2".parse().expect("header"));
    dup.append(header::RETRY_AFTER, "5".parse().expect("header"));
    assert_eq!(retry_after_from_headers(&dup, fallback), None);

    let mut dated = HeaderMap::new();
    dated.insert(
        header::DATE,
        "Sun, 06 Nov 1994 08:49:07 GMT".parse().expect("date"),
    );
    dated.insert(
        header::RETRY_AFTER,
        "Sun, 06 Nov 1994 08:49:37 GMT".parse().expect("retry"),
    );
    assert_eq!(retry_after_from_headers(&dated, fallback), Some(30));

    let mut dup_date = dated;
    dup_date.append(
        header::DATE,
        "Sun, 06 Nov 1994 08:49:07 GMT".parse().expect("date"),
    );
    assert_eq!(
        retry_after_from_headers(&dup_date, fallback),
        Some(2977),
        "duplicate Date falls back to local now"
    );
}

#[tokio::test]
async fn send_reads_retry_after_from_a_date_header() {
    let at = httpdate::fmt_http_date(
        std::time::SystemTime::now()
            .checked_add(Duration::from_secs(90))
            .expect("later"),
    );
    let app = Router::new().route(
        "/busy",
        post(move || {
            let at = at.clone();
            async move { (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, at)]) }
        }),
    );
    let addr = serve(app).await;
    let policy = allowing(&["127.0.0.0/8"]);
    let resp = send(&request(format!("http://{addr}/busy")), &policy)
        .await
        .expect("sent");
    let wait = resp.retry_after_secs.expect("a wait");
    assert!((60..=90).contains(&wait), "waited {wait}");
}
