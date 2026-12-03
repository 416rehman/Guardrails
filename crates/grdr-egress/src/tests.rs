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
    for status in [408, 429, 503] {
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
