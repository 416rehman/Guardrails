// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ports_testkit::transport_cases::{
    BACKEND_TRANSPORT_CASES, SSLROOTCERT_PLACEHOLDER, TEST_CA_PEM,
};

use super::{CheckOutcome, PreflightOptions, build_preflight_report};

/// Preflight must give the same verdict as server start-up (see `grdr-server` store tests).
#[test]
fn preflight_judges_shared_backend_transport_cases() {
    let base = std::env::temp_dir().join(format!(
        "grdr-preflight-transport-parity-{}-{}",
        std::process::id(),
        jiff::Timestamp::now().as_nanosecond()
    ));
    let object_store_dir = base.join("objects");
    std::fs::create_dir_all(&object_store_dir).unwrap();
    let ca_path = base.join("pinned-ca.pem");
    std::fs::write(&ca_path, TEST_CA_PEM).unwrap();
    let ca_path = ca_path.to_str().unwrap().to_owned();

    for case in BACKEND_TRANSPORT_CASES {
        let dsn = case.postgres_dsn.replace(SSLROOTCERT_PLACEHOLDER, &ca_path);
        let mut opts = PreflightOptions::for_profile(case.profile.as_str());
        opts.postgres_dsn = Some(&dsn);
        opts.boot_ca_pem = Some(TEST_CA_PEM);
        opts.nats_url = case.nats_url;
        opts.object_store_dir = Some(&object_store_dir);
        opts.object_store_endpoint = case.object_store_endpoint;
        let report = build_preflight_report(&opts);
        let failed: Vec<&str> = report
            .checks
            .iter()
            .filter(|check| check.outcome == CheckOutcome::Fail)
            .filter_map(|check| check.code.as_deref())
            .collect();
        let expected: Vec<&str> = case.expected_code.into_iter().collect();
        assert_eq!(failed, expected, "{case:?}: {:?}", report.checks);
    }
    let _ = std::fs::remove_dir_all(&base);
}
