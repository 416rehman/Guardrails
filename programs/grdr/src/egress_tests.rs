// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_wire::install_settings::InstallEndpoints;

use super::*;
use crate::egress_config::resolve_cli_egress_options;

fn cli_args(state_dir: Option<PathBuf>, isolated: bool) -> EgressCliArgs {
    EgressCliArgs {
        network_mode: None,
        isolated,
        state_dir,
        allow: Vec::new(),
        mirrors: Vec::new(),
        update_sources: Vec::new(),
        server: None,
        sinks: Vec::new(),
        updates: None,
        json: true,
    }
}

#[test]
fn isolated_mode_drops_defaults_and_enforces_allow_list() {
    let missing_base = std::env::temp_dir().join(format!(
        "grdr-egress-test-{}-nonexistent",
        std::process::id()
    ));
    let isolated_empty = evaluate_egress(&EgressEvalOptions {
        component: EgressComponent::Endpoint,
        network_mode: NetworkMode::Isolated,
        state_dir: Some(missing_base.join("case-empty")),
        allow_patterns: vec![],
        mirrors: vec![],
        update_sources: vec![],
        endpoints: InstallEndpoints::default(),
        server_origin: None,
        export_sinks: vec![],
        updates_enabled: true,
    })
    .unwrap();
    assert!(isolated_empty.destinations.is_empty());

    let rejected = evaluate_egress(&EgressEvalOptions {
        component: EgressComponent::Server,
        network_mode: NetworkMode::Isolated,
        state_dir: Some(missing_base.join("case-rejected")),
        allow_patterns: vec![".airgap.test".into()],
        mirrors: vec![],
        update_sources: vec![],
        endpoints: InstallEndpoints::default(),
        server_origin: None,
        export_sinks: vec!["https://siem.outside.example/ingest".into()],
        updates_enabled: false,
    });
    assert!(matches!(
        rejected,
        Err(EgressError::OutsideIsolatedAllowList { .. })
    ));

    let allowed = evaluate_egress(&EgressEvalOptions {
        component: EgressComponent::Server,
        network_mode: NetworkMode::Isolated,
        state_dir: Some(missing_base.join("case-allowed")),
        allow_patterns: vec![".airgap.test".into(), "10.77.0.0/16".into()],
        mirrors: vec!["https://mirror.airgap.test:8443".into()],
        update_sources: vec![],
        endpoints: InstallEndpoints::default(),
        server_origin: None,
        export_sinks: vec!["https://10.77.2.15:9000".into()],
        updates_enabled: false,
    })
    .unwrap();
    assert_eq!(allowed.destinations.len(), 2);
}

#[test]
fn cli_egress_reports_installed_dist_defaults_and_enforces_operator_dropins() {
    let dir = std::env::temp_dir().join(format!("grdr-egress-install-toml-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("config.d")).expect("create temp state dir");
    std::fs::write(
        dir.join("install.toml"),
        include_str!("../../../deploy/packaging/install.toml"),
    )
    .expect("write default install.toml");

    let standard = evaluate_egress(
        &resolve_cli_egress_options(cli_args(Some(dir.clone()), false)).expect("resolve standard"),
    )
    .expect("standard egress report");
    assert_eq!(standard.network_mode, NetworkMode::Standard);
    let update_hosts: Vec<&str> = standard
        .destinations
        .iter()
        .filter(|d| d.purpose == EgressPurpose::Update)
        .map(|d| d.destination.as_str())
        .collect();
    assert_eq!(
        update_hosts,
        vec!["416rehman.github.io", "github.com", "cdn.jsdelivr.net"]
    );
    assert!(standard.destinations.iter().any(|d| {
        d.purpose == EgressPurpose::Docs
            && d.config_key == "endpoints.docs_origin"
            && d.destination == "416rehman.github.io"
    }));

    let isolated = evaluate_egress(
        &resolve_cli_egress_options(cli_args(Some(dir.clone()), true)).expect("resolve isolated"),
    )
    .expect("isolated mode drops default install.toml origins");
    assert!(isolated.isolated);
    assert!(isolated.destinations.is_empty());

    let mut explicit_bad = cli_args(Some(dir.clone()), true);
    explicit_bad.update_sources = vec!["https://outside.example/updates".to_owned()];
    assert!(matches!(
        evaluate_egress(&resolve_cli_egress_options(explicit_bad).expect("resolve explicit")),
        Err(EgressError::OutsideIsolatedAllowList { .. })
    ));

    std::fs::write(
        dir.join("config.d/10-isolated.toml"),
        "[network]\nmode = \"isolated\"\n",
    )
    .expect("write isolated drop-in");
    let config_isolated = evaluate_egress(
        &resolve_cli_egress_options(cli_args(Some(dir.clone()), false))
            .expect("resolve drop-in isolated"),
    )
    .expect("drop-in network.mode=isolated drops shipped defaults");
    assert!(config_isolated.isolated);
    assert!(config_isolated.destinations.is_empty());

    std::fs::write(
        dir.join("config.d/15-allow.toml"),
        "[network]\nallow = [\"status.airgap.test\"]\n",
    )
    .expect("write allow drop-in");
    std::fs::write(
        dir.join("config.d/20-operator-endpoint.toml"),
        "[endpoints]\nstatus_origin = \"https://status.airgap.test\"\n",
    )
    .expect("write allowed operator status_origin drop-in");
    let status_only = evaluate_egress(
        &resolve_cli_egress_options(cli_args(Some(dir.clone()), false))
            .expect("resolve status-only operator endpoint"),
    )
    .expect("shipped default docs_origin must stay dropped when drop-in sets only status_origin");
    assert_eq!(status_only.destinations.len(), 1);
    assert_eq!(status_only.destinations[0].purpose, EgressPurpose::Status);
    assert_eq!(
        status_only.destinations[0].destination,
        "status.airgap.test"
    );

    std::fs::write(
        dir.join("config.d/25-operator-endpoint-unallowed.toml"),
        "[endpoints]\ndocs_origin = \"https://outside.example\"\n",
    )
    .expect("write unallowed operator endpoint drop-in");
    let op_ep_err = evaluate_egress(
        &resolve_cli_egress_options(cli_args(Some(dir.clone()), false))
            .expect("resolve operator endpoint"),
    )
    .expect_err("unallowed operator endpoint must fail closed");
    assert_eq!(op_ep_err.code(), CODE_CFG_ISOLATED_EGRESS_REJECTED);

    std::fs::write(dir.join("config.d/30-bad.toml"), "[broken\n").expect("write bad drop-in");
    let bad_err = resolve_cli_egress_options(cli_args(Some(dir.clone()), false))
        .expect_err("malformed drop-in fails closed");
    assert_eq!(bad_err.code(), CODE_CFG_MALFORMED_DESTINATION);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn host_port_parser_rejects_bad_ports_and_unicode_whitespace() {
    for bad in [
        "https://example.test:0",
        "https://example.test:+443",
        "https://[::1]:0",
        "https://[::1]:+443",
        "https://example.test\u{00a0}/x",
        "https://example.test\u{0085}/x",
    ] {
        let err = parse_endpoint_host_port(bad).expect_err("expected malformed destination");
        assert_eq!(err.code(), CODE_CFG_MALFORMED_DESTINATION, "{bad}");
    }
}
