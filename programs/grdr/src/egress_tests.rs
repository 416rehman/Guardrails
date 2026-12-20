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
fn cli_egress_reports_installed_dist_defaults_and_drops_them_when_isolated() {
    let dir = std::env::temp_dir().join(format!("grdr-egress-install-toml-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp state dir");
    std::fs::write(
        dir.join("install.toml"),
        include_str!("../../../deploy/packaging/install.toml"),
    )
    .expect("write default install.toml");

    let standard = evaluate_egress(&resolve_cli_egress_options(cli_args(
        Some(dir.clone()),
        false,
    )))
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
        vec!["416rehman.github.io", "github.com", "cdn.jsdelivr.net",]
    );
    assert!(standard.destinations.iter().any(|d| {
        d.purpose == EgressPurpose::Docs
            && d.config_key == "endpoints.docs_origin"
            && d.destination == "416rehman.github.io"
    }));

    let isolated = evaluate_egress(&resolve_cli_egress_options(cli_args(
        Some(dir.clone()),
        true,
    )))
    .expect("isolated mode drops default install.toml origins");
    assert!(isolated.isolated);
    assert!(isolated.destinations.is_empty());

    let mut explicit_bad = cli_args(Some(dir.clone()), true);
    explicit_bad.update_sources = vec!["https://outside.example/updates".to_owned()];
    assert!(matches!(
        evaluate_egress(&resolve_cli_egress_options(explicit_bad)),
        Err(EgressError::OutsideIsolatedAllowList { .. })
    ));

    std::fs::write(
        dir.join("install.toml"),
        concat!(
            "[network]\nmode = \"isolated\"\n",
            "[updates]\nchannel = \"beta\"\nsources = [\"https://updates.partner.example/tuf\"]\n",
            "[endpoints]\ndocs_origin = \"https://docs.partner.example\"\n",
        ),
    )
    .expect("write isolated install.toml");
    let config_isolated = evaluate_egress(&resolve_cli_egress_options(cli_args(
        Some(dir.clone()),
        false,
    )))
    .expect("install.toml network.mode=isolated drops defaults");
    assert!(config_isolated.isolated);
    assert!(config_isolated.destinations.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}
