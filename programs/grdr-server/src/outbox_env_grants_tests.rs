// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use grdr_ports::OrgId;

use super::super::OutboxWorker;
use super::super::bootstrap::open_journal_and_store;
use super::super::dispatch::OutboxDestinationSpec;
use super::super::reliability_tests::CapturedLog;
use super::super::secrets::{
    CODE_OUTBOX_ENV_SECRET_DENIED, SecretStores, resolve_destination_secrets,
};
use super::{EnvSecretGrants, EnvSecretSource};
use crate::store::{AppState, StorageBackend};

/// A variable every test process has, so no test has to set one.
const SHARED_VARIABLE: &str = "PATH";

fn org(id: &str) -> OrgId {
    OrgId::new(id).expect("org")
}

fn grants_for(variable: &str, organisations: &[&str]) -> EnvSecretGrants {
    EnvSecretGrants::parse(
        &serde_json::json!({"grants": [{"variable": variable, "organisations": organisations}]})
            .to_string(),
    )
    .expect("grants")
}

fn destination_using_env(key: &str) -> OutboxDestinationSpec {
    serde_json::from_value(serde_json::json!({
        "destination_id": "siem",
        "endpoint_url": "https://sink.example",
        "host_constraints": [],
        "paused": false,
        "sink_kind": {
            "kind": "splunk_hec",
            "auth": {"scheme": "bearer", "secret_ref": {"key": key, "store": "env"}},
            "index": "main"
        }
    }))
    .expect("spec")
}

fn worker_with(grants: EnvSecretGrants) -> OutboxWorker {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let (journal, store) = open_journal_and_store(&StorageBackend::Memory).expect("store");
    let mut worker = OutboxWorker::new(
        "env-grants".to_owned(),
        journal,
        Arc::new(store),
        state.signing_key.clone(),
    )
    .expect("worker");
    worker.env_grants = grants;
    worker
}

fn stores(grants: &EnvSecretGrants) -> SecretStores<'_> {
    SecretStores {
        keystore: None,
        openbao: None,
        env_grants: grants,
    }
}

#[test]
fn registration_refuses_a_variable_the_operator_gave_to_another_organisation() {
    let worker = worker_with(grants_for(SHARED_VARIABLE, &["org_b"]));
    let (org_a, org_b) = (org("org_a"), org("org_b"));

    let refused = worker
        .register_destination(&org_a, destination_using_env(SHARED_VARIABLE))
        .expect_err("a variable granted to org_b");
    assert_eq!(refused.code, CODE_OUTBOX_ENV_SECRET_DENIED);
    assert!(
        !refused
            .message
            .contains(&std::env::var(SHARED_VARIABLE).expect("PATH"))
    );
    assert!(!worker.has_configured_destination(&org_a, "siem"));
    assert!(worker.store.load_destinations().expect("saved").is_empty());

    worker
        .register_destination(&org_b, destination_using_env(SHARED_VARIABLE))
        .expect("the granted organisation");
    worker
        .register_destination(&org_a, destination_using_env("TOKEN"))
        .expect("an organisation's own prefixed variable");
}

#[tokio::test(flavor = "current_thread")]
async fn a_granted_variable_resolves_for_its_organisation_and_a_denied_one_logs_no_value() {
    let grants = grants_for(SHARED_VARIABLE, &["org_a"]);
    let value = std::env::var(SHARED_VARIABLE).expect("PATH");
    let messages = CapturedLog::default();
    let capture = messages.clone();
    let _logging = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || capture.clone())
            .finish(),
    );
    let resolve = |id: &'static str| {
        let (grants, spec) = (&grants, destination_using_env(SHARED_VARIABLE));
        async move {
            resolve_destination_secrets(stores(grants), &org(id), &spec, &BTreeMap::new()).await
        }
    };

    assert_eq!(resolve("org_a").await.get(SHARED_VARIABLE), Some(&value));
    assert!(resolve("org_b").await.is_empty());

    let log = String::from_utf8_lossy(&messages.0.lock().expect("log")).into_owned();
    assert!(log.contains(CODE_OUTBOX_ENV_SECRET_DENIED), "{log}");
    assert!(!log.contains(&value));
}

#[test]
fn a_key_that_names_no_shared_variable_is_the_organisations_own() {
    let grants = grants_for(SHARED_VARIABLE, &["org_a"]);
    let (org_a, org_b) = (org("org_a"), org("org_b"));
    assert_eq!(
        grants.source(&org_a, "token"),
        EnvSecretSource::Variable(grdr_server_config::outbox_keystore::env_secret_name(
            &org_a, "token"
        ))
    );
    assert_ne!(
        grants.source(&org_a, "token"),
        grants.source(&org_b, "token")
    );
    assert_eq!(
        grants.source(&org_b, &SHARED_VARIABLE.to_ascii_lowercase()),
        EnvSecretSource::NotGranted
    );
}

#[test]
fn a_grants_file_that_could_hand_out_server_settings_or_nothing_is_refused() {
    let refused = |grant: serde_json::Value| {
        EnvSecretGrants::parse(&serde_json::json!({"grants": [grant]}).to_string()).is_err()
    };
    assert!(refused(
        serde_json::json!({"variable": "GRDR_OPENBAO_TOKEN", "organisations": ["org_a"]})
    ));
    assert!(refused(
        serde_json::json!({"variable": "grdr_outbox_secret_x", "organisations": ["org_a"]})
    ));
    assert!(refused(
        serde_json::json!({"variable": "1SIEM_TOKEN", "organisations": ["org_a"]})
    ));
    assert!(refused(
        serde_json::json!({"variable": "SIEM-TOKEN", "organisations": ["org_a"]})
    ));
    assert!(refused(
        serde_json::json!({"variable": "", "organisations": ["org_a"]})
    ));
    assert!(refused(
        serde_json::json!({"variable": "SIEM_TOKEN", "organisations": []})
    ));
    assert!(refused(
        serde_json::json!({"variable": "SIEM_TOKEN", "organisations": ["bad org"]})
    ));
    assert!(refused(
        serde_json::json!({"variable": "SIEM_TOKEN", "organisations": ["org_a"], "extra": 1})
    ));
    assert!(
        EnvSecretGrants::parse(
            r#"{"grants":[{"variable":"SIEM_TOKEN","organisations":["org_a"]},{"variable":"siem_token","organisations":["org_b"]}]}"#
        )
        .is_err()
    );
    assert!(EnvSecretGrants::parse("{}").is_ok());
}
