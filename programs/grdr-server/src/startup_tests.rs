// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::SocketAddr;

use grdr_ports::operator_namespaces::BFF_OPERATOR_REALM;
use zeroize::Zeroizing;

use crate::auth::{
    AuthPlane, ConfirmAssertion, PrincipalIdentity, PrincipalKind, ServerSecurityConfig,
};
use crate::listeners::ListenAddress;
use crate::store::kv::Expect;
use crate::store::{AppState, StorageBackend};

use super::{
    IntegrationScope, SignIn, check_credentials, console_origin, follow_bound_console,
    has_credential, prepare_integrations, prepare_integrations_for, prepare_runtime_services,
};

const LOOPBACK: &str = "127.0.0.1:8443";
const NETWORK: &str = "192.0.2.1:8443";

#[derive(Clone, Copy)]
enum Credential {
    None,
    Token,
    Principal,
}

fn security(console: Credential, operator: Credential) -> ServerSecurityConfig {
    let mut security = ServerSecurityConfig::default();
    for (plane, credential) in [
        (AuthPlane::Console, console),
        (AuthPlane::Operator, operator),
    ] {
        match (plane, credential) {
            (_, Credential::None) => {}
            (AuthPlane::Console, Credential::Token) => security.api_token = Some("c".into()),
            (_, Credential::Token) => security.operator_token = Some("o".into()),
            (_, Credential::Principal) => {
                security.principal_token_hashes.insert(
                    format!("{plane:?}"),
                    PrincipalIdentity {
                        principal_id: "usr_a".into(),
                        tenant_id: "org-default".into(),
                        plane,
                        kind: PrincipalKind::Person,
                        roles: crate::access::all_builtin_roles(match plane {
                            AuthPlane::Console => grdr_schema::access::Realm::Console,
                            AuthPlane::Operator | AuthPlane::Device => {
                                grdr_schema::access::Realm::Operator
                            }
                        }),
                        assurance: ConfirmAssertion::None,
                    },
                );
            }
        }
    }
    security
}

#[test]
fn a_credential_counts_only_for_its_own_plane() {
    for credential in [Credential::Token, Credential::Principal] {
        let console = security(credential, Credential::None);
        assert!(has_credential(&console, AuthPlane::Console));
        assert!(!has_credential(&console, AuthPlane::Operator));
        let operator = security(Credential::None, credential);
        assert!(has_credential(&operator, AuthPlane::Operator));
        assert!(!has_credential(&operator, AuthPlane::Console));
    }
}

#[test]
fn the_console_needs_a_credential_a_sign_in_or_the_launch_link() {
    let cases = [
        (Credential::None, false, false, false),
        (Credential::None, false, true, true),
        (Credential::None, true, false, true),
        (Credential::Token, false, false, true),
        (Credential::Principal, false, false, true),
    ];
    for (credential, sign_in, allows_launch, allowed) in cases {
        let result = check_credentials(
            &security(credential, Credential::Token),
            SignIn {
                console: sign_in,
                operator: false,
            },
            allows_launch,
            LOOPBACK.parse::<SocketAddr>().unwrap(),
        );
        assert_eq!(result.is_ok(), allowed);
    }
}

#[test]
fn an_operator_listener_off_loopback_needs_a_credential_or_a_sign_in() {
    let cases = [
        (Credential::None, false, LOOPBACK, true),
        (Credential::None, false, NETWORK, false),
        (Credential::None, true, NETWORK, true),
        (Credential::Token, false, NETWORK, true),
        (Credential::Principal, false, NETWORK, true),
    ];
    for (credential, sign_in, operator_address, allowed) in cases {
        let result = check_credentials(
            &security(Credential::Token, credential),
            SignIn {
                console: false,
                operator: sign_in,
            },
            false,
            operator_address.parse::<SocketAddr>().unwrap(),
        );
        assert_eq!(result.is_ok(), allowed);
    }
}

#[test]
fn a_shared_server_reads_its_outbox_key_before_any_port_opens() {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-startup-outbox-key-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
    state.backend = StorageBackend::Ha {
        postgres_dsn: Zeroizing::new(String::new()),
        operator_postgres_dsn: Zeroizing::new(String::new()),
        lake: grdr_server_config::ClusterLake::Dir(dir.clone()),
        state_dir: dir.clone(),
    };
    let key_file = dir.join("outbox.key");
    state.outbox_key_file = Some(key_file.clone());
    let missing = state.outbox_inputs(false).err().unwrap();
    assert!(missing.message.contains("key file"), "{}", missing.message);
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(&key_file, &[7; 32]).unwrap();
    assert!(state.outbox_inputs(false).unwrap().is_some());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn only_an_origin_taken_from_the_listen_follows_the_bound_address() {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-startup-origin-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let auth_path = dir.join("browser-auth.json");
    std::fs::write(&auth_path, r#"{"console":{"origin":"http://[::1]:8787"}}"#).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let boot = |public_url: Option<&str>| {
        let mut settings = grdr_server_config::BootSettings::load(
            None,
            &|_| None,
            &crate::boot_config::verify_boot_file_trust,
        )
        .unwrap();
        if let Some(url) = public_url {
            settings.set("server.public_url", url).unwrap();
        }
        settings.resolve().unwrap()
    };
    let listen = |addrs: &[&str]| {
        ListenAddress::new(
            "localhost:8787",
            addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
        )
        .unwrap()
    };
    let app = AppState::init(StorageBackend::Memory, false).unwrap();
    let operator: SocketAddr = "127.0.0.1:44444".parse().unwrap();
    let both = listen(&["[::1]:8787", "127.0.0.1:8787"]);
    let realms = |file: Option<&std::path::Path>, listen: &ListenAddress| {
        crate::bff::config::load(
            &app,
            file,
            grdr_ports::ProfileKind::Embedded,
            listen.addr(),
            operator,
            true,
        )
        .unwrap()
    };

    let configured = realms(Some(&auth_path), &both);
    for public_url in [None, Some("http://[::1]:8787")] {
        let origin = console_origin(&configured, &boot(public_url), &both).unwrap();
        assert_eq!(origin.url, "http://[::1]:8787");
        assert!(!origin.follows_listen);
    }

    let origin = console_origin(
        &realms(None, &both),
        &boot(Some("http://[::1]:8787")),
        &both,
    )
    .unwrap();
    assert!(!origin.follows_listen);
    let loopback = listen(&["127.0.0.1:8787"]);
    let origin = console_origin(&realms(None, &loopback), &boot(None), &loopback).unwrap();
    assert_eq!(origin.url, "http://127.0.0.1:8787");
    assert!(origin.follows_listen);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_listen_name_bound_on_a_later_address_moves_its_issuer_and_launch_link_there() {
    let boot = grdr_server_config::BootSettings::load(
        None,
        &|_| None,
        &crate::boot_config::verify_boot_file_trust,
    )
    .unwrap()
    .resolve()
    .unwrap();
    let listen = ListenAddress::new(
        "localhost:8787",
        vec![
            "[::1]:8787".parse().unwrap(),
            "127.0.0.1:8787".parse().unwrap(),
        ],
    )
    .unwrap();
    let app = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut browser = crate::bff::config::load(
        &app,
        None,
        grdr_ports::ProfileKind::Embedded,
        listen.addr(),
        "127.0.0.1:44444".parse().unwrap(),
        true,
    )
    .unwrap();
    let origin = console_origin(&browser, &boot, &listen).unwrap();
    assert_eq!(origin.url, "http://[::1]:8787");
    assert!(origin.follows_listen);
    let fallback: SocketAddr = "127.0.0.1:8787".parse().unwrap();

    let issuer = follow_bound_console(
        &mut browser,
        &boot,
        origin.follows_listen,
        listen.addr(),
        fallback,
    )
    .unwrap()
    .unwrap();
    assert_eq!(issuer, "http://127.0.0.1:8787");
    let (_, link) = crate::console_launch::ConsoleLaunch::prepare_for_server(
        fallback,
        crate::console_launch::LaunchCode::new(&app.limits.server.rest).unwrap(),
        None,
        browser.console.clone(),
    )
    .unwrap();
    assert!(link.starts_with(&format!("{issuer}/")), "{}", link.as_str());

    assert_eq!(
        follow_bound_console(&mut browser, &boot, true, fallback, fallback).unwrap(),
        None
    );
}

/// Opens the server state kept in `dir` with an Operator listener that issues the bootstrap
/// credential, as each start of the same server does.
fn open_bootstrap_server(dir: &std::path::Path) -> (AppState, crate::bff::config::Listeners) {
    let auth_path = dir.join("browser-auth.json");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &auth_path,
        br#"{"operator":{"origin":"https://operator.localhost","bootstrap":true}}"#,
    )
    .unwrap();
    let state = AppState::init(StorageBackend::Disk(dir.join("state")), false).unwrap();
    let browser = crate::bff::config::load(
        &state,
        Some(&auth_path),
        grdr_ports::ProfileKind::Embedded,
        LOOPBACK.parse().unwrap(),
        "127.0.0.1:44444".parse().unwrap(),
        false,
    )
    .unwrap();
    (state, browser)
}

#[tokio::test]
async fn a_start_that_fails_after_bind_still_issues_a_bootstrap_token_on_restart() {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-startup-bootstrap-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let (credentials, tenant) = ("device_credentials", crate::auth::DEFAULT_TENANT);
    let (state, browser) = open_bootstrap_server(&dir);
    let operator = browser.operator.as_deref();
    let integrations = prepare_integrations(&state, operator, Some("enrol-token-878")).unwrap();
    // A record that becomes unreadable after the pre-bind check refuses the start after bind.
    state
        .kv
        .put(credentials, tenant, Expect::Absent, &"unreadable")
        .unwrap();

    let failed =
        prepare_runtime_services(&state, operator, Some("enrol-token-878"), integrations).await;
    assert!(failed.is_err());
    assert!(
        state
            .operator_kv
            .get::<serde_json::Value>(BFF_OPERATOR_REALM, "bootstrap")
            .unwrap()
            .is_none()
    );
    state.kv.delete(credentials, tenant).unwrap();
    drop(browser);
    drop(state);

    let (state, browser) = open_bootstrap_server(&dir);
    let operator = browser.operator.as_deref();
    let Some(crate::bff::Notice::File { path, .. }) = prepare_runtime_services(
        &state,
        operator,
        Some("enrol-token-878"),
        prepare_integrations(&state, operator, Some("enrol-token-878")).unwrap(),
    )
    .await
    .unwrap()
    .bootstrap_notice
    else {
        panic!("the restarted start writes the token to its file");
    };
    let token = std::fs::read_to_string(path).unwrap();
    let stored = state
        .operator_kv
        .get::<serde_json::Value>(BFF_OPERATOR_REALM, "bootstrap")
        .unwrap()
        .unwrap()
        .value;
    assert_eq!(
        stored["Available"]["digest"],
        grdr_crypto::sha256_hex(token.as_bytes())
    );
    assert_eq!(
        state
            .deployment_keys(crate::auth::DEFAULT_TENANT)
            .unwrap()
            .len(),
        1
    );
    drop(browser);
    drop(state);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn an_unreadable_bootstrap_record_refuses_the_start_before_bind_writing_nothing() {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-startup-bootstrap-record-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let (state, browser) = open_bootstrap_server(&dir);
    let operator = browser.operator.as_deref();
    state
        .operator_kv
        .put(
            BFF_OPERATOR_REALM,
            "bootstrap",
            Expect::Absent,
            &"unreadable",
        )
        .unwrap();

    let outbox_db = dir
        .join("state")
        .join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    assert!(prepare_integrations(&state, operator, None).is_err());
    assert!(!outbox_db.exists());

    state
        .operator_kv
        .delete(BFF_OPERATOR_REALM, "bootstrap")
        .unwrap();
    // The refused start loaded no hook, so the next attempt can still load them.
    prepare_integrations(&state, operator, None).unwrap();
    assert!(outbox_db.exists());
    drop(browser);
    drop(state);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn an_unreadable_device_credentials_record_refuses_the_start_before_bind_writing_nothing() {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-startup-device-credentials-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let (credentials, tenant) = ("device_credentials", crate::auth::DEFAULT_TENANT);
    let (state, browser) = open_bootstrap_server(&dir);
    let operator = browser.operator.as_deref();
    state
        .kv
        .put(credentials, tenant, Expect::Absent, &"unreadable")
        .unwrap();

    let outbox_db = dir
        .join("state")
        .join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    assert!(prepare_integrations(&state, operator, Some("enrol-token-878")).is_err());
    assert!(!outbox_db.exists());

    state.kv.delete(credentials, tenant).unwrap();
    prepare_integrations(&state, operator, Some("enrol-token-878")).unwrap();
    assert!(outbox_db.exists());
    drop(browser);
    drop(state);
    std::fs::remove_dir_all(&dir).unwrap();
}

fn declared_poller() -> crate::pollers::PollerSourceSpec {
    crate::pollers::PollerSourceSpec {
        organisation_id: crate::auth::DEFAULT_TENANT.to_owned(),
        source_id: "registry-feed".to_owned(),
        kind: crate::pollers::PollerKind::McpRegistry,
        endpoint_url: "https://registry.example/v0/servers".to_owned(),
        secret_ref: None,
        cursor_param: "cursor".to_owned(),
        host_constraints: Vec::new(),
        interval_secs: 60,
        paused: false,
    }
}

fn running_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// Prepares and, when that succeeds, starts the runtime services of a fresh server with one
/// declared poller source, returning the server and how many tasks the attempt spawned.
async fn start_with_a_poller(bootstrap_readable: bool) -> (AppState, bool, usize) {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-startup-workers-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let auth_path = dir.join("browser-auth.json");
    grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
        &auth_path,
        br#"{"operator":{"origin":"https://operator.localhost","bootstrap":true}}"#,
    )
    .unwrap();
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
    state.ephemeral_outbox = true;
    let browser = crate::bff::config::load(
        &state,
        Some(&auth_path),
        grdr_ports::ProfileKind::Embedded,
        LOOPBACK.parse().unwrap(),
        "127.0.0.1:44444".parse().unwrap(),
        false,
    )
    .unwrap();
    let mut integrations = prepare_integrations(&state, browser.operator.as_deref(), None).unwrap();
    // A record that becomes unreadable after the check before bind refuses the start after it.
    if !bootstrap_readable {
        state
            .operator_kv
            .put(
                BFF_OPERATOR_REALM,
                "bootstrap",
                Expect::Absent,
                &"unreadable",
            )
            .unwrap();
    }
    integrations.poller_sources.push(declared_poller());
    let idle = running_tasks();

    let prepared =
        prepare_runtime_services(&state, browser.operator.as_deref(), None, integrations).await;
    let started = prepared.is_ok();
    if let Ok(services) = prepared {
        services.start(
            &state,
            &crate::targets::TaskStarter::new(
                std::sync::Arc::new(
                    crate::targets::Selection::resolve(&crate::targets::TargetChoice::All, &[])
                        .unwrap(),
                ),
                None,
            ),
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
    (state, started, running_tasks().saturating_sub(idle))
}

#[tokio::test]
async fn a_start_refused_at_the_bootstrap_token_starts_no_worker() {
    let (state, started, spawned) = start_with_a_poller(false).await;
    assert!(!started);
    assert_eq!(spawned, 0);
    let worker = crate::store::outbox::OutboxWorker::for_app_state(&state).unwrap();
    assert!(
        !worker
            .loop_started
            .load(std::sync::atomic::Ordering::SeqCst)
    );

    // The outbox loop, the certificate pin gate, the ceiling sync, the expired apply reaper,
    // the GitOps sweep, support retention, the poller and the intel mirror.
    let (_, started, spawned) = start_with_a_poller(true).await;
    assert!(started);
    assert_eq!(spawned, 8);
}

fn scope_loading_only_the_intel_mirror(load_intel_mirror: bool) -> IntegrationScope {
    IntegrationScope {
        check_operator_bootstrap: false,
        check_device_credentials: false,
        load_pollers: false,
        load_hooks_and_callbacks: false,
        load_intel_mirror,
        open_outbox: false,
    }
}

#[test]
fn the_intel_mirror_loads_only_where_its_target_runs() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let load = |scope| prepare_integrations_for(&state, None, None, scope).unwrap();

    assert!(
        load(scope_loading_only_the_intel_mirror(true))
            .intel_mirror
            .is_some()
    );
    assert!(
        load(scope_loading_only_the_intel_mirror(false))
            .intel_mirror
            .is_none()
    );
}

struct FakeSeedStore {
    seed: std::sync::Mutex<Option<String>>,
    fail_organisations: std::sync::atomic::AtomicBool,
}

impl FakeSeedStore {
    fn new() -> Self {
        Self {
            seed: std::sync::Mutex::new(None),
            fail_organisations: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl crate::store::outbox::store::SharedMetadata for FakeSeedStore {
    fn outbox_delivery_signer(
        &self,
        seal: &grdr_rel_postgres::OutboxSeal,
    ) -> Result<grdr_crypto::SigningKeypair, grdr_model::CodedError> {
        let candidate = seal.seal_new_signer()?;
        let stored = {
            let mut guard = self.seed.lock().unwrap();
            guard.get_or_insert(candidate).clone()
        };
        seal.open_signer(&stored)
    }

    fn outbox_organisations(&self) -> Result<Vec<grdr_ports::OrgId>, grdr_model::CodedError> {
        if self
            .fail_organisations
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(grdr_model::CodedError::new(
                grdr_model::error::CODE_STORE_IO,
                "injected shared metadata failure",
                "Retry",
            ));
        }
        Ok(Vec::new())
    }

    fn outbox_metadata(
        &self,
        _ctx: &grdr_ports::SingleCtx,
        _kind: grdr_rel_postgres::OutboxMetadataKind,
    ) -> Result<Vec<String>, grdr_model::CodedError> {
        Ok(Vec::new())
    }
}

#[test]
fn a_replica_with_another_shared_outbox_key_is_refused_before_bind() {
    use std::sync::Arc;

    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-startup-shared-key-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let pg = Arc::new(grdr_rel_postgres::PostgresRelationalStore::open_offline().unwrap());
    let seed_store = Arc::new(FakeSeedStore::new());

    let replica_state = |stem: &str, key: [u8; 32]| {
        let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
        state.backend = StorageBackend::Ha {
            postgres_dsn: Zeroizing::new(String::new()),
            operator_postgres_dsn: Zeroizing::new(String::new()),
            lake: grdr_server_config::ClusterLake::Dir(dir.clone()),
            state_dir: dir.clone(),
        };
        let key_file = dir.join(format!("{stem}.key"));
        grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(&key_file, &key).unwrap();
        state.outbox_key_file = Some(key_file);
        state
    };

    let first = replica_state("first", [71; 32]);
    let first_integrations = super::services::prepare_integrations_with_shared(
        &first,
        None,
        None,
        Some((Arc::clone(&pg), seed_store.clone())),
    )
    .unwrap();
    assert!(seed_store.seed.lock().unwrap().is_some());

    let mismatched = replica_state("mismatched", [72; 32]);
    assert!(
        super::services::prepare_integrations_with_shared(
            &mismatched,
            None,
            None,
            Some((Arc::clone(&pg), seed_store.clone())),
        )
        .is_err()
    );

    let matching = replica_state("matching", [71; 32]);
    let matching_integrations = super::services::prepare_integrations_with_shared(
        &matching,
        None,
        None,
        Some((Arc::clone(&pg), seed_store.clone())),
    )
    .unwrap();
    let first_pub = first_integrations
        .outbox
        .as_ref()
        .unwrap()
        .shared_signer_public_key_b64();
    let matching_pub = matching_integrations
        .outbox
        .as_ref()
        .unwrap()
        .shared_signer_public_key_b64();
    assert_eq!(first_pub, matching_pub);

    seed_store
        .fail_organisations
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let broken_queue = replica_state("broken", [71; 32]);
    assert!(
        super::services::prepare_integrations_with_shared(
            &broken_queue,
            None,
            None,
            Some((pg, seed_store)),
        )
        .is_err()
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_refused_integration_check_leaves_vpa_and_chat_hooks_unloaded() {
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-startup-hook-refusal-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let vpa_spec = || crate::vpa::VpaInstanceSpec {
        organisation_id: crate::auth::DEFAULT_TENANT.to_owned(),
        instance_id: "vendor-1".to_owned(),
        vendor: crate::vpa::VpaVendor::AnthropicInferenceHooks {
            signing_secret: grdr_integrations::manifest::SecretRef {
                store: "env".to_owned(),
                key: "hook".to_owned(),
            },
        },
        pseudonym_key: grdr_integrations::manifest::SecretRef {
            store: "env".to_owned(),
            key: "pseudo".to_owned(),
        },
        vendor_on_failure: grdr_model::OnFailure::Closed,
        shadow_mode: false,
        callouts: Vec::new(),
    };
    let chat_spec = || crate::chat::ChatCallbackSpec {
        organisation_id: crate::auth::DEFAULT_TENANT.to_owned(),
        instance_id: "slack-1".to_owned(),
        signing_secret: grdr_integrations::manifest::SecretRef {
            store: "env".to_owned(),
            key: "chat".to_owned(),
        },
        chat_users: std::collections::BTreeMap::from([(
            "U02ALICE".to_owned(),
            "alice@example.invalid".to_owned(),
        )]),
    };

    let mut ha_state = AppState::init(StorageBackend::Memory, false).unwrap();
    ha_state.backend = StorageBackend::Ha {
        postgres_dsn: Zeroizing::new(String::new()),
        operator_postgres_dsn: Zeroizing::new(String::new()),
        lake: grdr_server_config::ClusterLake::Dir(dir.clone()),
        state_dir: dir.clone(),
    };
    ha_state.outbox_key_file = Some(dir.join("missing.key"));
    assert!(
        super::services::prepare_integrations_with_declarations(
            &ha_state,
            super::services::IntegrationDeclarations {
                poller_sources: Vec::new(),
                vpa_hooks: vec![vpa_spec()],
                chat_callbacks: vec![chat_spec()],
                intel_mirror: None,
            },
            None,
        )
        .is_err()
    );
    assert!(ha_state.vpa.instance("vendor-1").is_none());
    assert!(ha_state.chat.instance("slack-1").is_none());

    let disk_state = AppState::init(StorageBackend::Disk(dir.join("state")), false).unwrap();
    let (journal, store) =
        crate::store::outbox::bootstrap::open_journal_and_store(&disk_state.backend).unwrap();
    let org_default = grdr_ports::OrgId::new(crate::auth::DEFAULT_TENANT).unwrap();
    journal
        .enqueue(
            &grdr_ports::SingleCtx::new(org_default),
            &grdr_ports::JobEnqueueRequest {
                kind: format!("{}.siem", grdr_rel_postgres::OUTBOX_JOB_KIND),
                idempotency_key: "seed-1".to_owned(),
                payload_json: "{}".to_owned(),
                not_before_ms: 0,
            },
        )
        .unwrap();
    drop(store);
    drop(journal);

    let mut other_poller = declared_poller();
    other_poller.organisation_id = "org-other".to_owned();
    assert!(
        super::services::prepare_integrations_with_declarations(
            &disk_state,
            super::services::IntegrationDeclarations {
                poller_sources: vec![other_poller],
                vpa_hooks: vec![vpa_spec()],
                chat_callbacks: vec![chat_spec()],
                intel_mirror: None,
            },
            None,
        )
        .is_err()
    );
    assert!(disk_state.vpa.instance("vendor-1").is_none());
    assert!(disk_state.chat.instance("slack-1").is_none());

    super::services::prepare_integrations_with_declarations(
        &disk_state,
        super::services::IntegrationDeclarations {
            poller_sources: vec![declared_poller()],
            vpa_hooks: vec![vpa_spec()],
            chat_callbacks: vec![chat_spec()],
            intel_mirror: None,
        },
        None,
    )
    .unwrap();
    assert!(disk_state.vpa.instance("vendor-1").is_some());
    assert!(disk_state.chat.instance("slack-1").is_some());
    drop(disk_state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_failed_post_bind_start_with_subscribed_destinations_writes_no_feed_or_job() {
    use std::collections::BTreeSet;

    use grdr_egress::OrgEgressSettings;
    use grdr_integrations::outbox::ExportStream;

    use crate::feed::FeedSubscription;
    use crate::store::outbox::bootstrap::{DeclaredOutbox, OutboxInputs};
    use crate::store::outbox::dispatch::OutboxDestinationSpec;
    use crate::store::outbox::sink_spec::SinkSpec;

    let org = grdr_ports::OrgId::new(crate::auth::DEFAULT_TENANT).unwrap();
    let declared = || DeclaredOutbox {
        organisations: vec![(
            org.clone(),
            OrgEgressSettings {
                allowed_internal_ranges: vec!["10.0.0.0/8".to_owned()],
                ..OrgEgressSettings::default()
            },
        )],
        destinations: vec![(
            org.clone(),
            OutboxDestinationSpec {
                destination_id: "siem".to_owned(),
                endpoint_url: "https://siem.example.invalid/hook".to_owned(),
                host_constraints: Vec::new(),
                sink_kind: SinkSpec::webhook_ed25519(),
                paused: false,
                feed: FeedSubscription {
                    streams: BTreeSet::from([ExportStream::Finding, ExportStream::Audit]),
                    min_severity: None,
                    notify: None,
                    email: None,
                },
            },
        )],
    };
    let finding = |id: &str| grdr_model::Finding {
        id: id.to_owned(),
        session_id: "sess-1".to_owned(),
        device_id: "dev-1".to_owned(),
        device_name: "laptop".to_owned(),
        agent_name: "agent".to_owned(),
        class: grdr_model::FindingClass::Threat,
        finding_class_other: None,
        severity: grdr_model::FindingSeverity::High,
        lifecycle: grdr_model::FindingLifecycle::Open,
        rule_id: Some("rule.test".to_owned()),
        title: "Credential read".to_owned(),
        summary: "Read a credential store".to_owned(),
        target: "~/.aws/credentials".to_owned(),
        detected_at: jiff::Timestamp::now(),
    };
    let sqlite_counts = |db: &std::path::Path| -> (i64, i64, i64, i64) {
        let conn =
            rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        let count = |table: &str| -> i64 {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
        };
        (
            count("outbox_org_egress"),
            count("feed_cursor"),
            count("feed_log"),
            count("job"),
        )
    };
    let base = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-startup-feed-post-bind-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&base);

    let egress_fail_dir = base.join("egress-fail");
    crate::boot_config::create_private_scratch_dir(&egress_fail_dir);
    let (state, browser) = open_bootstrap_server(&egress_fail_dir);
    {
        let mut guard = state.inner.write().await;
        guard.findings.insert(0, finding("fnd_old"));
        state.persist_store(&guard).unwrap();
    }
    let opened = OutboxInputs::read(&state, declared())
        .unwrap()
        .open(&state)
        .unwrap();
    let egress_fail_db = egress_fail_dir
        .join("state")
        .join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    {
        let conn = rusqlite::Connection::open(&egress_fail_db).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_org_egress BEFORE INSERT ON outbox_org_egress
             BEGIN
                 SELECT RAISE(ABORT, 'injected egress save failure');
             END;",
        )
        .unwrap();
    }
    let res = prepare_runtime_services(
        &state,
        browser.operator.as_deref(),
        None,
        super::services::Integrations {
            outbox: Some(opened),
            poller_sources: Vec::new(),
            intel_mirror: None,
        },
    )
    .await;
    assert!(res.is_err());
    assert_eq!(sqlite_counts(&egress_fail_db), (0, 0, 0, 0));
    drop(browser);
    drop(state);

    let reopened =
        AppState::init(StorageBackend::Disk(egress_fail_dir.join("state")), false).unwrap();
    let persisted_audit = {
        let data = reopened.inner.read().await;
        reopened.audit_snapshot(&data).unwrap()
    };
    assert!(
        persisted_audit
            .iter()
            .any(|entry| entry.kind == "egress.settings.changed")
    );
    drop(reopened);

    let bootstrap_fail_dir = base.join("bootstrap-fail");
    crate::boot_config::create_private_scratch_dir(&bootstrap_fail_dir);
    let (state, browser) = open_bootstrap_server(&bootstrap_fail_dir);
    {
        let mut guard = state.inner.write().await;
        guard.findings.insert(0, finding("fnd_old"));
        state.persist_store(&guard).unwrap();
    }
    let opened = OutboxInputs::read(&state, declared())
        .unwrap()
        .open(&state)
        .unwrap();
    state
        .operator_kv
        .put(
            BFF_OPERATOR_REALM,
            "bootstrap",
            Expect::Absent,
            &"unreadable",
        )
        .unwrap();
    let res = prepare_runtime_services(
        &state,
        browser.operator.as_deref(),
        None,
        super::services::Integrations {
            outbox: Some(opened),
            poller_sources: Vec::new(),
            intel_mirror: None,
        },
    )
    .await;
    assert!(res.is_err());
    let bootstrap_fail_db = bootstrap_fail_dir
        .join("state")
        .join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    assert_eq!(sqlite_counts(&bootstrap_fail_db), (1, 0, 0, 0));
    drop(browser);
    drop(state);

    let ok_dir = base.join("ok");
    crate::boot_config::create_private_scratch_dir(&ok_dir);
    let (state, browser) = open_bootstrap_server(&ok_dir);
    {
        let mut guard = state.inner.write().await;
        guard.findings.insert(0, finding("fnd_old"));
        state.persist_store(&guard).unwrap();
    }
    let opened = OutboxInputs::read(&state, declared())
        .unwrap()
        .open(&state)
        .unwrap();
    prepare_runtime_services(
        &state,
        browser.operator.as_deref(),
        None,
        super::services::Integrations {
            outbox: Some(opened),
            poller_sources: Vec::new(),
            intel_mirror: None,
        },
    )
    .await
    .unwrap();
    let ok_db = ok_dir
        .join("state")
        .join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
    assert_eq!(sqlite_counts(&ok_db), (1, 0, 0, 0));
    {
        let mut guard = state.inner.write().await;
        guard.findings.insert(0, finding("fnd_post_start"));
        state.persist_store(&guard).unwrap();
    }
    assert_eq!(sqlite_counts(&ok_db), (1, 1, 0, 1));
    drop(browser);
    drop(state);
    let _ = std::fs::remove_dir_all(&base);
}
