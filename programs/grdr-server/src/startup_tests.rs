// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::SocketAddr;

use zeroize::Zeroizing;

use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig};
use crate::store::{AppState, StorageBackend};

use super::{SignIn, check_credentials, has_credential};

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
                        scopes: Vec::new(),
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
        object_store_dir: dir.clone(),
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
