// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The fleet key a server loads from its placed online key set, and what devices pin because of
//! it.

#![cfg(test)]

use std::path::{Path, PathBuf};

use axum::body::{Body, to_bytes};
use axum::response::Response;
use grdr_crypto::{KeyFileScope, write_private_key_bytes};
use grdr_keys::{KeyBackendConfig, OnlineKeySet, open_existing_key_port, open_key_port};
use grdr_model::{KeyPurpose, TrustedKeyInfo};
use grdr_ports::{CODE_KEYS_CONFIG, CODE_KEYS_INTEGRITY};
use grdr_schema::limits::load_embedded_limits;
use grdr_server_config::state_layout::{
    DEPLOYMENT_ID_FILE, DEPLOYMENT_KEYS_FILE, ROOT_KEY_FILE, SIGNING_KEY_FILE,
};
use grdr_update::{DEPLOYMENT_ONLINE_ROLES, tuf_role_name};
use grdr_wire::checkin_reply::verify_checkin_reply;
use grdr_wire::fleet_response::{
    HEADER_CHECKIN_SIGNATURE, HEADER_RESPONSE_CERT, ResponseKeyCertificate,
};
use jiff::Timestamp;
use uuid::Uuid;

use crate::fleet_key::checked_key_set_limit;
use crate::fleet_reply::{RequestBinding, sign_checkin_response};
use crate::store::{AppState, StorageBackend};

const DEPLOYMENT: &str = "dep-placed-0001";

struct StateDir(PathBuf);

impl StateDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("grdr-fleet-key-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn open(&self) -> Result<AppState, grdr_model::CodedError> {
        AppState::init(StorageBackend::Disk(self.0.clone()), false)
    }

    fn place(&self, deployment_id: &str, roles: &[String]) -> OnlineKeySet {
        let limits = load_embedded_limits().unwrap().server.keys;
        let port = open_key_port(
            &KeyBackendConfig::default(),
            &self.0.join(ROOT_KEY_FILE),
            &limits,
        )
        .unwrap();
        let names: Vec<&str> = roles.iter().map(String::as_str).collect();
        let set =
            OnlineKeySet::place(port.as_ref(), deployment_id, &names, Timestamp::now()).unwrap();
        self.write_set_bytes(&serde_json::to_vec(&set).unwrap());
        set
    }

    fn write_set_bytes(&self, bytes: &[u8]) {
        write_private_key_bytes(
            &self.0.join(DEPLOYMENT_KEYS_FILE),
            bytes,
            KeyFileScope::User,
            true,
        )
        .unwrap();
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn online_roles() -> Vec<String> {
    DEPLOYMENT_ONLINE_ROLES
        .iter()
        .map(|role| tuf_role_name(*role).unwrap())
        .collect()
}

fn refusal(result: Result<AppState, grdr_model::CodedError>) -> String {
    match result {
        Ok(_) => panic!("the server started"),
        Err(err) => err.code,
    }
}

async fn signed_reply(
    state: &AppState,
    body: &'static str,
) -> (Vec<u8>, String, ResponseKeyCertificate) {
    let reply = sign_checkin_response(
        state,
        &RequestBinding::Unbound,
        Response::new(Body::from(body)),
        Timestamp::now(),
    )
    .await;
    let headers = reply.headers().clone();
    let bytes = to_bytes(reply.into_body(), usize::MAX).await.unwrap();
    let signature = headers[HEADER_CHECKIN_SIGNATURE]
        .to_str()
        .unwrap()
        .to_owned();
    let cert =
        ResponseKeyCertificate::from_header_b64(headers[HEADER_RESPONSE_CERT].to_str().unwrap())
            .unwrap();
    (bytes.to_vec(), signature, cert)
}

fn as_pin(key: &TrustedKeyInfo) -> TrustedKeyInfo {
    TrustedKeyInfo::new(
        key.key_id.clone(),
        key.public_key_b64.clone(),
        &[KeyPurpose::CheckinReply],
    )
}

#[tokio::test]
async fn a_placed_fleet_key_certifies_the_response_keys_that_sign_check_in_replies() {
    let dir = StateDir::new();
    let set = dir.place(DEPLOYMENT, &online_roles());
    let state = dir.open().unwrap();
    let fleet = set.keys.iter().find(|k| k.role == "fleet").unwrap();

    assert_eq!(state.fleet_replies.deployment_id(), DEPLOYMENT);
    assert_eq!(state.fleet_signer().key_id(), fleet.key_id);
    assert_ne!(state.signing_key.key_id(), fleet.key_id);

    let pinned = state.trusted_keys();
    assert_eq!(pinned.len(), 2);
    assert_eq!(pinned[0].key_id, fleet.key_id);
    assert!(pinned[0].allows(KeyPurpose::CheckinReply));
    assert_eq!(pinned[1].key_id, state.signing_key.key_id());
    assert!(!pinned[1].allows(KeyPurpose::CheckinReply));
    assert!(pinned[1].allows(KeyPurpose::PolicyBundle));

    let (body, signature, cert) = signed_reply(&state, "reply").await;
    assert_eq!(cert.fleet_key_id, fleet.key_id);
    verify_checkin_reply(&pinned, &body, &signature, &cert).unwrap();
    assert!(
        verify_checkin_reply(&[as_pin(&pinned[1])], &body, &signature, &cert).is_err(),
        "a device that pinned only the server's own key refuses the reply"
    );
}

#[tokio::test]
async fn a_server_with_no_placed_set_keeps_its_own_key_as_the_fleet_key() {
    let dir = StateDir::new();
    let state = dir.open().unwrap();

    assert_eq!(state.fleet_signer().key_id(), state.signing_key.key_id());
    let pinned = state.trusted_keys();
    assert_eq!(pinned.len(), 1);
    assert!(pinned[0].allows(KeyPurpose::CheckinReply));
    let (body, signature, cert) = signed_reply(&state, "reply").await;
    verify_checkin_reply(&pinned, &body, &signature, &cert).unwrap();
}

#[test]
fn the_set_decides_the_deployment_id_when_none_was_stored() {
    let dir = StateDir::new();
    dir.place(DEPLOYMENT, &online_roles());
    assert!(!dir.path().join(DEPLOYMENT_ID_FILE).exists());
    let state = dir.open().unwrap();
    assert_eq!(state.fleet_replies.deployment_id(), DEPLOYMENT);
    assert_eq!(
        std::fs::read_to_string(dir.path().join(DEPLOYMENT_ID_FILE)).unwrap(),
        DEPLOYMENT
    );
}

#[test]
fn a_set_for_another_deployment_refuses_the_start() {
    let dir = StateDir::new();
    dir.place(DEPLOYMENT, &online_roles());
    std::fs::write(dir.path().join(DEPLOYMENT_ID_FILE), "dep-someone-else").unwrap();
    assert_eq!(refusal(dir.open()), CODE_KEYS_INTEGRITY);
}

#[test]
fn another_root_key_refuses_the_start_instead_of_falling_back() {
    let dir = StateDir::new();
    dir.place(DEPLOYMENT, &online_roles());
    std::fs::remove_file(dir.path().join(ROOT_KEY_FILE)).unwrap();
    let limits = load_embedded_limits().unwrap().server.keys;
    open_key_port(
        &KeyBackendConfig::default(),
        &dir.path().join(ROOT_KEY_FILE),
        &limits,
    )
    .unwrap();
    assert_eq!(refusal(dir.open()), CODE_KEYS_CONFIG);
    assert!(!dir.path().join(DEPLOYMENT_ID_FILE).exists());
}

#[test]
fn a_tampered_deployment_id_in_the_key_set_does_not_poison_deployment_id() {
    let dir = StateDir::new();
    let mut set = dir.place(DEPLOYMENT, &online_roles());
    set.deployment_id = "dep-poisoned-0001".to_owned();
    dir.write_set_bytes(&serde_json::to_vec(&set).unwrap());
    assert_eq!(refusal(dir.open()), CODE_KEYS_INTEGRITY);
    assert!(!dir.path().join(DEPLOYMENT_ID_FILE).exists());
}

#[test]
fn a_missing_root_key_refuses_the_start_and_creates_none() {
    let dir = StateDir::new();
    dir.place(DEPLOYMENT, &online_roles());
    std::fs::remove_file(dir.path().join(ROOT_KEY_FILE)).unwrap();
    assert!(dir.open().is_err());
    assert!(!dir.path().join(ROOT_KEY_FILE).exists());
    assert!(!dir.path().join(DEPLOYMENT_ID_FILE).exists());
}

#[test]
fn a_set_without_a_fleet_key_refuses_the_start() {
    let dir = StateDir::new();
    let others: Vec<String> = online_roles()
        .into_iter()
        .filter(|role| role != "fleet")
        .collect();
    dir.place(DEPLOYMENT, &others);
    assert_eq!(refusal(dir.open()), CODE_KEYS_INTEGRITY);
    assert!(!dir.path().join(DEPLOYMENT_ID_FILE).exists());
}

#[test]
fn a_malformed_set_file_refuses_the_start() {
    let dir = StateDir::new();
    dir.write_set_bytes(b"{\"deployment_id\":1}");
    assert_eq!(refusal(dir.open()), CODE_KEYS_INTEGRITY);
}

#[test]
fn an_overflowing_key_set_size_limit_is_refused() {
    let max = u128::try_from(usize::MAX).unwrap();
    assert_eq!(checked_key_set_limit(max).unwrap(), usize::MAX);
    let err = checked_key_set_limit(max.checked_add(1).unwrap()).unwrap_err();
    assert_eq!(err.code, CODE_KEYS_CONFIG);
}

#[test]
fn a_fleet_key_matching_the_server_signing_key_refuses_the_start() {
    let dir = StateDir::new();
    let set = dir.place(DEPLOYMENT, &online_roles());
    let limits = load_embedded_limits().unwrap().server.keys;
    let port = open_existing_key_port(
        &KeyBackendConfig::default(),
        &dir.path().join(ROOT_KEY_FILE),
        &limits,
    )
    .unwrap();
    let fleet = set.open_role(port.as_ref(), "fleet").unwrap();
    write_private_key_bytes(
        &dir.path().join(SIGNING_KEY_FILE),
        fleet.seed_b64().as_bytes(),
        KeyFileScope::User,
        true,
    )
    .unwrap();
    assert_eq!(refusal(dir.open()), CODE_KEYS_INTEGRITY);
    assert!(!dir.path().join(DEPLOYMENT_ID_FILE).exists());
}
