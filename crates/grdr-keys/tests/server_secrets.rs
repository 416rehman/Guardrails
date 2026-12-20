// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::collections::BTreeMap;
use std::sync::Mutex;

use grdr_crypto::SigningKeypair;
use grdr_keys::{
    KeyBackendConfig, SecretRecords, ServerSecret, ServerSecrets, import_secret, open_key_port,
};
use grdr_ports::{KeyError, KeyFailure, KeyPort};
use grdr_schema::limits::load_embedded_limits;

use support::temp_dir;

/// One shared database: every replica's handle reads and writes the same map.
#[derive(Default)]
struct SharedRecords {
    org: String,
    rows: Mutex<BTreeMap<&'static str, String>>,
    inserts: Mutex<u32>,
}

impl SharedRecords {
    fn for_org(org: &str) -> Self {
        Self {
            org: org.to_owned(),
            ..Self::default()
        }
    }
}

impl SecretRecords for SharedRecords {
    fn organisation(&self) -> &str {
        if self.org.is_empty() {
            "org-test"
        } else {
            &self.org
        }
    }

    fn read(&self, secret: ServerSecret) -> Result<Option<String>, KeyError> {
        Ok(self.rows.lock().unwrap().get(secret.record_name()).cloned())
    }

    fn insert(&self, secret: ServerSecret, record: &str) -> Result<bool, KeyError> {
        let mut rows = self.rows.lock().unwrap();
        if rows.contains_key(secret.record_name()) {
            return Ok(false);
        }
        rows.insert(secret.record_name(), record.to_owned());
        *self.inserts.lock().unwrap() += 1;
        Ok(true)
    }

    fn delete(&self, secret: ServerSecret) -> Result<(), KeyError> {
        self.rows.lock().unwrap().remove(secret.record_name());
        Ok(())
    }
}

/// Reads as empty once, then shows the record another replica stored in the meantime.
struct LosesTheRace {
    winner: SharedRecords,
    first_read: Mutex<bool>,
}

impl SecretRecords for LosesTheRace {
    fn organisation(&self) -> &str {
        self.winner.organisation()
    }

    fn read(&self, secret: ServerSecret) -> Result<Option<String>, KeyError> {
        let mut first = self.first_read.lock().unwrap();
        if std::mem::replace(&mut *first, false) {
            return Ok(None);
        }
        self.winner.read(secret)
    }

    fn insert(&self, secret: ServerSecret, record: &str) -> Result<bool, KeyError> {
        self.winner.insert(secret, record)
    }

    fn delete(&self, secret: ServerSecret) -> Result<(), KeyError> {
        self.winner.delete(secret)
    }
}

struct Unreachable;

impl SecretRecords for Unreachable {
    fn organisation(&self) -> &str {
        "org-test"
    }

    fn read(&self, _: ServerSecret) -> Result<Option<String>, KeyError> {
        Err(KeyError::unavailable("down", "retry"))
    }

    fn insert(&self, _: ServerSecret, _: &str) -> Result<bool, KeyError> {
        Err(KeyError::unavailable("down", "retry"))
    }

    fn delete(&self, _: ServerSecret) -> Result<(), KeyError> {
        Err(KeyError::unavailable("down", "retry"))
    }
}

fn local_port(root_key: &std::path::Path) -> std::sync::Arc<dyn KeyPort> {
    let limits = load_embedded_limits().unwrap().server.keys;
    open_key_port(&KeyBackendConfig::default(), root_key, &limits).unwrap()
}

#[test]
fn two_replicas_on_one_back_end_hold_the_same_keys() {
    let dir = temp_dir();
    let records = SharedRecords::default();
    let first_port = local_port(&dir.join("root.key"));
    let second_port = local_port(&dir.join("root.key"));
    let first = ServerSecrets::open_or_create(first_port.as_ref(), &records).unwrap();
    let second = ServerSecrets::open_or_create(second_port.as_ref(), &records).unwrap();
    assert_eq!(first.signing_key().key_id(), second.signing_key().key_id());
    assert_eq!(first.lake_kek().key_id(), second.lake_kek().key_id());
    assert_ne!(first.signing_key().key_id(), first.lake_kek().key_id());
    assert_eq!(
        *records.inserts.lock().unwrap(),
        2,
        "each secret is created once"
    );
    let token = grdr_crypto::seal_token(
        &first.lake_kek().derive_aead_key("lake.kek.v1"),
        "lake",
        b"aad",
        b"event",
    )
    .unwrap();
    let opened = grdr_crypto::open_token(
        &second.lake_kek().derive_aead_key("lake.kek.v1"),
        "lake",
        b"aad",
        &token,
    )
    .unwrap();
    assert_eq!(opened, b"event");
}

#[test]
fn a_replica_that_loses_the_race_uses_the_winners_keys() {
    let dir = temp_dir();
    let port = local_port(&dir.join("root.key"));
    let winner = SharedRecords::default();
    let won = ServerSecrets::open_or_create(port.as_ref(), &winner).unwrap();
    let racing = LosesTheRace {
        winner,
        first_read: Mutex::new(true),
    };
    let late = ServerSecrets::open_or_create(port.as_ref(), &racing).unwrap();
    assert_eq!(late.signing_key().key_id(), won.signing_key().key_id());
    assert_eq!(late.lake_kek().key_id(), won.lake_kek().key_id());
}

#[test]
fn the_record_holds_no_seed_in_the_clear() {
    let dir = temp_dir();
    let records = SharedRecords::default();
    let port = local_port(&dir.join("root.key"));
    let secrets = ServerSecrets::open_or_create(port.as_ref(), &records).unwrap();
    let stored: String = records.rows.lock().unwrap().values().cloned().collect();
    assert!(!stored.contains(&secrets.signing_key().seed_b64()));
    assert!(!stored.contains(&secrets.lake_kek().seed_b64()));
}

#[test]
fn a_record_moved_to_the_other_secret_does_not_open() {
    let dir = temp_dir();
    let records = SharedRecords::default();
    let port = local_port(&dir.join("root.key"));
    ServerSecrets::open_or_create(port.as_ref(), &records).unwrap();
    {
        let mut rows = records.rows.lock().unwrap();
        let signing = rows.get("signing-key").cloned().unwrap();
        rows.insert("lake-kek", signing);
    }
    let err = ServerSecrets::open_or_create(port.as_ref(), &records)
        .err()
        .unwrap();
    assert_eq!(err.failure, KeyFailure::Integrity);
}

#[test]
fn another_root_key_does_not_open_the_records() {
    let records = SharedRecords::default();
    let creator = local_port(&temp_dir().join("root.key"));
    ServerSecrets::open_or_create(creator.as_ref(), &records).unwrap();
    let stranger = local_port(&temp_dir().join("root.key"));
    let err = ServerSecrets::open_or_create(stranger.as_ref(), &records)
        .err()
        .unwrap();
    assert_eq!(err.failure, KeyFailure::Invalid);
}

#[test]
fn a_damaged_record_is_refused_and_never_replaced() {
    let dir = temp_dir();
    let records = SharedRecords::default();
    let port = local_port(&dir.join("root.key"));
    ServerSecrets::open_or_create(port.as_ref(), &records).unwrap();
    records
        .rows
        .lock()
        .unwrap()
        .insert("signing-key", "{\"not\":\"a record\"}".into());
    let err = ServerSecrets::open_or_create(port.as_ref(), &records)
        .err()
        .unwrap();
    assert_eq!(err.failure, KeyFailure::Integrity);
    assert_eq!(*records.inserts.lock().unwrap(), 2);
}

#[test]
fn an_unreachable_store_fails_the_start() {
    let dir = temp_dir();
    let port = local_port(&dir.join("root.key"));
    let err = ServerSecrets::open_or_create(port.as_ref(), &Unreachable)
        .err()
        .unwrap();
    assert_eq!(err.failure, KeyFailure::Unavailable);
}

#[test]
fn importing_keeps_the_embedded_key_and_never_overwrites_a_stored_one() {
    let dir = temp_dir();
    let records = SharedRecords::default();
    let port = local_port(&dir.join("root.key"));
    let embedded = SigningKeypair::generate().unwrap();
    let stored = import_secret(
        port.as_ref(),
        &records,
        ServerSecret::SigningKey,
        embedded.clone(),
    )
    .unwrap();
    assert_eq!(stored.key_id(), embedded.key_id());
    assert_eq!(stored.seed_b64(), embedded.seed_b64());

    let again = import_secret(
        port.as_ref(),
        &records,
        ServerSecret::SigningKey,
        embedded.clone(),
    )
    .unwrap();
    assert_eq!(again.key_id(), embedded.key_id());

    let other = SigningKeypair::generate().unwrap();
    let kept = import_secret(
        port.as_ref(),
        &records,
        ServerSecret::SigningKey,
        other.clone(),
    )
    .unwrap();
    assert_eq!(kept.key_id(), embedded.key_id());
    assert_ne!(kept.key_id(), other.key_id());

    let opened = ServerSecrets::open_or_create(port.as_ref(), &records).unwrap();
    assert_eq!(opened.signing_key().key_id(), embedded.key_id());
}

#[test]
fn a_record_moved_to_another_organisation_does_not_open_and_destroy_removes_both() {
    let dir = temp_dir();
    let port = local_port(&dir.join("root.key"));
    let org_a = SharedRecords::for_org("org-a");
    let org_b = SharedRecords::for_org("org-b");
    ServerSecrets::open_or_create(port.as_ref(), &org_a).unwrap();
    {
        let src = org_a.rows.lock().unwrap();
        let mut dst = org_b.rows.lock().unwrap();
        for secret in ServerSecret::ALL {
            dst.insert(secret.record_name(), src[secret.record_name()].clone());
        }
    }
    let err = ServerSecrets::open_or_create(port.as_ref(), &org_b)
        .err()
        .unwrap();
    assert_eq!(err.failure, KeyFailure::Integrity);

    ServerSecrets::destroy(&org_a).unwrap();
    assert!(org_a.rows.lock().unwrap().is_empty());
    ServerSecrets::destroy(&org_a).unwrap();
}
