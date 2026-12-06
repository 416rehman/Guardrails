// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::{Arc, Mutex};

use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_model::CodedError;
use grdr_ports::{OrgId, SingleCtx};
use grdr_rel_postgres::{OutboxMetadataKind, OutboxSeal, PostgresRelationalStore};

use super::{SharedMetadata, SharedOutbox};

const CLUSTER_KEY: [u8; 32] = [71; 32];

struct SeedMetadata {
    stored: Mutex<Option<String>>,
}

impl SeedMetadata {
    fn new(seed: Option<String>) -> Self {
        Self {
            stored: Mutex::new(seed),
        }
    }
}

impl SharedMetadata for SeedMetadata {
    fn outbox_delivery_signer(&self, seal: &OutboxSeal) -> Result<SigningKeypair, CodedError> {
        let candidate = seal.seal_new_signer()?;
        let stored = {
            let mut guard = self.stored.lock().unwrap();
            guard.get_or_insert(candidate).clone()
        };
        seal.open_signer(&stored)
    }

    fn outbox_organisations(&self) -> Result<Vec<OrgId>, CodedError> {
        Ok(Vec::new())
    }

    fn outbox_metadata(
        &self,
        _ctx: &SingleCtx,
        _kind: OutboxMetadataKind,
    ) -> Result<Vec<String>, CodedError> {
        Ok(Vec::new())
    }
}

fn seal(key: [u8; 32]) -> OutboxSeal {
    OutboxSeal::new(AeadKey::from_bytes(key))
}

fn open_shared(meta: &Arc<SeedMetadata>, key: [u8; 32]) -> Result<SharedOutbox, CodedError> {
    let pg = Arc::new(PostgresRelationalStore::open_offline().unwrap());
    SharedOutbox::open_with_metadata(pg, Arc::clone(meta) as _, AeadKey::from_bytes(key))
}

#[test]
fn the_first_replica_stores_its_seed_and_signs_with_it() {
    let meta = Arc::new(SeedMetadata::new(None));
    let first = open_shared(&meta, CLUSTER_KEY).unwrap();
    let again = open_shared(&meta, CLUSTER_KEY).unwrap();
    assert_eq!(again.signer.public_key_b64(), first.signer.public_key_b64());
}

#[test]
fn a_replica_signs_with_the_stored_cluster_seed_not_its_own() {
    let cluster = SigningKeypair::generate().unwrap();
    let meta = Arc::new(SeedMetadata::new(Some(
        seal(CLUSTER_KEY).seal_signer(&cluster).unwrap(),
    )));
    let opened = open_shared(&meta, CLUSTER_KEY).unwrap();
    assert_eq!(opened.signer.public_key_b64(), cluster.public_key_b64());
}

#[test]
fn a_replica_whose_key_cannot_open_the_cluster_seed_is_refused() {
    let cluster = SigningKeypair::generate().unwrap();
    let meta = Arc::new(SeedMetadata::new(Some(
        seal(CLUSTER_KEY).seal_signer(&cluster).unwrap(),
    )));
    let Err(err) = open_shared(&meta, [72; 32]) else {
        panic!("a mismatched key must be refused");
    };
    assert_eq!(err.code, grdr_model::error::CODE_STORE_IO);
}
