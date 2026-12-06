// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::cell::RefCell;

use grdr_crypto::{AeadKey, SigningKeypair, seal_token};

use super::{SIGNING_SEED_DOMAIN, cluster_signer};

const CLUSTER_KEY: [u8; 32] = [71; 32];

fn sealed_seed(key: [u8; 32], seed: &str) -> String {
    seal_token(
        &AeadKey::from_bytes(key),
        SIGNING_SEED_DOMAIN,
        &[],
        seed.as_bytes(),
    )
    .unwrap()
}

#[test]
fn the_first_replica_stores_its_seed_and_signs_with_it() {
    let stored = RefCell::new(None);
    let signer = cluster_signer(&AeadKey::from_bytes(CLUSTER_KEY), |sealed| {
        *stored.borrow_mut() = Some(sealed.to_owned());
        Ok(sealed.to_owned())
    })
    .unwrap();

    let again = cluster_signer(&AeadKey::from_bytes(CLUSTER_KEY), |_| {
        Ok(stored.borrow().clone().unwrap())
    })
    .unwrap();
    assert_eq!(again.public_key_b64(), signer.public_key_b64());
}

#[test]
fn a_replica_signs_with_the_stored_cluster_seed_not_its_own() {
    let cluster = SigningKeypair::generate().unwrap();
    let stored = sealed_seed(CLUSTER_KEY, &cluster.seed_b64());

    let signer = cluster_signer(&AeadKey::from_bytes(CLUSTER_KEY), |_| Ok(stored)).unwrap();
    assert_eq!(signer.public_key_b64(), cluster.public_key_b64());
}

#[test]
fn a_replica_whose_key_cannot_open_the_cluster_seed_is_refused() {
    let cluster = SigningKeypair::generate().unwrap();
    let stored = sealed_seed(CLUSTER_KEY, &cluster.seed_b64());

    let refused = cluster_signer(&AeadKey::from_bytes([72; 32]), |_| Ok(stored));
    assert_eq!(
        refused
            .map(|signer| signer.public_key_b64())
            .unwrap_err()
            .code,
        grdr_model::error::CODE_STORE_IO
    );
}
