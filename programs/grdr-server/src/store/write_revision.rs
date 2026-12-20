// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AIP-154 write revisions: one durable counter per organisation and collection, moved on by
//! every API mutation of that collection while it holds the collection's write lock. The etag a
//! read returns names this revision, so `If-Match` compares against a value that is the same on
//! every replica and survives a restart, and a write in one organisation never moves another's.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use grdr_model::CodedError;
use grdr_proto::common::CollectionKind;
use tokio::sync::{Mutex, OwnedMutexGuard};

use crate::aip::revision::collection_key;
use crate::auth::AuthPlane;

use super::AppState;
use super::kv::{DurableKv, KvError};

pub(crate) const NAMESPACE: &str = "api.write_revision";

/// Serialises the mutations of one collection of one organisation in this process. Only the
/// replica holding the store's writer lease writes, so this orders every write of the cluster.
pub(crate) struct WriteGate {
    stripes: Vec<Arc<Mutex<()>>>,
}

impl WriteGate {
    pub(crate) fn new(stripes: usize) -> Self {
        Self {
            stripes: (0..stripes.max(1))
                .map(|_| Arc::new(Mutex::new(())))
                .collect(),
        }
    }

    pub(crate) async fn lock(
        &self,
        tenant: &str,
        collection: CollectionKind,
    ) -> OwnedMutexGuard<()> {
        let mut hasher = DefaultHasher::new();
        (tenant, collection_key(collection)).hash(&mut hasher);
        let count = u64::try_from(self.stripes.len()).unwrap_or(1).max(1);
        let index = usize::try_from(hasher.finish() % count).unwrap_or(0);
        let stripe = self
            .stripes
            .get(index)
            .or_else(|| self.stripes.first())
            .map_or_else(|| Arc::new(Mutex::new(())), Arc::clone);
        stripe.lock_owned().await
    }
}

/// One realm's write revisions: its durable store and the lock that orders its mutations. The
/// console and the Operator Plane each own one, so an Operator mutation never reads, locks or
/// moves a counter that lives in the tenant store (`D-70`).
#[derive(Clone)]
pub(crate) struct WriteRealm {
    kv: DurableKv,
    gate: Arc<WriteGate>,
}

impl WriteRealm {
    pub(crate) fn new(kv: DurableKv, stripes: usize) -> Self {
        Self {
            kv,
            gate: Arc::new(WriteGate::new(stripes)),
        }
    }

    pub(crate) async fn lock(
        &self,
        tenant: &str,
        collection: CollectionKind,
    ) -> OwnedMutexGuard<()> {
        self.gate.lock(tenant, collection).await
    }

    /// The collection's write revision in the organisation; 0 before its first API mutation.
    pub(crate) fn revision(
        &self,
        tenant: &str,
        collection: CollectionKind,
    ) -> Result<u64, CodedError> {
        self.kv
            .get::<u64>(NAMESPACE, &key(tenant, collection))
            .map(|found| found.map_or(0, |v| v.value))
            .map_err(revision_error)
    }

    /// Moves the collection's write revision on after a mutation, so every etag read before it
    /// no longer matches.
    pub(crate) fn advance(
        &self,
        tenant: &str,
        collection: CollectionKind,
    ) -> Result<u64, CodedError> {
        self.kv
            .update::<u64, _>(NAMESPACE, &key(tenant, collection), |rev| {
                rev.saturating_add(1)
            })
            .map_err(revision_error)
    }
}

impl AppState {
    /// The write revisions of the realm the caller's plane belongs to.
    pub(crate) fn write_realm(&self, plane: AuthPlane) -> &WriteRealm {
        match plane {
            AuthPlane::Operator => &self.operator_writes,
            AuthPlane::Console | AuthPlane::Device => &self.console_writes,
        }
    }
}

fn key(tenant: &str, collection: CollectionKind) -> String {
    format!("{tenant}/{}", collection_key(collection))
}

fn revision_error(err: KvError) -> CodedError {
    match err {
        KvError::Storage(coded) => coded,
        KvError::Mismatch { .. } => CodedError::new(
            grdr_model::error::CODE_STORE_IO,
            "The write revision changed while it was being read.",
            "Retry the request.",
        ),
    }
}
