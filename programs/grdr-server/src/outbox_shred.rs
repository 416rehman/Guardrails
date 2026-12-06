// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Removing a shredded organisation from the delivery workers of this process: the credentials
//! its destinations name are deleted from the keystore and OpenBao, its delivery state is
//! dropped, and a worker it built stops its loop.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use grdr_integrations::manifest::SecretRef;
use grdr_model::CodedError;
use grdr_ports::OrgId;

use super::{OUTBOX_WORKERS, OutboxWorker, secrets};

impl OutboxWorker {
    /// Shreds the organisation from every worker. Every worker is visited even when one fails;
    /// a worker that failed keeps the organisation's state, and the first failure is returned,
    /// so the deletion sweep tries again with every credential still known.
    pub(crate) async fn shred_organisation_workers(org_id: &OrgId) -> Result<(), CodedError> {
        let Some(registry) = OUTBOX_WORKERS.get() else {
            return Ok(());
        };
        let workers: Vec<Arc<Self>> = registry
            .lock()
            .map(|guard| guard.values().cloned().collect())
            .unwrap_or_default();
        let mut first_error = None;
        for worker in &workers {
            if let Err(err) = worker.forget_organisation(org_id).await {
                first_error.get_or_insert(err);
            }
        }
        if let Some(err) = first_error {
            return Err(err);
        }
        if let Ok(mut guard) = registry.lock() {
            guard.retain(|_, worker| {
                let owned = worker.owner_org.as_ref() == Some(org_id);
                if owned {
                    worker.retired.store(true, Ordering::SeqCst);
                    worker.wake_notify.notify_one();
                }
                !owned
            });
        }
        Ok(())
    }

    /// Deletes the credentials named by the organisation's destinations, read from the store as
    /// well as the engine: a fenced organisation has already left the engine, but its stored
    /// destinations still name its secrets until the shred purges them.
    pub(super) async fn forget_organisation(&self, org_id: &OrgId) -> Result<(), CodedError> {
        let mut specs = self.store.organisation_destinations(org_id)?;
        if let Some(org) = self.lock_engine()?.orgs.get(org_id) {
            specs.extend(org.destinations.values().cloned());
        }
        let mut refs: Vec<SecretRef> = specs
            .iter()
            .flat_map(|spec| secrets::secret_refs(spec).into_iter().cloned())
            .collect();
        refs.sort_by(|a, b| (&a.store, &a.key).cmp(&(&b.store, &b.key)));
        refs.dedup_by(|a, b| a.store == b.store && a.key == b.key);
        let stores = secrets::SecretStores {
            keystore: self.keystore.as_deref(),
            openbao: self.openbao.as_deref(),
        };
        secrets::delete_refs(stores, org_id, &refs.iter().collect::<Vec<_>>()).await?;
        self.forget_cached_secrets(org_id)?;
        self.evict_organisation(org_id)
    }
}
