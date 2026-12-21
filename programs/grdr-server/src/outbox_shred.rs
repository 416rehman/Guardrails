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

use crate::store::organisation::OrganisationDirectory;

use super::{OUTBOX_WORKERS, OutboxWorker, secrets};

impl OutboxWorker {
    fn belongs_to_directory(&self, directory: &Arc<OrganisationDirectory>) -> bool {
        self.directory
            .as_ref()
            .is_some_and(|dir| Arc::ptr_eq(dir, directory))
    }

    async fn visit_registered_workers<F, Fut>(
        directory: &Arc<OrganisationDirectory>,
        mut visit: F,
    ) -> Result<(), CodedError>
    where
        F: FnMut(Arc<Self>) -> Fut,
        Fut: std::future::Future<Output = Result<(), CodedError>>,
    {
        let Some(registry) = OUTBOX_WORKERS.get() else {
            return Ok(());
        };
        let workers: Vec<Arc<Self>> = registry
            .lock()
            .map(|guard| {
                guard
                    .values()
                    .filter(|worker| worker.belongs_to_directory(directory))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let mut first_error = None;
        for worker in workers {
            if let Err(err) = visit(worker).await {
                first_error.get_or_insert(err);
            }
        }
        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(())
    }

    pub(crate) fn retire_owned_workers(directory: &Arc<OrganisationDirectory>, org_id: &OrgId) {
        let Some(registry) = OUTBOX_WORKERS.get() else {
            return;
        };
        if let Ok(mut guard) = registry.lock() {
            guard.retain(|_, worker| {
                let per_org = worker.belongs_to_directory(directory)
                    && worker.store.postgres().is_none()
                    && worker.owner_org.as_ref() == Some(org_id);
                if per_org {
                    worker.retired.store(true, Ordering::SeqCst);
                    worker.wake_notify.notify_one();
                }
                !per_org
            });
        }
    }

    /// Drops an organisation's in-memory delivery state and cached secrets across workers sharing
    /// `directory` without deleting external keystore entries owned by another replica.
    pub(crate) async fn evict_organisation_from_workers(
        directory: &Arc<OrganisationDirectory>,
        org_id: &OrgId,
    ) -> Result<(), CodedError> {
        Self::visit_registered_workers(directory, |worker| async move {
            worker.evict_organisation(org_id)
        })
        .await?;
        Self::retire_owned_workers(directory, org_id);
        Ok(())
    }

    /// Shreds the organisation from every worker sharing `directory`. Every matching worker is
    /// visited even when one fails; a worker that failed keeps the organisation's state, and the
    /// first failure is returned so the deletion sweep tries again with every credential known.
    pub(crate) async fn shred_organisation_workers(
        directory: &Arc<OrganisationDirectory>,
        org_id: &OrgId,
    ) -> Result<(), CodedError> {
        Self::visit_registered_workers(directory, |worker| async move {
            worker.forget_organisation(org_id).await
        })
        .await?;
        Self::retire_owned_workers(directory, org_id);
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
            env_grants: &self.env_grants,
        };
        secrets::delete_refs(stores, org_id, &refs.iter().collect::<Vec<_>>()).await?;
        self.evict_organisation(org_id)
    }
}
