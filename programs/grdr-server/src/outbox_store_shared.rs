// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_model::CodedError;
use grdr_ports::{JobRecord, OrgId, SingleCtx};
use grdr_rel_postgres::{
    OutboxMetadata, OutboxMetadataKind, OutboxSeal, OutboxSealDomain, PostgresRelationalStore,
    outbox_endpoint_error as endpoint_error, outbox_protected_data_error as protected_data_error,
};
use zeroize::Zeroizing;

use super::{
    DeadLetterEntry, OutboxDestinationSpec, OutboxStorage, OutboxStore, StoredJobEnvelope,
};

#[cfg(test)]
#[path = "outbox_store_shared_tests.rs"]
mod tests;

/// The organisations whose outbox rows a shared worker reads; the organisation directory in
/// production, so the tenant role never lists another organisation itself.
pub(crate) type OrganisationSource = Arc<dyn Fn() -> Result<Vec<OrgId>, CodedError> + Send + Sync>;

pub(crate) trait SharedMetadata: Send + Sync {
    fn outbox_delivery_signer(&self, seal: &OutboxSeal) -> Result<SigningKeypair, CodedError>;
    fn outbox_metadata(
        &self,
        ctx: &SingleCtx,
        kind: OutboxMetadataKind,
    ) -> Result<Vec<String>, CodedError>;
}

pub(super) struct SharedOutbox {
    pub(super) postgres: Arc<PostgresRelationalStore>,
    pub(super) organisations: OrganisationSource,
    metadata: Arc<dyn SharedMetadata>,
    seal: OutboxSeal,
    pub(super) signer: SigningKeypair,
}

impl SharedMetadata for PostgresRelationalStore {
    fn outbox_delivery_signer(&self, seal: &OutboxSeal) -> Result<SigningKeypair, CodedError> {
        PostgresRelationalStore::outbox_delivery_signer(self, seal)
    }

    fn outbox_metadata(
        &self,
        ctx: &SingleCtx,
        kind: OutboxMetadataKind,
    ) -> Result<Vec<String>, CodedError> {
        PostgresRelationalStore::outbox_metadata(self, ctx, kind)
    }
}

impl OutboxStore {
    pub(in crate::store::surfaces_exports::outbox) fn encode_job(
        &self,
        ctx: &SingleCtx,
        key: &str,
        env: &StoredJobEnvelope,
    ) -> Result<String, CodedError> {
        let json = serde_json::to_string(&env).map_err(|_| protected_data_error())?;
        match &self.storage {
            OutboxStorage::Shared(shared) => shared.seal.seal(
                OutboxSealDomain::Job,
                ctx.organisation_id(),
                key,
                Zeroizing::new(json).as_bytes(),
            ),
            _ => Ok(json),
        }
    }

    pub(in crate::store::surfaces_exports::outbox) fn decode_job(
        &self,
        ctx: &SingleCtx,
        job: &JobRecord,
    ) -> Result<StoredJobEnvelope, CodedError> {
        match &self.storage {
            OutboxStorage::Shared(shared) => shared.open_json(
                OutboxSealDomain::Job,
                ctx.organisation_id(),
                &job.idempotency_key,
                &job.payload_json,
            ),
            _ => serde_json::from_str(&job.payload_json).map_err(|_| protected_data_error()),
        }
    }

    pub(in crate::store::surfaces_exports::outbox) fn encode_shared_dead_letter(
        &self,
        org: &OrgId,
        entry: &DeadLetterEntry,
    ) -> Result<String, CodedError> {
        let OutboxStorage::Shared(shared) = &self.storage else {
            return Err(super::super::bootstrap::missing_postgres());
        };
        let json = Zeroizing::new(serde_json::to_vec(entry).map_err(|_| protected_data_error())?);
        shared
            .seal
            .seal_dead_letter(org, &entry.item_id, &entry.destination_id, &json)
    }

    pub(in crate::store::surfaces_exports::outbox) fn decode_shared_dead_letter(
        &self,
        org: &OrgId,
        json: &str,
    ) -> Result<DeadLetterEntry, CodedError> {
        let OutboxStorage::Shared(shared) = &self.storage else {
            return Err(super::super::bootstrap::missing_postgres());
        };
        let stored = shared.seal.open_dead_letter(org, json)?;
        let entry: DeadLetterEntry =
            serde_json::from_slice(&stored.entry_json).map_err(|_| protected_data_error())?;
        if entry.item_id != stored.item_id || entry.destination_id != stored.destination_id {
            return Err(protected_data_error());
        }
        Ok(entry)
    }

    pub(in crate::store::surfaces_exports::outbox) fn shared_destination(
        &self,
        ctx: &SingleCtx,
        id: &str,
    ) -> Result<Option<OutboxDestinationSpec>, CodedError> {
        let OutboxStorage::Shared(shared) = &self.storage else {
            return Err(super::super::bootstrap::missing_postgres());
        };
        shared
            .postgres
            .outbox_destination(ctx, id)?
            .map(|json| {
                let spec = shared.open_destination(ctx.organisation_id(), &json)?;
                if spec.destination_id != id {
                    return Err(endpoint_error());
                }
                Ok(spec)
            })
            .transpose()
    }
}

impl SharedOutbox {
    pub(super) fn open_with_metadata(
        postgres: Arc<PostgresRelationalStore>,
        metadata: Arc<dyn SharedMetadata>,
        organisations: OrganisationSource,
        key: AeadKey,
    ) -> Result<Self, CodedError> {
        let seal = OutboxSeal::new(key);
        let signer = metadata.outbox_delivery_signer(&seal)?;
        Ok(Self {
            postgres,
            organisations,
            metadata,
            seal,
            signer,
        })
    }

    fn open_json<T: serde::de::DeserializeOwned>(
        &self,
        domain: OutboxSealDomain,
        org: &OrgId,
        id: &str,
        value: &str,
    ) -> Result<T, CodedError> {
        let plaintext = self.seal.open(domain, org, id, value)?;
        serde_json::from_slice(&plaintext).map_err(|_| protected_data_error())
    }

    pub(super) fn save_destination(
        &self,
        ctx: &SingleCtx,
        spec: &OutboxDestinationSpec,
    ) -> Result<(), CodedError> {
        let plain = serde_json::to_value(spec).map_err(|_| protected_data_error())?;
        let json = self.seal.seal_destination(ctx.organisation_id(), plain)?;
        self.postgres.save_outbox_metadata(
            ctx,
            OutboxMetadata::Destination {
                id: &spec.destination_id,
                json: &json,
            },
        )
    }

    pub(super) fn load_destinations(
        &self,
    ) -> Result<Vec<(OrgId, OutboxDestinationSpec)>, CodedError> {
        let mut destinations = Vec::new();
        for org in (self.organisations)()? {
            for spec in self.organisation_destinations(&org)? {
                destinations.push((org.clone(), spec));
            }
        }
        Ok(destinations)
    }

    /// One organisation's destinations, whether or not it is still served, so deleting it can
    /// name every credential they hold.
    pub(super) fn organisation_destinations(
        &self,
        org: &OrgId,
    ) -> Result<Vec<OutboxDestinationSpec>, CodedError> {
        let ctx = SingleCtx::new(org.clone());
        let mut destinations = Vec::new();
        for json in self
            .metadata
            .outbox_metadata(&ctx, OutboxMetadataKind::Destination)?
        {
            match self.open_destination(org, &json) {
                Ok(spec) => destinations.push(spec),
                Err(err) => {
                    tracing::error!(code = %err.code, organisation = %org, "Could not open shared destination")
                }
            }
        }
        Ok(destinations)
    }

    pub(super) fn load_pairs<T: serde::de::DeserializeOwned>(
        &self,
        kind: OutboxMetadataKind,
    ) -> Result<Vec<(OrgId, T)>, CodedError> {
        let mut rows = Vec::new();
        for org in (self.organisations)()? {
            let ctx = SingleCtx::new(org.clone());
            for json in self.metadata.outbox_metadata(&ctx, kind)? {
                match serde_json::from_str(&json) {
                    Ok(value) => rows.push((org.clone(), value)),
                    Err(_) => tracing::error!(
                        organisation = %org,
                        "An outbox metadata row could not be read and was left in place for repair"
                    ),
                }
            }
        }
        Ok(rows)
    }

    fn open_destination(
        &self,
        org: &OrgId,
        json: &str,
    ) -> Result<OutboxDestinationSpec, CodedError> {
        serde_json::from_value(self.seal.open_destination(org, json)?).map_err(|_| endpoint_error())
    }
}
