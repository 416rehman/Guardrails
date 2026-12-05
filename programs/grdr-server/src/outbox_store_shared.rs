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

pub(super) struct SharedOutbox {
    pub(super) postgres: Arc<PostgresRelationalStore>,
    seal: OutboxSeal,
    pub(super) signer: SigningKeypair,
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
    pub(super) fn open(
        postgres: Arc<PostgresRelationalStore>,
        key: AeadKey,
    ) -> Result<Self, CodedError> {
        let seal = OutboxSeal::new(key);
        let candidate = SigningKeypair::generate().map_err(|_| protected_data_error())?;
        let seed = Zeroizing::new(candidate.seed_b64());
        let sealed = seal.seal_signing_seed(seed.as_bytes())?;
        let stored = postgres.outbox_signing_seed(&sealed)?;
        let seed = seal.open_signing_seed(&stored)?;
        let decoded = std::str::from_utf8(&seed).map_err(|_| protected_data_error())?;
        let signer = SigningKeypair::from_seed_b64(decoded).map_err(|_| protected_data_error())?;
        Ok(Self {
            postgres,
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
        for org in self.postgres.outbox_organisations()? {
            let ctx = SingleCtx::new(org.clone());
            for json in self
                .postgres
                .outbox_metadata(&ctx, OutboxMetadataKind::Destination)?
            {
                match self.open_destination(&org, &json) {
                    Ok(spec) => destinations.push((org.clone(), spec)),
                    Err(err) => {
                        tracing::error!(code = %err.code, organisation = %org, "Could not open shared destination")
                    }
                }
            }
        }
        Ok(destinations)
    }

    fn open_destination(
        &self,
        org: &OrgId,
        json: &str,
    ) -> Result<OutboxDestinationSpec, CodedError> {
        serde_json::from_value(self.seal.open_destination(org, json)?).map_err(|_| endpoint_error())
    }
}
