// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use grdr_crypto::{AeadKey, SigningKeypair, open_token, seal_token};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{JobRecord, OrgId, SingleCtx};
use grdr_rel_postgres::{OutboxMetadata, OutboxMetadataKind, PostgresRelationalStore};
use zeroize::Zeroizing;

use super::{
    DeadLetterEntry, OutboxDestinationSpec, OutboxStorage, OutboxStore, StoredJobEnvelope,
};

#[cfg(test)]
#[path = "outbox_store_shared_tests.rs"]
mod tests;

const ENDPOINT_DOMAIN: &str = "grdr.outbox.endpoint.v1";
const JOB_DOMAIN: &str = "grdr.outbox.job.v1";
const DEAD_LETTER_DOMAIN: &str = "grdr.outbox.dead-letter.v1";
const SIGNING_SEED_DOMAIN: &str = "grdr.outbox.signing-seed.v1";

#[derive(serde::Serialize, serde::Deserialize)]
struct SharedDeadLetter {
    item_id: String,
    destination_id: String,
    sealed: String,
}

/// The organisations whose outbox rows a shared worker reads; the organisation directory in
/// production, so the tenant role never lists another organisation itself.
pub(crate) type OrganisationSource = Arc<dyn Fn() -> Result<Vec<OrgId>, CodedError> + Send + Sync>;

pub(crate) trait SharedMetadata: Send + Sync {
    fn outbox_signing_seed(&self, sealed: &str) -> Result<String, CodedError>;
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
    key: AeadKey,
    pub(super) signer: SigningKeypair,
}

impl SharedMetadata for PostgresRelationalStore {
    fn outbox_signing_seed(&self, sealed: &str) -> Result<String, CodedError> {
        Self::outbox_signing_seed(self, sealed)
    }

    fn outbox_metadata(
        &self,
        ctx: &SingleCtx,
        kind: OutboxMetadataKind,
    ) -> Result<Vec<String>, CodedError> {
        Self::outbox_metadata(self, ctx, kind)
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
            OutboxStorage::Shared(shared) => shared.seal(
                JOB_DOMAIN,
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
                JOB_DOMAIN,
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
        let sealed = shared.seal(DEAD_LETTER_DOMAIN, org, &entry.item_id, &json)?;
        serde_json::to_string(&SharedDeadLetter {
            item_id: entry.item_id.clone(),
            destination_id: entry.destination_id.clone(),
            sealed,
        })
        .map_err(|_| protected_data_error())
    }

    pub(in crate::store::surfaces_exports::outbox) fn decode_shared_dead_letter(
        &self,
        org: &OrgId,
        json: &str,
    ) -> Result<DeadLetterEntry, CodedError> {
        let OutboxStorage::Shared(shared) = &self.storage else {
            return Err(super::super::bootstrap::missing_postgres());
        };
        let stored: SharedDeadLetter =
            serde_json::from_str(json).map_err(|_| protected_data_error())?;
        let entry: DeadLetterEntry =
            shared.open_json(DEAD_LETTER_DOMAIN, org, &stored.item_id, &stored.sealed)?;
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
        let signer = cluster_signer(&key, |sealed| metadata.outbox_signing_seed(sealed))?;
        Ok(Self {
            postgres,
            organisations,
            metadata,
            key,
            signer,
        })
    }

    fn seal(
        &self,
        domain: &str,
        org: &OrgId,
        id: &str,
        bytes: &[u8],
    ) -> Result<String, CodedError> {
        seal_token(&self.key, domain, scoped_aad(org, id).as_bytes(), bytes)
            .map_err(|_| protected_data_error())
    }

    fn open_json<T: serde::de::DeserializeOwned>(
        &self,
        domain: &str,
        org: &OrgId,
        id: &str,
        value: &str,
    ) -> Result<T, CodedError> {
        let plaintext = Zeroizing::new(
            open_token(&self.key, domain, scoped_aad(org, id).as_bytes(), value)
                .map_err(|_| protected_data_error())?,
        );
        serde_json::from_slice(&plaintext).map_err(|_| protected_data_error())
    }

    pub(super) fn save_destination(
        &self,
        ctx: &SingleCtx,
        spec: &OutboxDestinationSpec,
    ) -> Result<(), CodedError> {
        let sealed = self.seal(
            ENDPOINT_DOMAIN,
            ctx.organisation_id(),
            &spec.destination_id,
            spec.endpoint_url.as_bytes(),
        )?;
        let mut stored = spec.clone();
        stored.endpoint_url = sealed;
        let json = serde_json::to_string(&stored).map_err(|_| endpoint_error())?;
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
        let mut spec: OutboxDestinationSpec =
            serde_json::from_str(json).map_err(|_| endpoint_error())?;
        let aad = scoped_aad(org, &spec.destination_id);
        let opened = Zeroizing::new(
            open_token(
                &self.key,
                ENDPOINT_DOMAIN,
                aad.as_bytes(),
                &spec.endpoint_url,
            )
            .map_err(|_| endpoint_error())?,
        );
        spec.endpoint_url = std::str::from_utf8(&opened)
            .map_err(|_| endpoint_error())?
            .to_owned();
        Ok(spec)
    }
}

fn scoped_aad(org: &OrgId, id: &str) -> String {
    format!("{}\0{id}", org.as_str())
}

fn protected_data_error() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "Could not protect or read shared delivery data.",
        "Check the shared outbox key and relational store.",
    )
}

fn endpoint_error() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The shared delivery endpoint could not be protected or read.",
        "Check the shared outbox key and destination settings.",
    )
}

/// The cluster's outbox signing key. `store_seed` saves the sealed candidate when no seed is
/// stored yet and returns the stored one; a key that cannot open it is refused.
fn cluster_signer(
    key: &AeadKey,
    store_seed: impl FnOnce(&str) -> Result<String, CodedError>,
) -> Result<SigningKeypair, CodedError> {
    let candidate = SigningKeypair::generate().map_err(|_| protected_data_error())?;
    let seed = Zeroizing::new(candidate.seed_b64());
    let sealed = seal_token(key, SIGNING_SEED_DOMAIN, &[], seed.as_bytes())
        .map_err(|_| protected_data_error())?;
    let stored = store_seed(&sealed)?;
    let seed = Zeroizing::new(
        open_token(key, SIGNING_SEED_DOMAIN, &[], &stored).map_err(|_| protected_data_error())?,
    );
    let decoded = std::str::from_utf8(&seed).map_err(|_| protected_data_error())?;
    SigningKeypair::from_seed_b64(decoded).map_err(|_| protected_data_error())
}
