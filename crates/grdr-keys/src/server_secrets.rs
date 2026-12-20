// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The server's own long-lived secrets: the signing key devices pin and the lake KEK that
//! protects stored events. Each is an Ed25519 seed wrapped by the root back end and kept as a
//! record in the cluster's shared store, so every replica opens the same keys and none keeps a
//! secret file. The root back end is called once per secret at start.

use zeroize::Zeroizing;

use grdr_crypto::SigningKeypair;
use grdr_ports::{
    KeyError, KeyFailure, KeyPort, KvSnapshotRepo, RootBinding, SingleCtx, TenantCtx,
    WrappedRootSecret,
};

/// The key-value namespace the wrapped records live in, beside the rest of the installation's
/// state.
pub const SERVER_SECRETS_NAMESPACE: &str = "server_secrets";

const SECRET_KEK_VERSION: u32 = 1;

/// Which of the server's secrets a record holds. A record opens only for its own secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerSecret {
    SigningKey,
    LakeKek,
}

/// The cluster's shared store of wrapped secrets for one organisation. A record written by one
/// replica is read by every other.
pub trait SecretRecords {
    /// The organisation whose secret records this handle reads, writes, and destroys.
    fn organisation(&self) -> &str;

    fn read(&self, secret: ServerSecret) -> Result<Option<String>, KeyError>;

    /// Stores `record` only while none exists. Returns `false` when another replica stored one
    /// first, which is then the record to use.
    fn insert(&self, secret: ServerSecret, record: &str) -> Result<bool, KeyError>;

    /// Removes the wrapped record for `secret` if present.
    fn delete(&self, secret: ServerSecret) -> Result<(), KeyError>;
}

/// The records in the installation's key-value store, which every replica shares.
pub struct KvSecretRecords<'a> {
    repo: &'a dyn KvSnapshotRepo,
    ctx: SingleCtx,
}

/// The opened secrets, held in memory only.
pub struct ServerSecrets {
    signing_key: SigningKeypair,
    lake_kek: SigningKeypair,
}

impl ServerSecret {
    pub const ALL: [Self; 2] = [Self::SigningKey, Self::LakeKek];

    /// The record's name in the shared store.
    pub const fn record_name(self) -> &'static str {
        match self {
            Self::SigningKey => "signing-key",
            Self::LakeKek => "lake-kek",
        }
    }

    fn binding_organisation(self, organisation: &str) -> String {
        format!("grdr:server:{organisation}:{}", self.record_name())
    }
}

impl<'a> KvSecretRecords<'a> {
    pub fn new(repo: &'a dyn KvSnapshotRepo, ctx: SingleCtx) -> Self {
        Self { repo, ctx }
    }
}

impl SecretRecords for KvSecretRecords<'_> {
    fn organisation(&self) -> &str {
        self.ctx.organisation_id().as_str()
    }

    fn read(&self, secret: ServerSecret) -> Result<Option<String>, KeyError> {
        self.repo
            .get_kv(
                &TenantCtx::Single(self.ctx.clone()),
                SERVER_SECRETS_NAMESPACE,
                secret.record_name(),
            )
            .map_err(|e| KeyError::new(KeyFailure::Unavailable, e))
    }

    fn insert(&self, secret: ServerSecret, record: &str) -> Result<bool, KeyError> {
        self.repo
            .put_kv_if_unchanged(
                &self.ctx,
                SERVER_SECRETS_NAMESPACE,
                secret.record_name(),
                None,
                record,
            )
            .map_err(|e| KeyError::new(KeyFailure::Unavailable, e))
    }

    fn delete(&self, secret: ServerSecret) -> Result<(), KeyError> {
        self.repo
            .delete_kv(&self.ctx, SERVER_SECRETS_NAMESPACE, secret.record_name())
            .map_err(|e| KeyError::new(KeyFailure::Unavailable, e))
    }
}

impl ServerSecrets {
    /// Opens both secrets, creating each the first time any replica starts.
    pub fn open_or_create(
        port: &dyn KeyPort,
        records: &dyn SecretRecords,
    ) -> Result<Self, KeyError> {
        Ok(Self {
            signing_key: open_or_create_one(port, records, ServerSecret::SigningKey)?,
            lake_kek: open_or_create_one(port, records, ServerSecret::LakeKek)?,
        })
    }

    /// Destroys every wrapped server secret record for the organisation.
    pub fn destroy(records: &dyn SecretRecords) -> Result<(), KeyError> {
        for secret in ServerSecret::ALL {
            records.delete(secret)?;
        }
        Ok(())
    }

    pub fn signing_key(&self) -> &SigningKeypair {
        &self.signing_key
    }

    pub fn lake_kek(&self) -> &SigningKeypair {
        &self.lake_kek
    }
}

/// Opens a wrapped record previously read from [`SecretRecords::read`] for `organisation`.
pub fn open_secret_record(
    port: &dyn KeyPort,
    organisation: &str,
    secret: ServerSecret,
    record: &str,
) -> Result<SigningKeypair, KeyError> {
    open_record(port, organisation, secret, record)
}

/// Stores `keypair` as `secret` unless a record already exists, and returns the key the store
/// holds. The caller compares its key id with `keypair`'s to tell a repeat of the same import
/// from a store that holds another key.
pub fn import_secret(
    port: &dyn KeyPort,
    records: &dyn SecretRecords,
    secret: ServerSecret,
    keypair: SigningKeypair,
) -> Result<SigningKeypair, KeyError> {
    if let Some(record) = records.read(secret)? {
        return open_record(port, records.organisation(), secret, &record);
    }
    place(port, records, secret, keypair)
}

fn open_or_create_one(
    port: &dyn KeyPort,
    records: &dyn SecretRecords,
    secret: ServerSecret,
) -> Result<SigningKeypair, KeyError> {
    if let Some(record) = records.read(secret)? {
        return open_record(port, records.organisation(), secret, &record);
    }
    let fresh = SigningKeypair::generate().map_err(|_| {
        KeyError::unavailable(
            "A server key could not be generated.",
            "Check OS entropy availability.",
        )
    })?;
    place(port, records, secret, fresh)
}

/// Stores `keypair` and uses it, or uses the record another replica stored first.
fn place(
    port: &dyn KeyPort,
    records: &dyn SecretRecords,
    secret: ServerSecret,
    keypair: SigningKeypair,
) -> Result<SigningKeypair, KeyError> {
    let org = records.organisation();
    let record = seal_record(port, org, secret, &keypair)?;
    if records.insert(secret, &record)? {
        return Ok(keypair);
    }
    let stored = records.read(secret)?.ok_or_else(|| {
        KeyError::unavailable(
            format!("The {} record disappeared.", secret.record_name()),
            "Retry the start.",
        )
    })?;
    open_record(port, org, secret, &stored)
}

fn seal_record(
    port: &dyn KeyPort,
    organisation: &str,
    secret: ServerSecret,
    keypair: &SigningKeypair,
) -> Result<String, KeyError> {
    let binding_org = secret.binding_organisation(organisation);
    let binding = RootBinding {
        organisation: &binding_org,
        kek_version: SECRET_KEK_VERSION,
    };
    let seed = Zeroizing::new(keypair.seed_b64());
    let wrapped = port.root_wrap(&binding, seed.as_bytes())?;
    serde_json::to_string(&wrapped).map_err(|_| {
        KeyError::integrity(
            "A wrapped server key could not be written.",
            "Report this to the maintainers.",
        )
    })
}

fn open_record(
    port: &dyn KeyPort,
    organisation: &str,
    secret: ServerSecret,
    record: &str,
) -> Result<SigningKeypair, KeyError> {
    let corrupt = || {
        KeyError::integrity(
            format!("The stored {} did not authenticate.", secret.record_name()),
            "Restore the database the cluster's servers share, or the Keys back end that wrapped it.",
        )
    };
    let wrapped: WrappedRootSecret = serde_json::from_str(record).map_err(|_| corrupt())?;
    if wrapped.backend != port.backend() || wrapped.key_ref != port.key_ref() {
        return Err(crate::foreign_key_error());
    }
    let binding_org = secret.binding_organisation(organisation);
    let binding = RootBinding {
        organisation: &binding_org,
        kek_version: SECRET_KEK_VERSION,
    };
    let seed = port.root_unwrap(&binding, &wrapped)?;
    let text = std::str::from_utf8(seed.expose()).map_err(|_| corrupt())?;
    SigningKeypair::from_seed_b64(text).map_err(|_| corrupt())
}
