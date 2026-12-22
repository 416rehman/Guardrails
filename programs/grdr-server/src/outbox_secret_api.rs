// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use grdr_identity::keystore::OsKeystore;
use grdr_integrations::manifest::SecretRef;
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::OrgId;

use super::OutboxWorker;
use super::secrets;
use super::tuning::tuning;
use zeroize::Zeroizing;

/// Organisation, store and key of a cached secret.
type CacheSlot = (String, String, String);
/// When the value was read, and the value if the store had one.
type CacheEntry = (Instant, Option<Zeroizing<String>>);

/// Secret values read for callers who have not proved who they are yet, kept for the outbox's
/// secret recheck time. A value that is not provisioned is remembered too, so a caller who sends
/// requests in a loop cannot make the server read the secret store on every one.
#[derive(Default)]
pub(crate) struct SecretCache {
    entries: BTreeMap<CacheSlot, CacheEntry>,
}

impl OutboxWorker {
    /// Like `resolve_secret_refs`, for requests that arrive before the caller is verified.
    pub async fn resolve_secret_refs_cached(
        &self,
        org_id: &OrgId,
        refs: &[&SecretRef],
    ) -> Result<BTreeMap<String, String>, CodedError> {
        let ttl = Duration::from_secs(tuning()?.outbox.secret_recheck_secs);
        let now = Instant::now();
        let slot = |r: &SecretRef| (org_id.as_str().to_owned(), r.store.clone(), r.key.clone());
        let stale: Vec<&SecretRef> = {
            let cache = self.lock_secret_cache()?;
            refs.iter()
                .copied()
                .filter(|r| {
                    cache
                        .entries
                        .get(&slot(r))
                        .is_none_or(|(at, _)| now.saturating_duration_since(*at) >= ttl)
                })
                .collect()
        };
        if !stale.is_empty() {
            let mut fresh = self.resolve_secret_refs(org_id, &stale).await?;
            let mut cache = self.lock_secret_cache()?;
            for r in stale {
                let value = fresh.remove(&r.key).map(Zeroizing::new);
                cache.entries.insert(slot(r), (now, value));
            }
        }
        let cache = self.lock_secret_cache()?;
        Ok(refs
            .iter()
            .filter_map(|r| {
                let (_, value) = cache.entries.get(&slot(r))?;
                value.as_ref().map(|v| (r.key.clone(), v.to_string()))
            })
            .collect())
    }

    pub(super) fn forget_cached_secrets(&self, org_id: &OrgId) -> Result<(), CodedError> {
        self.lock_secret_cache()?
            .entries
            .retain(|(org, _, _), _| org != org_id.as_str());
        Ok(())
    }

    fn lock_secret_cache(&self) -> Result<std::sync::MutexGuard<'_, SecretCache>, CodedError> {
        self.secret_cache.lock().map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Outbox secret cache mutex poisoned.",
                "Restart grdr-server.",
            )
        })
    }

    /// Checks the keystore and records whether keystore refs can resolve. Safe to repeat: a
    /// keystore that recovers becomes usable again.
    pub(super) async fn reprobe_keystore(&self) {
        let Some(store) = self.keystore.as_deref() else {
            return;
        };
        match secrets::probe_keystore(store).await {
            Ok(()) => {
                if !self.keystore_usable.swap(true, Ordering::SeqCst) {
                    tracing::info!("outbox keystore is usable again");
                }
            }
            Err(detail) => {
                self.keystore_usable.store(false, Ordering::SeqCst);
                tracing::error!(
                    detail,
                    "outbox keystore is unavailable, so keystore SecretRefs cannot resolve; use env SecretRefs or run where the keystore works"
                );
            }
        }
    }

    pub(super) fn secret_stores(&self) -> secrets::SecretStores<'_> {
        secrets::SecretStores {
            keystore: self.usable_keystore(),
            openbao: self.openbao.as_deref(),
            env_grants: &self.env_grants,
        }
    }

    pub(super) fn usable_keystore(&self) -> Option<&OsKeystore> {
        self.keystore
            .as_deref()
            .filter(|_| self.keystore_usable.load(Ordering::SeqCst))
    }

    pub async fn provision_secret(
        &self,
        org_id: &OrgId,
        key: &str,
        value: &str,
    ) -> Result<(), CodedError> {
        if !self.keystore_usable.load(Ordering::SeqCst) {
            self.reprobe_keystore().await;
        }
        secrets::provision_secret(self.usable_keystore(), org_id, key, value).await?;
        self.wake_notify.notify_one();
        Ok(())
    }

    #[cfg(test)]
    pub fn set_org_secret(
        &self,
        org_id: &OrgId,
        secret_key: &str,
        secret_value: String,
    ) -> Result<(), CodedError> {
        use grdr_model::error::CODE_INVALID_INPUT;
        if secret_key.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Outbox secret key cannot be empty.",
                "Provide SecretRef key.",
            ));
        }
        self.lock_engine()?
            .orgs
            .entry(org_id.clone())
            .or_default()
            .secrets
            .insert(secret_key.to_owned(), secret_value);
        Ok(())
    }

    pub async fn resolve_secret_refs(
        &self,
        org_id: &OrgId,
        refs: &[&SecretRef],
    ) -> Result<BTreeMap<String, String>, CodedError> {
        let preset = self
            .lock_engine()?
            .orgs
            .get(org_id)
            .map(|o| o.secrets.clone())
            .unwrap_or_default();
        Ok(secrets::resolve_refs(self.secret_stores(), org_id, refs, &preset).await)
    }
}
