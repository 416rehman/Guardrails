// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The signing keys of a trusted host product: the key set the organisation imported, or the one
//! the host publishes at an address, fetched through the egress policy and kept for
//! `jwks_cache_secs`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use grdr_egress::{EgressPolicy, validate_url};
use grdr_identity::ceiling_ref::is_safe_resource_string;
use grdr_identity::http_security::validate_exact_endpoint_url;
use grdr_identity::jwt_keys::ExternalJwkSet;
use tokio::sync::Mutex;

use super::runtime::{api_bad_request, api_denied};
use super::trust_anchors::fetch;
use super::types::FedError;
use crate::access::host_identity::{HostKeys, HostTrust};

struct CachedKeys {
    expires: Instant,
    keys: Arc<ExternalJwkSet>,
}

/// Fetched host key sets by address.
#[derive(Clone, Default)]
pub struct HostKeyCache(Arc<Mutex<BTreeMap<String, CachedKeys>>>);

impl HostKeyCache {
    pub(super) async fn keys(
        &self,
        trust: &HostTrust,
        ttl: Duration,
    ) -> Result<Arc<ExternalJwkSet>, FedError> {
        let url = match &trust.keys {
            HostKeys::Imported(keys) => return Ok(Arc::new(keys.clone())),
            HostKeys::Url(url) => url,
        };
        let mut cache = self.0.lock().await;
        let now = Instant::now();
        if let Some(hit) = cache.get(url).filter(|entry| entry.expires > now) {
            return Ok(Arc::clone(&hit.keys));
        }
        let document = fetch(url).await.map_err(|_| unreachable_keys())?;
        let json = serde_json::from_slice(&document).map_err(|_| unreachable_keys())?;
        let keys =
            Arc::new(ExternalJwkSet::from_public_json(&json).map_err(|_| unreachable_keys())?);
        cache.retain(|_, entry| entry.expires > now);
        if let Some(expires) = now.checked_add(ttl) {
            cache.insert(
                url.clone(),
                CachedKeys {
                    expires,
                    keys: Arc::clone(&keys),
                },
            );
        }
        Ok(keys)
    }
}

/// The address a host publishes its keys at: a public HTTPS endpoint the egress policy allows.
pub(super) fn checked_jwks_uri(input: &str) -> Result<String, FedError> {
    let bad = || api_bad_request("jwks_uri must be a public HTTPS endpoint");
    let unsafe_text = input
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\');
    if !input.starts_with("https://") || unsafe_text || !is_safe_resource_string(input) {
        return Err(bad());
    }
    validate_exact_endpoint_url(input, false).map_err(|_| bad())?;
    let policy = EgressPolicy::embedded().map_err(|_| bad())?;
    validate_url(input, &policy).map_err(|_| bad())?;
    Ok(input.to_owned())
}

fn unreachable_keys() -> FedError {
    api_denied("the host's signing keys could not be fetched")
}
