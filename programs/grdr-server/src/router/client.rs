// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use grdr_crypto::FipsStartupMode;
use grdr_model::CodedError;
use grdr_proto::canonical::fleet::{LookupOrganisationRouteResponse, Route};
use jiff::Timestamp;
use reqwest::StatusCode;
use serde_json::json;
use url::Url;

use super::CODE_ROUTER_CLIENT;
use super::declaration::validate_origin;
use super::guard::RouteSource;
use super::route::verify_route;
use super::service::LOOKUP_ORGANISATION_ROUTE_PATH;

/// Settings required to build a hardened [`RouterClient`].
pub(crate) struct RouterClientConfig<'a> {
    pub(crate) origin: &'a str,
    pub(crate) public_key_b64: &'a str,
    pub(crate) timeout: Duration,
    pub(crate) max_response_bytes: usize,
    pub(crate) max_clock_skew_secs: u32,
    pub(crate) max_ttl_secs: u32,
    pub(crate) negative_ttl_secs: u32,
    pub(crate) capacity: usize,
    pub(crate) stale_if_error_s: u32,
    pub(crate) ca_pem: Option<&'a [u8]>,
    pub(crate) client_identity: Option<grdr_egress::ClientIdentityPem<'a>>,
    pub(crate) fips_mode: FipsStartupMode,
    pub(crate) allow_plaintext_loopback: bool,
}

/// Bounded O(1) amortized FIFO cache keyed by organisation id using monotonic generation stamps
/// so stale queue entries are skipped without scanning the map.
struct BoundedCache<V> {
    capacity: usize,
    next_seq: u64,
    entries: HashMap<String, (V, u64)>,
    order: VecDeque<(String, u64)>,
}

/// A cell's view of the router: asks it over HTTP using `grdr_egress` TLS policy, trusts only
/// valid non-future routes signed by the pinned key, keeps highest `directory_rev`, and caches
/// unknown-organisation answers separately for a short TTL so floods cannot evict live routes.
pub(crate) struct RouterClient {
    http: reqwest::Client,
    endpoint: Url,
    public_key_b64: String,
    positive: Mutex<BoundedCache<Route>>,
    negative: Mutex<BoundedCache<i64>>,
    max_response_bytes: usize,
    max_clock_skew_s: i64,
    max_ttl_s: u32,
    negative_ttl_s: i64,
    stale_if_error_s: i64,
}

impl<V> BoundedCache<V> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_seq: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, key: &str) -> Option<&V> {
        self.entries.get(key).map(|(value, _)| value)
    }

    fn remove(&mut self, key: &str) {
        self.entries.remove(key);
    }

    fn insert(&mut self, key: String, value: V) {
        if !self.entries.contains_key(&key) {
            self.evict_if_full();
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.entries.insert(key.clone(), (value, seq));
        self.order.push_back((key, seq));
        if self.order.len() > self.capacity.saturating_mul(4) {
            self.order
                .retain(|(k, s)| self.entries.get(k).is_some_and(|(_, cur)| *cur == *s));
        }
    }

    fn evict_if_full(&mut self) {
        while self.entries.len() >= self.capacity {
            let Some((key, seq)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&key).is_some_and(|(_, cur)| *cur == seq) {
                self.entries.remove(&key);
            }
        }
    }
}

impl RouterClient {
    pub(crate) fn new(cfg: RouterClientConfig<'_>) -> Result<Self, CodedError> {
        grdr_crypto::validate_public_key_b64(cfg.public_key_b64)
            .map_err(|err| failed(format!("the router public key is invalid: {err}")))?;
        let base = validate_origin(cfg.origin, cfg.allow_plaintext_loopback)?;
        let endpoint = base
            .join(LOOKUP_ORGANISATION_ROUTE_PATH)
            .map_err(|err| failed(format!("the router origin is not a URL: {err}")))?;
        let mut builder = reqwest::Client::builder()
            .https_only(base.scheme() == "https")
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(cfg.timeout);
        if base.scheme() == "https" {
            let tls_cfg = grdr_egress::tls_client_config_for_mode_with_identity(
                cfg.fips_mode,
                cfg.ca_pem,
                cfg.client_identity,
            )
            .map_err(|err| failed(format!("the router TLS settings were rejected: {err}")))?;
            builder = builder.tls_backend_preconfigured((*tls_cfg).clone());
        } else if cfg.client_identity.is_some() {
            return Err(failed(
                "client mTLS identity requires an https:// router origin".to_owned(),
            ));
        }
        let http = builder
            .build()
            .map_err(|err| failed(format!("the router client could not start: {err}")))?;
        Ok(Self {
            http,
            endpoint,
            public_key_b64: cfg.public_key_b64.to_owned(),
            positive: Mutex::new(BoundedCache::new(cfg.capacity)),
            negative: Mutex::new(BoundedCache::new(cfg.capacity)),
            max_response_bytes: cfg.max_response_bytes,
            max_clock_skew_s: i64::from(cfg.max_clock_skew_secs),
            max_ttl_s: cfg.max_ttl_secs,
            negative_ttl_s: i64::from(cfg.negative_ttl_secs),
            stale_if_error_s: i64::from(cfg.stale_if_error_s),
        })
    }

    async fn fetch(&self, organisation_id: &str) -> Result<Option<Route>, CodedError> {
        let response = self
            .http
            .post(self.endpoint.clone())
            .header("Connect-Protocol-Version", "1")
            .json(&json!({ "organisationId": organisation_id }))
            .send()
            .await
            .map_err(|err| failed(format!("the router did not answer: {}", err.without_url())))?;
        match response.status() {
            StatusCode::NOT_FOUND => return Ok(None),
            status if !status.is_success() => {
                return Err(failed(format!("the router answered {status}")));
            }
            _ => {}
        }
        let bytes = grdr_egress::read_bounded_body(response, self.max_response_bytes)
            .await
            .map_err(|err| failed(format!("the router's answer could not be read: {err}")))?;
        let answer: LookupOrganisationRouteResponse = serde_json::from_slice(&bytes)
            .map_err(|err| failed(format!("the router's answer is not a route: {err}")))?;
        let route = answer
            .route
            .ok_or_else(|| failed("the router's answer holds no route".to_owned()))?;
        verify_route(
            &self.public_key_b64,
            organisation_id,
            &route,
            Timestamp::now().as_second(),
            self.max_clock_skew_s,
            self.max_ttl_s,
        )
        .map_err(|refusal| failed(format!("the router's route was refused: {refusal:?}")))?;
        Ok(Some(route))
    }

    fn cached_route(&self, organisation_id: &str, now_s: i64, grace_s: i64) -> Option<Route> {
        let cache = self.positive.lock().unwrap_or_else(PoisonError::into_inner);
        cache
            .get(organisation_id)
            .filter(|route| {
                now_s
                    <= route
                        .issued_at_s
                        .saturating_add(i64::from(route.ttl_s))
                        .saturating_add(grace_s)
            })
            .cloned()
    }

    fn cached_missing(&self, organisation_id: &str, now_s: i64) -> bool {
        let cache = self.negative.lock().unwrap_or_else(PoisonError::into_inner);
        cache
            .get(organisation_id)
            .is_some_and(|expires_at_s| now_s <= *expires_at_s)
    }

    fn remember_route(&self, route: &Route) {
        {
            let mut cache = self.positive.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(held) = cache.get(&route.organisation_id)
                && (held.directory_rev > route.directory_rev
                    || (held.directory_rev == route.directory_rev
                        && held.issued_at_s > route.issued_at_s))
            {
                return;
            }
            cache.insert(route.organisation_id.clone(), route.clone());
        }
        let mut neg = self.negative.lock().unwrap_or_else(PoisonError::into_inner);
        neg.remove(&route.organisation_id);
    }

    fn remember_missing(&self, organisation_id: &str, now_s: i64) {
        let mut cache = self.negative.lock().unwrap_or_else(PoisonError::into_inner);
        cache.insert(
            organisation_id.to_owned(),
            now_s.saturating_add(self.negative_ttl_s),
        );
    }
}

impl RouteSource for RouterClient {
    fn lookup<'a>(
        &'a self,
        organisation_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Route>, CodedError>> {
        Box::pin(async move {
            let now_s = Timestamp::now().as_second();
            if let Some(route) = self.cached_route(organisation_id, now_s, 0) {
                return Ok(Some(route));
            }
            if self.cached_missing(organisation_id, now_s) {
                return Ok(None);
            }
            match self.fetch(organisation_id).await {
                Ok(Some(route)) => {
                    self.remember_route(&route);
                    Ok(Some(route))
                }
                Ok(None) => {
                    self.remember_missing(organisation_id, now_s);
                    Ok(None)
                }
                Err(err) => self
                    .cached_route(organisation_id, now_s, self.stale_if_error_s)
                    .map_or(Err(err), |route| Ok(Some(route))),
            }
        })
    }
}

fn failed(detail: String) -> CodedError {
    CodedError::new(
        CODE_ROUTER_CLIENT,
        format!("The router could not be asked: {detail}."),
        "Check the router origin and key this cell is configured with.",
    )
}
