// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use grdr_model::CodedError;
use grdr_proto::canonical::fleet::{LookupOrganisationRouteResponse, Route};
use jiff::Timestamp;
use reqwest::StatusCode;
use serde_json::json;
use url::Url;

use super::CODE_ROUTER_CLIENT;
use super::guard::RouteSource;
use super::route::verify_route;
use super::service::LOOKUP_ORGANISATION_ROUTE_PATH;

/// A cell's view of the router: asks it over HTTP, trusts only routes signed by the pinned key,
/// and keeps what it learned so a router outage serves routes stale for `stale_if_error_s`.
pub(crate) struct RouterClient {
    http: reqwest::Client,
    endpoint: Url,
    public_key_b64: String,
    cache: Mutex<BTreeMap<String, Route>>,
    capacity: usize,
    stale_if_error_s: i64,
}

impl RouterClient {
    pub(crate) fn new(
        origin: &str,
        public_key_b64: &str,
        timeout: Duration,
        capacity: usize,
        stale_if_error_s: u32,
    ) -> Result<Self, CodedError> {
        let endpoint = Url::parse(origin)
            .and_then(|base| base.join(LOOKUP_ORGANISATION_ROUTE_PATH))
            .map_err(|err| failed(format!("the router origin is not a URL: {err}")))?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|err| failed(format!("the router client could not start: {err}")))?;
        Ok(Self {
            http,
            endpoint,
            public_key_b64: public_key_b64.to_owned(),
            cache: Mutex::new(BTreeMap::new()),
            capacity,
            stale_if_error_s: i64::from(stale_if_error_s),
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
            .map_err(|err| failed(format!("the router did not answer: {err}")))?;
        match response.status() {
            StatusCode::NOT_FOUND => return Ok(None),
            status if !status.is_success() => {
                return Err(failed(format!("the router answered {status}")));
            }
            _ => {}
        }
        let answer: LookupOrganisationRouteResponse = response
            .json()
            .await
            .map_err(|err| failed(format!("the router's answer is not a route: {err}")))?;
        let route = answer
            .route
            .ok_or_else(|| failed("the router's answer holds no route".to_owned()))?;
        verify_route(
            &self.public_key_b64,
            organisation_id,
            &route,
            Timestamp::now().as_second(),
        )
        .map_err(|refusal| failed(format!("the router's route was refused: {refusal:?}")))?;
        Ok(Some(route))
    }

    fn cached(&self, organisation_id: &str, now_s: i64, grace_s: i64) -> Option<Route> {
        let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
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

    fn remember(&self, route: &Route) {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= self.capacity
            && !cache.contains_key(&route.organisation_id)
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, held)| held.issued_at_s)
                .map(|(id, _)| id.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(route.organisation_id.clone(), route.clone());
    }
}

impl RouteSource for RouterClient {
    fn lookup<'a>(
        &'a self,
        organisation_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Route>, CodedError>> {
        Box::pin(async move {
            let now_s = Timestamp::now().as_second();
            if let Some(route) = self.cached(organisation_id, now_s, 0) {
                return Ok(Some(route));
            }
            match self.fetch(organisation_id).await {
                Ok(Some(route)) => {
                    self.remember(&route);
                    Ok(Some(route))
                }
                Ok(None) => Ok(None),
                Err(err) => self
                    .cached(organisation_id, now_s, self.stale_if_error_s)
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
