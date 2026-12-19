// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use grdr_model::CodedError;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::directory::{Directory, OrganisationRoute};

/// A directory shard a router reads. A shard is one region's directory; the router never
/// assumes an organisation lives in a particular one.
pub(crate) trait DirectoryShard: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn home_route(&self, organisation_id: &str) -> Result<Option<OrganisationRoute>, CodedError>;
    fn provider_routes(&self, provider_id: &str) -> Result<Vec<OrganisationRoute>, CodedError>;
}

/// The bounds of one read across shards, from `[server.router]` of `contracts/limits.toml`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FanOutBounds {
    pub(crate) timeout: Duration,
    pub(crate) parallel_max: usize,
}

/// What the shards that answered returned, merged on `organisation_id`, and the shards that
/// did not answer, so a missing organisation is never mistaken for an absent one.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Gathered {
    pub(crate) routes: Vec<OrganisationRoute>,
    pub(crate) unavailable: Vec<String>,
}

/// A read of every shard at once, at most `parallel_max` in flight.
pub(crate) struct FanOut {
    shards: Vec<Arc<dyn DirectoryShard>>,
    bounds: FanOutBounds,
    slots: Arc<Semaphore>,
}

impl DirectoryShard for Directory {
    fn name(&self) -> &str {
        Directory::name(self)
    }

    fn home_route(&self, organisation_id: &str) -> Result<Option<OrganisationRoute>, CodedError> {
        Directory::home_route(self, organisation_id)
    }

    fn provider_routes(&self, provider_id: &str) -> Result<Vec<OrganisationRoute>, CodedError> {
        Directory::provider_routes(self, provider_id)
    }
}

impl FanOut {
    pub(crate) fn new(shards: Vec<Arc<dyn DirectoryShard>>, bounds: FanOutBounds) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(bounds.parallel_max)),
            shards,
            bounds,
        }
    }

    pub(crate) async fn organisation(&self, organisation_id: &str) -> Gathered {
        let id = organisation_id.to_owned();
        self.gather(move |shard| {
            shard
                .home_route(&id)
                .map(|route| route.into_iter().collect())
        })
        .await
    }

    pub(crate) async fn provider(&self, provider_id: &str) -> Gathered {
        let id = provider_id.to_owned();
        self.gather(move |shard| shard.provider_routes(&id)).await
    }

    async fn gather<F>(&self, read: F) -> Gathered
    where
        F: Fn(&dyn DirectoryShard) -> Result<Vec<OrganisationRoute>, CodedError>
            + Clone
            + Send
            + 'static,
    {
        let mut reads = JoinSet::new();
        for (index, shard) in self.shards.iter().enumerate() {
            let shard = Arc::clone(shard);
            let slots = Arc::clone(&self.slots);
            let read = read.clone();
            let timeout = self.bounds.timeout;
            reads.spawn(async move {
                let answer = tokio::time::timeout(timeout, async {
                    let slot = slots.acquire_owned().await.ok()?;
                    let worker = Arc::clone(&shard);
                    tokio::task::spawn_blocking(move || {
                        let rows = read(worker.as_ref());
                        drop(slot);
                        rows
                    })
                    .await
                    .ok()
                })
                .await;
                let rows = match answer {
                    Ok(Some(Ok(rows))) => Some(rows),
                    Ok(Some(Err(_))) | Ok(None) | Err(_) => None,
                };
                (index, shard.name().to_owned(), rows)
            });
        }
        let mut answers = Vec::new();
        while let Some(done) = reads.join_next().await {
            if let Ok(answer) = done {
                answers.push(answer);
            }
        }
        for (index, shard) in self.shards.iter().enumerate() {
            if !answers.iter().any(|(answered, _, _)| *answered == index) {
                answers.push((index, shard.name().to_owned(), None));
            }
        }
        answers.sort_by_key(|(index, _, _)| *index);
        merge(answers)
    }
}

/// Merges shard answers, given in shard order, on `organisation_id`: the first shard to name an
/// organisation owns it.
fn merge(answers: Vec<(usize, String, Option<Vec<OrganisationRoute>>)>) -> Gathered {
    let mut merged: BTreeMap<String, OrganisationRoute> = BTreeMap::new();
    let mut unavailable = Vec::new();
    for (_, name, rows) in answers {
        match rows {
            Some(rows) => {
                for route in rows {
                    merged.entry(route.organisation_id.clone()).or_insert(route);
                }
            }
            None => unavailable.push(name),
        }
    }
    Gathered {
        routes: merged.into_values().collect(),
        unavailable,
    }
}
