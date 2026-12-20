// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use grdr_model::CodedError;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::warn;

use super::declaration::ShardState;
use super::directory::{Directory, OrganisationRoute, ReadOp};

/// A directory shard a router reads. A shard is one region's directory; the router never
/// assumes an organisation lives in a particular one.
pub(crate) trait DirectoryShard: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn home_route(&self, organisation_id: &str) -> Result<Option<OrganisationRoute>, CodedError>;
    fn provider_routes(
        &self,
        provider_id: &str,
        limit: usize,
    ) -> Result<Vec<OrganisationRoute>, CodedError>;
    fn next_op_id(&self) -> u64 {
        0
    }
    fn home_route_op(
        &self,
        organisation_id: &str,
        _op: &ReadOp,
    ) -> Result<Option<OrganisationRoute>, CodedError> {
        self.home_route(organisation_id)
    }
    fn provider_routes_op(
        &self,
        provider_id: &str,
        limit: usize,
        _op: &ReadOp,
    ) -> Result<Vec<OrganisationRoute>, CodedError> {
        self.provider_routes(provider_id, limit)
    }
    fn interrupt(&self) {}
    fn interrupt_op(&self, _op_id: u64) {
        self.interrupt();
    }
}

struct InterruptOnDrop {
    shard: Arc<dyn DirectoryShard>,
    op: Arc<ReadOp>,
    finished: Arc<AtomicBool>,
}

impl Drop for InterruptOnDrop {
    fn drop(&mut self) {
        if !self.finished.load(Ordering::Acquire) {
            self.op.cancelled.store(true, Ordering::Release);
            self.shard.interrupt_op(self.op.id);
        }
    }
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

/// Reads across shards with separate concurrency budgets so provider fan-out cannot starve
/// single-organisation lookups.
pub(crate) struct FanOut {
    shards: Vec<Arc<dyn DirectoryShard>>,
    bounds: FanOutBounds,
    org_slots: Arc<Semaphore>,
    provider_slots: Arc<Semaphore>,
}

impl DirectoryShard for Directory {
    fn name(&self) -> &str {
        Directory::name(self)
    }

    fn home_route(&self, organisation_id: &str) -> Result<Option<OrganisationRoute>, CodedError> {
        let op = ReadOp::new(self.next_op_id());
        Directory::home_route_op(self, organisation_id, &op)
    }

    fn provider_routes(
        &self,
        provider_id: &str,
        limit: usize,
    ) -> Result<Vec<OrganisationRoute>, CodedError> {
        let op = ReadOp::new(self.next_op_id());
        Directory::provider_routes_op(self, provider_id, limit, &op)
    }

    fn next_op_id(&self) -> u64 {
        Directory::next_op_id(self)
    }

    fn home_route_op(
        &self,
        organisation_id: &str,
        op: &ReadOp,
    ) -> Result<Option<OrganisationRoute>, CodedError> {
        Directory::home_route_op(self, organisation_id, op)
    }

    fn provider_routes_op(
        &self,
        provider_id: &str,
        limit: usize,
        op: &ReadOp,
    ) -> Result<Vec<OrganisationRoute>, CodedError> {
        Directory::provider_routes_op(self, provider_id, limit, op)
    }

    fn interrupt_op(&self, op_id: u64) {
        Directory::interrupt_op(self, op_id);
    }
}

impl FanOut {
    pub(crate) fn new(shards: Vec<Arc<dyn DirectoryShard>>, bounds: FanOutBounds) -> Self {
        let parallel = bounds.parallel_max.max(1);
        Self {
            org_slots: Arc::new(Semaphore::new(parallel)),
            provider_slots: Arc::new(Semaphore::new(parallel)),
            shards,
            bounds,
        }
    }

    pub(crate) async fn organisation(&self, organisation_id: &str) -> Gathered {
        let id = organisation_id.to_owned();
        self.gather(&self.org_slots, move |shard, op| {
            shard
                .home_route_op(&id, op)
                .map(|route| route.into_iter().collect())
        })
        .await
    }

    pub(crate) async fn provider(&self, provider_id: &str, limit: usize) -> Gathered {
        let id = provider_id.to_owned();
        self.gather(&self.provider_slots, move |shard, op| {
            shard.provider_routes_op(&id, limit, op)
        })
        .await
    }

    async fn gather<F>(&self, pool: &Arc<Semaphore>, read: F) -> Gathered
    where
        F: Fn(&dyn DirectoryShard, &ReadOp) -> Result<Vec<OrganisationRoute>, CodedError>
            + Clone
            + Send
            + 'static,
    {
        let mut reads = JoinSet::new();
        for (index, shard) in self.shards.iter().enumerate() {
            let shard = Arc::clone(shard);
            let slots = Arc::clone(pool);
            let read = read.clone();
            let timeout = self.bounds.timeout;
            reads.spawn(async move {
                let answer = tokio::time::timeout(timeout, async {
                    let slot = slots.acquire_owned().await.ok()?;
                    let worker = Arc::clone(&shard);
                    let op = Arc::new(ReadOp::new(shard.next_op_id()));
                    let worker_op = Arc::clone(&op);
                    let finished = Arc::new(AtomicBool::new(false));
                    let worker_finished = Arc::clone(&finished);
                    let interrupt = InterruptOnDrop {
                        shard: Arc::clone(&shard),
                        op,
                        finished,
                    };
                    let result = tokio::task::spawn_blocking(move || {
                        let rows = read(worker.as_ref(), worker_op.as_ref());
                        worker_finished.store(true, Ordering::Release);
                        drop(slot);
                        rows
                    })
                    .await
                    .ok();
                    drop(interrupt);
                    result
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

/// Merges shard answers on `organisation_id`, keeping the highest `directory_rev` and preferring
/// `active` over `draining` when revisions match. Logs conflicts across shards.
fn merge(answers: Vec<(usize, String, Option<Vec<OrganisationRoute>>)>) -> Gathered {
    let mut merged: BTreeMap<String, OrganisationRoute> = BTreeMap::new();
    let mut unavailable = Vec::new();
    for (_, shard_name, rows) in answers {
        match rows {
            Some(rows) => {
                for route in rows {
                    match merged.get_mut(&route.organisation_id) {
                        None => {
                            merged.insert(route.organisation_id.clone(), route);
                        }
                        Some(existing) => {
                            let same_target = existing.cell_id == route.cell_id
                                && existing.cell_origin == route.cell_origin
                                && existing.state == route.state;
                            if !same_target {
                                warn!(
                                    organisation_id = %route.organisation_id,
                                    shard = %shard_name,
                                    existing_cell = %existing.cell_id,
                                    existing_rev = existing.directory_rev,
                                    candidate_cell = %route.cell_id,
                                    candidate_rev = route.directory_rev,
                                    "Conflicting organisation routes across directory shards"
                                );
                            }
                            let newer = route.directory_rev > existing.directory_rev;
                            let active_tiebreak = route.directory_rev == existing.directory_rev
                                && existing.state == ShardState::Draining
                                && route.state == ShardState::Active;
                            if newer || active_tiebreak {
                                *existing = route;
                            }
                        }
                    }
                }
            }
            None => unavailable.push(shard_name),
        }
    }
    Gathered {
        routes: merged.into_values().collect(),
        unavailable,
    }
}
