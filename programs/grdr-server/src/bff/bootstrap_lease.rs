// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;

/// Seconds before a pass that left the token expired, having lost the race to replace it, runs again.
const EXPIRED_RETRY_S: u64 = 1;

/// What one pass over the bootstrap record leaves for the server to do.
pub(super) enum Tended {
    /// The token is still open: check again after the next interval.
    Open(Option<Notice>),
    /// An Operator passkey exists, so the token is spent for good.
    Enrolled,
}

/// What this replica last saw of the shared record. A holder renews its lease by rewriting the
/// record, so the lease lapses once the version stays unchanged for a whole lease on this
/// replica's own monotonic clock, as Kubernetes leader election times it. Wall clocks are
/// never compared across replicas.
#[derive(Default)]
pub(super) struct Watch {
    /// The token seen on the previous pass, so a token another replica took over is announced
    /// once without repeating the startup notice, and the next pass runs when it expires.
    pub(super) live: Option<Live>,
    /// The record version and when this replica first saw it.
    pub(super) observed: Option<(u64, Instant)>,
}

impl Watch {
    /// Whether `version` has stayed unchanged for at least `lease`.
    fn lapsed(&mut self, version: u64, lease: Duration) -> bool {
        match self.observed {
            Some((seen, since)) if seen == version => since.elapsed() >= lease,
            _ => {
                self.observed = Some((version, Instant::now()));
                false
            }
        }
    }

    /// How long to wait before the next pass: one renewal interval, or less when the token
    /// expires sooner, so an expired token is replaced as soon as it lapses. A token still
    /// expired after a pass that succeeded lost the race to replace it and is retried after a
    /// second; after a failed pass that left it expired the whole interval passes, so a store or
    /// token file that stays broken is not hammered.
    pub(super) fn next_pass(&self, interval: Duration, failed: bool) -> Duration {
        let now = Timestamp::now().as_second();
        self.live.as_ref().map_or(interval, |live| {
            let left = u64::try_from(live.expires_at.saturating_sub(now)).unwrap_or(0);
            let wait = match (left, failed) {
                (0, true) => interval.as_secs(),
                (0, false) => EXPIRED_RETRY_S,
                _ => left,
            };
            interval.min(Duration::from_secs(wait))
        })
    }
}

impl Bff {
    /// Keeps the open bootstrap token reachable while the server runs: the holder renews its
    /// lease, an expired or lost token is reissued, and every replica removes its file once
    /// the first passkey is registered.
    pub(crate) fn start_bootstrap_worker(self: &Arc<Self>) {
        if self.bootstrap.is_none() || self.plane != BrowserPlane::Operator {
            return;
        }
        let realm = Arc::downgrade(self);
        let interval = Duration::from_secs((lease(self).as_secs() / 3).max(1));
        tokio::spawn(async move {
            let mut watch = Watch::default();
            while let Some(bff) = realm.upgrade() {
                let pass = tokio::task::spawn_blocking(move || {
                    let tended = tend(&bff, &mut watch);
                    (tended, watch)
                })
                .await;
                let tended = match pass {
                    Ok((tended, last)) => {
                        watch = last;
                        tended
                    }
                    Err(_) => {
                        watch = Watch::default();
                        Err(Error::Unavailable)
                    }
                };
                let failed = tended.is_err();
                match tended {
                    Ok(Tended::Enrolled) => return,
                    Ok(Tended::Open(notice)) => {
                        if let Some(notice) = notice {
                            notice.announce();
                        }
                    }
                    Err(_) => tracing::warn!(
                        code = grdr_model::error::CODE_STORE_IO,
                        "Could not check the Operator bootstrap token"
                    ),
                }
                tokio::time::sleep(watch.next_pass(interval, failed)).await;
            }
        });
    }
}

fn lease(bff: &Bff) -> Duration {
    Duration::from_secs(bff.app.limits.server.operator.bootstrap_holder_lease_s)
}

/// One pass of the worker.
pub(super) fn tend(bff: &Bff, watch: &mut Watch) -> Result<Tended, Error> {
    let Some(delivery) = bff.bootstrap.as_ref() else {
        return Ok(Tended::Enrolled);
    };
    let Some(Versioned { version, value }) = read(bff)? else {
        return reissue(bff, delivery, Expect::Absent, watch);
    };
    let (digest, expires_at, holder) = match value {
        Bootstrap::Enrolled(_) => {
            delivery.discard();
            return Ok(Tended::Enrolled);
        }
        Bootstrap::Available {
            digest,
            expires_at,
            holder,
        } => (digest, expires_at, holder),
    };
    let previous = watch
        .live
        .replace(Live {
            digest: digest.clone(),
            expires_at,
        })
        .map(|live| live.digest);
    let lapsed = watch.lapsed(version, lease(bff));
    let live = holder.filter(|_| !lapsed);
    match locate(delivery, &digest, expires_at, live.as_ref())? {
        Located::Lost => reissue(bff, delivery, Expect::Version(version), watch),
        Located::Readable(notice @ Notice::Replica { .. }) => {
            let moved = previous.is_some_and(|previous| previous != digest);
            Ok(Tended::Open(moved.then_some(notice)))
        }
        Located::Readable(_) | Located::Shown => {
            renew(bff, delivery, version, digest, expires_at)?;
            Ok(Tended::Open(None))
        }
    }
}

/// Issues a new token and remembers the one now live, so a replica that lost the write to
/// another names the new holder once rather than again on its next pass. Losing the write to
/// the holder's own late renewal leaves the token it already named, so that stays quiet.
pub(super) fn reissue(
    bff: &Bff,
    delivery: &Delivery,
    expect: Expect,
    watch: &mut Watch,
) -> Result<Tended, Error> {
    let issued = issue(bff, delivery, expect)?;
    let unchanged = matches!(
        (&watch.live, &issued.live),
        (Some(seen), Some(live)) if seen.digest == live.digest
    );
    watch.live = issued.live;
    Ok(Tended::Open(issued.notice.filter(|_| !unchanged)))
}

pub(super) fn renew(
    bff: &Bff,
    delivery: &Delivery,
    version: u64,
    digest: String,
    expires_at: i64,
) -> Result<(), Error> {
    let Some(holder) = delivery.holder() else {
        return Ok(());
    };
    if expired(expires_at) {
        return Ok(());
    }
    let renewed = Bootstrap::Available {
        digest,
        expires_at,
        holder: Some(holder.clone()),
    };
    match bff
        .kv
        .put(bff.realm, SLOT, Expect::Version(version), &renewed)
    {
        Ok(_) | Err(KvError::Mismatch { .. }) => Ok(()),
        Err(KvError::Storage(_)) => Err(Error::Unavailable),
    }
}
