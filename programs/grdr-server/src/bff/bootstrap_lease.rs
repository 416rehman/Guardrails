// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::time::Duration;

use super::*;

/// What one pass over the bootstrap record leaves for the server to do.
pub(super) enum Tended {
    /// The token is still open: check again after the next interval.
    Open(Option<Notice>),
    /// An Operator passkey exists, so the token is spent for good.
    Enrolled,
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
        let lease = self.app.limits.server.operator.bootstrap_holder_lease_s;
        let interval = Duration::from_secs((lease / 3).max(1));
        tokio::spawn(async move {
            let mut seen = None;
            while let Some(bff) = realm.upgrade() {
                let pass = tokio::task::spawn_blocking(move || {
                    let tended = tend(&bff, &mut seen);
                    (tended, seen)
                })
                .await;
                let Ok((tended, last)) = pass else {
                    return;
                };
                seen = last;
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
                tokio::time::sleep(interval).await;
            }
        });
    }
}

/// One pass of the worker. `seen` is the token digest from the previous pass, so a replica
/// announces a token another replica took over without repeating its startup notice.
pub(super) fn tend(bff: &Bff, seen: &mut Option<String>) -> Result<Tended, Error> {
    let Some(delivery) = bff.bootstrap.as_ref() else {
        return Ok(Tended::Enrolled);
    };
    let Some(Versioned { version, value }) = read(bff)? else {
        return Ok(Tended::Open(None));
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
    let previous = seen.replace(digest.clone());
    if expired(expires_at) {
        return issue(bff, delivery, Expect::Version(version)).map(Tended::Open);
    }
    let other = holder.filter(|holder| {
        delivery
            .host()
            .is_none_or(|host| !holder.host.eq_ignore_ascii_case(host))
    });
    if let Some(other) = other {
        if expired(other.lease_until) {
            return issue(bff, delivery, Expect::Version(version)).map(Tended::Open);
        }
        delivery.discard_stale(&digest);
        if previous.is_none_or(|previous| previous == digest) {
            return Ok(Tended::Open(None));
        }
        let expiry = Timestamp::from_second(expires_at).map_err(|_| Error::Unavailable)?;
        return Ok(Tended::Open(delivery.elsewhere(other.host, expiry)));
    }
    match locate(delivery, &digest, expires_at, None)? {
        Located::Lost => issue(bff, delivery, Expect::Version(version)).map(Tended::Open),
        Located::Readable(_) | Located::Shown => {
            renew(bff, delivery, version, digest, expires_at)?;
            Ok(Tended::Open(None))
        }
    }
}

fn renew(
    bff: &Bff,
    delivery: &Delivery,
    version: u64,
    digest: String,
    expires_at: i64,
) -> Result<(), Error> {
    let Some(holder) = holder(bff, delivery) else {
        return Ok(());
    };
    let renewed = Bootstrap::Available {
        digest,
        expires_at,
        holder: Some(holder),
    };
    match bff
        .kv
        .put(bff.realm, SLOT, Expect::Version(version), &renewed)
    {
        Ok(_) | Err(KvError::Mismatch { .. }) => Ok(()),
        Err(KvError::Storage(_)) => Err(Error::Unavailable),
    }
}
