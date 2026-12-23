// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The synthetic sensor (`docs/design/20` section 13, `20-O-1`): a task that runs outside the
//! request path and probes each path the server must keep alive. A path with no passing probe
//! for the alarm window raises its alarm on `/metrics`, where a monitor outside this process
//! reads it, and in the log. It writes no tenant data and counts nothing as tenant traffic.

mod known_bad;
mod probes;
#[cfg(test)]
mod tests;

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use futures_util::future::join_all;
use grdr_schema::limits::ServerWatchdogLimits;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{error, info, warn};

pub(crate) use self::known_bad::KnownBad;
pub(crate) use self::probes::for_state;
use crate::metrics::{CODE_WATCHDOG_ALARM, Label, ProbePath, Registry, unix_seconds};

pub(crate) type ProbeFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(), ProbeFailure>> + Send + 'a>>;

/// Why a probe did not pass. It names the cause by kind and never carries request text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeFailure {
    Refused,
    WrongAnswer,
}

/// One check of one path.
pub(crate) trait Probe: Send + Sync {
    fn path(&self) -> ProbePath;

    fn run(&self) -> ProbeFuture<'_>;
}

/// When probes run and how long a path may stay unproven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Schedule {
    pub(crate) interval: Duration,
    pub(crate) timeout: Duration,
    pub(crate) alarm_after: Duration,
}

/// Where one path stands. Every state but `Healthy` ends when a probe passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathState {
    Healthy { last_pass: Instant },
    Failing { last_pass: Instant },
    Alarmed { last_pass: Instant },
}

/// What a probe result changed about a path, for the log and the alarm gauge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Nothing,
    Raised,
    Cleared,
}

struct Tracked {
    probe: Box<dyn Probe>,
    state: PathState,
}

pub(crate) struct Watchdog {
    tracked: Vec<Tracked>,
    schedule: Schedule,
}

impl Schedule {
    pub(crate) fn from_limits(limits: &ServerWatchdogLimits) -> Self {
        Self {
            interval: Duration::from_secs(limits.probe_interval_s),
            timeout: Duration::from_millis(limits.probe_timeout_ms),
            alarm_after: Duration::from_secs(limits.alarm_after_s),
        }
    }
}

impl PathState {
    fn last_pass(self) -> Instant {
        match self {
            Self::Healthy { last_pass }
            | Self::Failing { last_pass }
            | Self::Alarmed { last_pass } => last_pass,
        }
    }

    fn after(self, passed: bool, now: Instant, alarm_after: Duration) -> (Self, Change) {
        match (self, passed) {
            (Self::Alarmed { .. }, true) => (Self::Healthy { last_pass: now }, Change::Cleared),
            (_, true) => (Self::Healthy { last_pass: now }, Change::Nothing),
            (Self::Alarmed { last_pass }, false) => (Self::Alarmed { last_pass }, Change::Nothing),
            (state, false) => {
                let last_pass = state.last_pass();
                if now.saturating_duration_since(last_pass) >= alarm_after {
                    (Self::Alarmed { last_pass }, Change::Raised)
                } else {
                    (Self::Failing { last_pass }, Change::Nothing)
                }
            }
        }
    }
}

impl Watchdog {
    /// Starts every path healthy as of `now`, so a server that has only just started has the
    /// whole alarm window before an unproven path counts against it.
    pub(crate) fn new(probes: Vec<Box<dyn Probe>>, schedule: Schedule, now: Instant) -> Self {
        let tracked = probes
            .into_iter()
            .map(|probe| Tracked {
                probe,
                state: PathState::Healthy { last_pass: now },
            })
            .collect();
        Self { tracked, schedule }
    }

    /// Runs every probe once, each against its own deadline, and updates the paths.
    pub(crate) async fn tick(&mut self, registry: &Registry) {
        let timeout = self.schedule.timeout;
        let results = join_all(self.tracked.iter().map(|tracked| async move {
            tokio::time::timeout(timeout, tracked.probe.run()).await
        }))
        .await;
        let now = Instant::now();
        let alarm_after = self.schedule.alarm_after;
        for (tracked, result) in self.tracked.iter_mut().zip(results) {
            let path = tracked.probe.path();
            let passed = matches!(result, Ok(Ok(())));
            if passed {
                registry.probe_passed(path, unix_seconds());
            } else {
                registry.probe_failed(path);
                warn!(
                    path = path.as_str(),
                    timed_out = result.is_err(),
                    "A synthetic probe did not pass"
                );
            }
            let (state, change) = tracked.state.after(passed, now, alarm_after);
            tracked.state = state;
            announce(
                registry,
                path,
                change,
                now.saturating_duration_since(state.last_pass()),
            );
        }
    }

    /// Ticks every interval, the first at once, until `stop`.
    pub(crate) async fn run(mut self, registry: &Registry, stop: impl Future<Output = ()> + Send) {
        tokio::pin!(stop);
        let mut ticker = tokio::time::interval(self.schedule.interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = &mut stop => return,
                _ = ticker.tick() => {}
            }
            self.tick(registry).await;
        }
    }

    #[cfg(test)]
    pub(crate) fn state_of(&self, path: ProbePath) -> Option<PathState> {
        self.tracked
            .iter()
            .find(|tracked| tracked.probe.path() == path)
            .map(|tracked| tracked.state)
    }
}

fn announce(registry: &Registry, path: ProbePath, change: Change, silent_for: Duration) {
    match change {
        Change::Nothing => {}
        Change::Raised => {
            registry.set_alarm(path, true);
            error!(
                code = CODE_WATCHDOG_ALARM,
                path = path.as_str(),
                silent_secs = silent_for.as_secs(),
                "The synthetic sensor has not passed this path inside its alarm window"
            );
        }
        Change::Cleared => {
            registry.set_alarm(path, false);
            info!(
                path = path.as_str(),
                "The synthetic sensor passes this path again"
            );
        }
    }
}
