// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Differential test of the KEK cache state machine (Available, Degraded, KeyUnavailable)
//! against a small reference model, over seeded random sequences of clock steps, back end
//! failures, requests, maintenance passes and evictions.

mod support;

use std::sync::Arc;

use jiff::Timestamp;

use grdr_keys::{KekVersionRecord, KeyMode, KeyRing, LocalRootKeys, LocalRootSource, OrgKeyState};
use grdr_ports::{
    Clock, KeyBackendKind, KeyError, KeyFailure, KeyPort, OrgId, RootBinding, SecretBytes,
    SingleCtx, WrappedRootSecret,
};
use grdr_schema::limits::{RetryPolicy, ServerKeysLimits, load_embedded_limits};

use support::{DOWN, REVOKED, Switchable, TestClock, UP, temp_dir};

const SEEDS: u64 = 96;
const STEPS: usize = 80;
const SOFT: i64 = 100;
const HARD: i64 = 300;

struct Shared(Arc<LocalRootKeys>);

impl KeyPort for Shared {
    fn backend(&self) -> KeyBackendKind {
        self.0.backend()
    }
    fn key_ref(&self) -> &str {
        self.0.key_ref()
    }
    fn root_wrap(&self, aad: &RootBinding<'_>, s: &[u8]) -> Result<WrappedRootSecret, KeyError> {
        self.0.root_wrap(aad, s)
    }
    fn root_unwrap(
        &self,
        aad: &RootBinding<'_>,
        w: &WrappedRootSecret,
    ) -> Result<SecretBytes, KeyError> {
        self.0.root_unwrap(aad, w)
    }
    fn rotate_root(&self) -> Result<u32, KeyError> {
        self.0.rotate_root()
    }
}

/// The specification: one organisation, one KEK version.
struct Model {
    mode: KeyMode,
    port: u8,
    now: Timestamp,
    cached: Option<(Timestamp, Timestamp)>,
    state: OrgKeyState,
}

impl Model {
    fn failure(&self) -> Option<KeyFailure> {
        match self.port {
            DOWN => Some(KeyFailure::Unavailable),
            REVOKED => Some(KeyFailure::Denied),
            _ => None,
        }
    }

    fn since(&self) -> Timestamp {
        match self.state {
            OrgKeyState::Available => self.now,
            OrgKeyState::Degraded { since, .. } | OrgKeyState::KeyUnavailable { since, .. } => {
                since
            }
        }
    }

    fn fill(&mut self) {
        self.cached = Some((add(self.now, SOFT), add(self.now, HARD)));
        self.state = OrgKeyState::Available;
    }

    fn load(&mut self) -> Result<(), KeyFailure> {
        if let Some((_, expires)) = self.cached {
            if self.now < expires {
                return Ok(());
            }
            self.cached = None;
        }
        match self.failure() {
            None => {
                self.fill();
                Ok(())
            }
            Some(failure) => {
                self.state = OrgKeyState::KeyUnavailable {
                    since: self.since(),
                    failure,
                    mode: self.mode,
                };
                Err(failure)
            }
        }
    }

    fn maintain(&mut self) {
        if let Some((_, expires)) = self.cached
            && self.now >= expires
        {
            self.cached = None;
            if let OrgKeyState::Degraded { since, failure } = self.state {
                self.state = OrgKeyState::KeyUnavailable {
                    since,
                    failure,
                    mode: self.mode,
                };
            }
        }
        let Some((refresh_at, _)) = self.cached else {
            return;
        };
        if self.now < refresh_at {
            return;
        }
        match self.failure() {
            None => self.fill(),
            Some(failure) => {
                if !matches!(self.state, OrgKeyState::KeyUnavailable { .. }) {
                    self.state = OrgKeyState::Degraded {
                        since: self.since(),
                        failure,
                    };
                }
            }
        }
    }
}

fn add(ts: Timestamp, secs: i64) -> Timestamp {
    ts.checked_add(jiff::SignedDuration::from_secs(secs))
        .unwrap()
}

struct Rng(u64);

impl Rng {
    fn next(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

fn limits() -> ServerKeysLimits {
    let mut l = load_embedded_limits().unwrap().server.keys;
    let (soft, hard) = (SOFT.unsigned_abs(), HARD.unsigned_abs());
    l.operator_soft_ttl_min_s = soft;
    l.operator_soft_ttl_max_s = soft;
    l.operator_hard_ttl_s = hard;
    l.customer_soft_ttl_min_s = soft;
    l.customer_soft_ttl_max_s = soft;
    l.customer_hard_ttl_s = hard;
    l.kms_calls_per_s = 1_000_000;
    l.kms_burst = 1_000_000;
    l
}

#[test]
fn key_ring_matches_the_reference_model() {
    let local = Arc::new(
        LocalRootKeys::open(LocalRootSource::File(temp_dir().join("root.key")), 64).unwrap(),
    );
    let once = RetryPolicy {
        max_attempts: 1,
        initial_backoff_ms: 1,
        max_backoff_ms: 1,
        multiplier: 1.0,
        jitter: 0.0,
    };
    let mut visited = [false; 3];
    for seed in 1..=SEEDS {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mode = if seed % 2 == 0 {
            KeyMode::OperatorKms
        } else {
            KeyMode::CustomerManaged
        };
        let port = Arc::new(Switchable::new(Shared(Arc::clone(&local))));
        let clock = Arc::new(TestClock::new());
        let ring = KeyRing::new(port.clone(), limits(), once.clone(), clock.clone());
        let org = OrgId::new(format!("org-{seed}")).unwrap();
        let ctx = SingleCtx::new(org.clone());
        if mode == KeyMode::CustomerManaged {
            ring.set_customer_key(org.clone(), port.clone()).unwrap();
        }
        let record: KekVersionRecord = ring.create_kek_version(&ctx, 1, mode).unwrap();
        let mut model = Model {
            mode,
            port: UP,
            now: clock.now_timestamp(),
            cached: None,
            state: OrgKeyState::Available,
        };
        for step in 0..STEPS {
            let op = rng.next(6);
            let trace = format!("seed {seed} step {step} op {op}");
            match op {
                0 => {
                    let steps = [1, 30, SOFT, HARD / 2, HARD];
                    let secs = *steps.get(usize::try_from(rng.next(5)).unwrap()).unwrap();
                    clock.advance_secs(secs);
                    model.now = add(model.now, secs);
                }
                1 => {
                    let modes = [UP, DOWN, REVOKED];
                    let p = *modes.get(usize::try_from(rng.next(3)).unwrap()).unwrap();
                    port.set(p);
                    model.port = p;
                }
                2 | 3 => {
                    let got = ring.load_kek(&ctx, &record).map_err(|e| e.failure);
                    assert_eq!(got, model.load(), "{trace}");
                }
                4 => {
                    ring.maintain().unwrap();
                    model.maintain();
                }
                _ => {
                    ring.evict(&org).unwrap();
                    model.cached = None;
                }
            }
            let state = ring.state(&org).unwrap();
            assert_eq!(state, model.state, "{trace}");
            let slot = match state {
                OrgKeyState::Available => visited.get_mut(0),
                OrgKeyState::Degraded { .. } => visited.get_mut(1),
                OrgKeyState::KeyUnavailable { .. } => visited.get_mut(2),
            };
            *slot.unwrap() = true;
        }
    }
    assert_eq!(visited, [true; 3], "the sequences reach every state");
}
