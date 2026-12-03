// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How many queries one peer may send the DNS interposer in a second, and how many peers it
//! remembers, so a flood from one address or many cannot starve the others or grow the table.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub struct PeerLimiter {
    window_started: Instant,
    counts: HashMap<IpAddr, u32>,
    per_window: u32,
    peers_max: usize,
}

impl PeerLimiter {
    pub fn new(per_window: u32, peers_max: usize, now: Instant) -> Self {
        Self {
            window_started: now,
            counts: HashMap::new(),
            per_window,
            peers_max,
        }
    }

    /// True when `peer` may send one more query now. A peer over its share, and any peer that
    /// would be tracked beyond the bound, is refused until the window turns.
    pub fn admit(&mut self, peer: IpAddr, now: Instant) -> bool {
        if now.saturating_duration_since(self.window_started) >= WINDOW {
            self.counts.clear();
            self.window_started = now;
        }
        if !self.counts.contains_key(&peer) && self.counts.len() >= self.peers_max {
            return false;
        }
        let seen = self.counts.entry(peer).or_insert(0);
        if *seen >= self.per_window {
            return false;
        }
        *seen = seen.saturating_add(1);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    #[test]
    fn a_peer_gets_its_share_per_window_and_a_new_window_resets_it() {
        let start = Instant::now();
        let mut limiter = PeerLimiter::new(2, 8, start);
        assert!(limiter.admit(peer(1), start));
        assert!(limiter.admit(peer(1), start));
        assert!(!limiter.admit(peer(1), start));
        assert!(limiter.admit(peer(2), start), "another peer is unaffected");
        assert!(limiter.admit(peer(1), start + WINDOW));
    }

    #[test]
    fn peers_beyond_the_bound_are_refused_until_the_window_turns() {
        let start = Instant::now();
        let mut limiter = PeerLimiter::new(5, 2, start);
        assert!(limiter.admit(peer(1), start));
        assert!(limiter.admit(peer(2), start));
        assert!(!limiter.admit(peer(3), start));
        assert!(limiter.admit(peer(3), start + WINDOW));
    }
}
