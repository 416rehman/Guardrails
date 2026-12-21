// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use grdr_windows_wire::wsl_frame::MAX_WSL_ENROLL_TOKEN_BYTES;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::WindowsSensorError;
use crate::sensor_limits::windows_sensor_limits;

/// One enrollment token. The bytes are wiped when the value is dropped.
pub struct SingleUseWslToken {
    bytes: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRedemption {
    Accepted,
    Rejected,
}

struct IssuedToken {
    session_id: u32,
    token: SingleUseWslToken,
    expires_at: Instant,
}

struct TokenState {
    pending: VecDeque<SingleUseWslToken>,
    issued: Vec<IssuedToken>,
}

/// Single-use enrollment tokens in two stages: registered tokens wait in `pending`; handing
/// one to the plugin moves a copy into `issued`, where the guest's frame can redeem it once
/// before it expires. A redeemed, expired or unknown token is refused.
pub struct WslEnrollmentTokenStore {
    state: Mutex<TokenState>,
    ttl: Duration,
    capacity: usize,
}

impl SingleUseWslToken {
    pub fn new(raw: Vec<u8>) -> Result<Self, WindowsSensorError> {
        if raw.is_empty() || raw.len() >= MAX_WSL_ENROLL_TOKEN_BYTES {
            return Err(WindowsSensorError::Enroll(format!(
                "WSL enrollment token len {} must be 1..{}",
                raw.len(),
                MAX_WSL_ENROLL_TOKEN_BYTES
            )));
        }
        Ok(Self {
            bytes: Zeroizing::new(raw),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn duplicate(&self) -> Self {
        Self {
            bytes: Zeroizing::new(self.bytes.to_vec()),
        }
    }
}

impl WslEnrollmentTokenStore {
    pub fn new() -> Result<Self, WindowsSensorError> {
        let limits = windows_sensor_limits()?;
        Ok(Self::with_budget(
            Duration::from_secs(limits.wsl_enroll_token_ttl_s),
            limits.wsl_max_pending_tokens,
        ))
    }

    pub fn with_budget(ttl: Duration, capacity: usize) -> Self {
        Self {
            state: Mutex::new(TokenState {
                pending: VecDeque::new(),
                issued: Vec::new(),
            }),
            ttl,
            capacity,
        }
    }

    pub fn register_token(&self, token: Vec<u8>) -> Result<(), WindowsSensorError> {
        let checked = SingleUseWslToken::new(token)?;
        let mut state = self.lock()?;
        Self::drop_expired(&mut state, Instant::now());
        if state.pending.len().saturating_add(state.issued.len()) >= self.capacity {
            return Err(WindowsSensorError::Enroll(
                "WSL enrollment token store is full".to_string(),
            ));
        }
        state.pending.push_back(checked);
        Ok(())
    }

    /// Hands the oldest pending token to the plugin for WSL session `session_id` and keeps a
    /// copy that only a guest of that session can redeem.
    pub fn dispense_token(&self, session_id: u32) -> Option<SingleUseWslToken> {
        self.dispense_token_at(session_id, Instant::now())
    }

    fn dispense_token_at(&self, session_id: u32, now: Instant) -> Option<SingleUseWslToken> {
        let mut state = self.state.lock().ok()?;
        Self::drop_expired(&mut state, now);
        let token = state.pending.pop_front()?;
        let expires_at = now.checked_add(self.ttl)?;
        state.issued.push(IssuedToken {
            session_id,
            token: token.duplicate(),
            expires_at,
        });
        Some(token)
    }

    /// Consumes the issued token equal to `presented` that was dispensed for `session_id`,
    /// comparing in constant time. A token presented for another session is refused and stays
    /// redeemable by the right one.
    pub fn redeem(&self, presented: &[u8], session_id: u32) -> TokenRedemption {
        self.redeem_at(presented, session_id, Instant::now())
    }

    fn redeem_at(&self, presented: &[u8], session_id: u32, now: Instant) -> TokenRedemption {
        let Ok(mut state) = self.state.lock() else {
            return TokenRedemption::Rejected;
        };
        Self::drop_expired(&mut state, now);
        let mut found = Choice::from(0u8);
        let mut matched: u64 = 0;
        for (index, issued) in state.issued.iter().enumerate() {
            let same_bytes = issued.token.as_bytes().ct_eq(presented);
            let same_session = issued.session_id.ct_eq(&session_id);
            let hit = same_bytes & same_session;
            let idx = u64::try_from(index).unwrap_or(0);
            matched = u64::conditional_select(&matched, &idx, hit);
            found |= hit;
        }
        if bool::from(found)
            && let Ok(idx) = usize::try_from(matched)
        {
            state.issued.swap_remove(idx);
            TokenRedemption::Accepted
        } else {
            TokenRedemption::Rejected
        }
    }

    pub fn pending_count(&self) -> usize {
        self.state.lock().map(|s| s.pending.len()).unwrap_or(0)
    }

    pub fn issued_count(&self) -> usize {
        self.state.lock().map(|s| s.issued.len()).unwrap_or(0)
    }

    pub fn available_slots(&self) -> usize {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        Self::drop_expired(&mut state, Instant::now());
        self.capacity
            .saturating_sub(state.pending.len().saturating_add(state.issued.len()))
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, TokenState>, WindowsSensorError> {
        self.state
            .lock()
            .map_err(|_| WindowsSensorError::Enroll("WSL token store poisoned".to_string()))
    }

    fn drop_expired(state: &mut TokenState, now: Instant) {
        state.issued.retain(|issued| issued.expires_at > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: u32 = 7;

    fn store() -> WslEnrollmentTokenStore {
        WslEnrollmentTokenStore::with_budget(Duration::from_secs(60), 4)
    }

    #[test]
    fn dispensed_token_redeems_exactly_once() {
        let store = store();
        store.register_token(b"tok-single-use".to_vec()).unwrap();
        assert_eq!(store.pending_count(), 1);
        let handed = store.dispense_token(SESSION).expect("dispense");
        assert_eq!(handed.as_bytes(), b"tok-single-use");
        assert_eq!((store.pending_count(), store.issued_count()), (0, 1));
        assert!(store.dispense_token(SESSION).is_none());

        assert_eq!(
            store.redeem(b"tok-single-use", SESSION),
            TokenRedemption::Accepted
        );
        assert_eq!(
            store.redeem(b"tok-single-use", SESSION),
            TokenRedemption::Rejected
        );
        assert_eq!(store.issued_count(), 0);
    }

    #[test]
    fn a_token_redeems_only_for_the_session_it_was_dispensed_to() {
        let store = store();
        store.register_token(b"tok-bound".to_vec()).unwrap();
        let _handed = store.dispense_token(SESSION).expect("dispense");
        assert_eq!(
            store.redeem(b"tok-bound", SESSION + 1),
            TokenRedemption::Rejected
        );
        assert_eq!(store.issued_count(), 1, "a wrong session does not burn it");
        assert_eq!(
            store.redeem(b"tok-bound", SESSION),
            TokenRedemption::Accepted
        );
    }

    #[test]
    fn unknown_undispensed_and_wrong_length_tokens_are_rejected() {
        let store = store();
        store.register_token(b"tok-a".to_vec()).unwrap();
        assert_eq!(
            store.redeem(b"tok-a", SESSION),
            TokenRedemption::Rejected,
            "not yet dispensed"
        );
        let _handed = store.dispense_token(SESSION).expect("dispense");
        assert_eq!(store.redeem(b"tok-", SESSION), TokenRedemption::Rejected);
        assert_eq!(store.redeem(b"tok-ab", SESSION), TokenRedemption::Rejected);
        assert_eq!(store.redeem(b"", SESSION), TokenRedemption::Rejected);
        assert_eq!(store.redeem(b"tok-a", SESSION), TokenRedemption::Accepted);
    }

    #[test]
    fn expired_tokens_are_refused_and_dropped() {
        let store = WslEnrollmentTokenStore::with_budget(Duration::from_secs(10), 4);
        store.register_token(b"tok-late".to_vec()).unwrap();
        let start = Instant::now();
        let _handed = store.dispense_token_at(SESSION, start).expect("dispense");
        let later = start + Duration::from_secs(11);
        assert_eq!(
            store.redeem_at(b"tok-late", SESSION, later),
            TokenRedemption::Rejected
        );
        assert_eq!(store.issued_count(), 0);
    }

    #[test]
    fn store_refuses_registrations_beyond_its_budget_and_bad_tokens() {
        let store = WslEnrollmentTokenStore::with_budget(Duration::from_secs(60), 2);
        assert!(store.register_token(vec![]).is_err());
        assert!(
            store
                .register_token(vec![b'x'; MAX_WSL_ENROLL_TOKEN_BYTES])
                .is_err()
        );
        store.register_token(b"one".to_vec()).unwrap();
        store.register_token(b"two".to_vec()).unwrap();
        assert!(store.register_token(b"three".to_vec()).is_err());
        let _issued = store.dispense_token(SESSION).expect("dispense");
        assert!(
            store.register_token(b"three".to_vec()).is_err(),
            "issued tokens still count against the budget"
        );
    }

    #[test]
    fn limits_backed_store_builds() {
        let store = WslEnrollmentTokenStore::new().expect("limits");
        assert_eq!(store.pending_count(), 0);
    }
}
