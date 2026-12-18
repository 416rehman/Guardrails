// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! What a Microsoft signature check does when the signing chain's revocation list is not cached:
//! the operator policy `endpoint.local_identity.tcb_revocation_offline` decides, refusal is the
//! default, and every signature trusted without its revocation check is counted for health.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use grdr_schema::limits::{TcbRevocationOffline, load_embedded_limits};

/// Outcomes that mean the revocation list could not be read from the local cache, as opposed to
/// `CRYPT_E_REVOKED`, which always fails.
const REVOCATION_UNAVAILABLE: [i32; 3] = [
    -2_146_885_613, // CRYPT_E_REVOCATION_OFFLINE
    -2_146_885_614, // CRYPT_E_NO_REVOCATION_CHECK
    -2_146_762_482, // CERT_E_REVOCATION_FAILURE
];

static POLICY: OnceLock<TcbRevocationOffline> = OnceLock::new();
static DOWNGRADES: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RevocationCheck {
    WholeChain,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WvtOutcome {
    Trusted,
    Untrusted,
    Status(i32),
}

impl WvtOutcome {
    pub(crate) const fn trusted(self) -> bool {
        matches!(self, Self::Trusted)
    }
}

/// The configured policy, read once from the embedded limits; refusal when they cannot be read.
pub(crate) fn configured_policy() -> TcbRevocationOffline {
    *POLICY.get_or_init(|| {
        load_embedded_limits().map_or(TcbRevocationOffline::Deny, |limits| {
            limits.endpoint.local_identity.tcb_revocation_offline
        })
    })
}

/// How many Microsoft signatures this process trusted without a revocation check.
#[must_use]
pub fn tcb_revocation_downgrades() -> u64 {
    DOWNGRADES.load(Ordering::Relaxed)
}

/// Verifies with whole-chain revocation; when the revocation list is not cached, `policy` decides
/// whether the signature alone is checked. A revoked certificate never reaches the second check.
pub(crate) fn verify_with_revocation_policy(
    policy: TcbRevocationOffline,
    verify: impl FnMut(RevocationCheck) -> WvtOutcome,
) -> WvtOutcome {
    verify_with_revocation_counter(policy, &DOWNGRADES, verify)
}

fn verify_with_revocation_counter(
    policy: TcbRevocationOffline,
    downgrades: &AtomicU64,
    mut verify: impl FnMut(RevocationCheck) -> WvtOutcome,
) -> WvtOutcome {
    let status = match verify(RevocationCheck::WholeChain) {
        WvtOutcome::Status(status) if REVOCATION_UNAVAILABLE.contains(&status) => status,
        outcome => return outcome,
    };
    match policy {
        TcbRevocationOffline::Deny => WvtOutcome::Status(status),
        TcbRevocationOffline::AllowSignatureOnly => match verify(RevocationCheck::Skipped) {
            WvtOutcome::Trusted => {
                downgrades.fetch_add(1, Ordering::Relaxed);
                WvtOutcome::Trusted
            }
            WvtOutcome::Status(_) | WvtOutcome::Untrusted => WvtOutcome::Untrusted,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, PoisonError};

    use super::*;

    const CRYPT_E_REVOKED: i32 = -2_146_885_616;
    static GLOBAL_COUNTER_LOCK: Mutex<()> = Mutex::new(());

    fn drive(
        policy: TcbRevocationOffline,
        downgrades: &AtomicU64,
        first: WvtOutcome,
    ) -> (WvtOutcome, Vec<RevocationCheck>) {
        let mut calls = Vec::new();
        let outcome = verify_with_revocation_counter(policy, downgrades, |check| {
            calls.push(check);
            match check {
                RevocationCheck::WholeChain => first,
                RevocationCheck::Skipped => WvtOutcome::Trusted,
            }
        });
        (outcome, calls)
    }

    #[test]
    fn unavailable_revocation_is_refused_by_default() {
        assert_eq!(configured_policy(), TcbRevocationOffline::Deny);
        let downgrades = AtomicU64::new(0);
        for status in REVOCATION_UNAVAILABLE {
            let (outcome, calls) = drive(
                TcbRevocationOffline::Deny,
                &downgrades,
                WvtOutcome::Status(status),
            );
            assert!(!outcome.trusted(), "{status:#x}");
            assert_eq!(calls, [RevocationCheck::WholeChain]);
        }
        assert_eq!(downgrades.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn signature_only_policy_downgrades_and_counts_each_unavailable_status() {
        let downgrades = AtomicU64::new(0);
        for status in REVOCATION_UNAVAILABLE {
            let (outcome, calls) = drive(
                TcbRevocationOffline::AllowSignatureOnly,
                &downgrades,
                WvtOutcome::Status(status),
            );
            assert!(outcome.trusted(), "{status:#x}");
            assert_eq!(
                calls,
                [RevocationCheck::WholeChain, RevocationCheck::Skipped]
            );
        }
        assert_eq!(downgrades.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn a_revoked_certificate_never_passes_under_any_policy() {
        let downgrades = AtomicU64::new(0);
        for policy in [
            TcbRevocationOffline::Deny,
            TcbRevocationOffline::AllowSignatureOnly,
        ] {
            let (outcome, calls) = drive(policy, &downgrades, WvtOutcome::Status(CRYPT_E_REVOKED));
            assert_eq!(outcome, WvtOutcome::Status(CRYPT_E_REVOKED));
            assert_eq!(calls, [RevocationCheck::WholeChain]);
            let (untrusted, _) = drive(policy, &downgrades, WvtOutcome::Untrusted);
            assert!(!untrusted.trusted());
        }
        assert_eq!(downgrades.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_failed_signature_only_check_stays_untrusted() {
        let downgrades = AtomicU64::new(0);
        let outcome = verify_with_revocation_counter(
            TcbRevocationOffline::AllowSignatureOnly,
            &downgrades,
            |check| match check {
                RevocationCheck::WholeChain => WvtOutcome::Status(-2_146_885_613),
                RevocationCheck::Skipped => WvtOutcome::Status(-2_146_762_496),
            },
        );
        assert_eq!(outcome, WvtOutcome::Untrusted);
        assert_eq!(downgrades.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn process_downgrade_counter_tracks_signature_only_fallback() {
        let _guard = GLOBAL_COUNTER_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let before = tcb_revocation_downgrades();
        let refused =
            verify_with_revocation_policy(TcbRevocationOffline::Deny, |check| match check {
                RevocationCheck::WholeChain => WvtOutcome::Status(-2_146_885_613),
                RevocationCheck::Skipped => WvtOutcome::Trusted,
            });
        assert!(!refused.trusted());
        assert_eq!(tcb_revocation_downgrades(), before);

        let allowed =
            verify_with_revocation_policy(TcbRevocationOffline::AllowSignatureOnly, |check| {
                match check {
                    RevocationCheck::WholeChain => WvtOutcome::Status(-2_146_885_613),
                    RevocationCheck::Skipped => WvtOutcome::Trusted,
                }
            });
        assert!(allowed.trusted());
        assert_eq!(tcb_revocation_downgrades(), before.saturating_add(1));
    }
}
