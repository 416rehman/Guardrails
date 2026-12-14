// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The local account each agent session belongs to, so a fleet Grant scoped to a session applies
//! only to that account's callers, however the session ID was learned.
//!
//! The first identified caller to decide in a session claims it, until process-tree session
//! binding (#593) can name the owner instead. A claim binds the account, not the login session, so
//! a session resumed after logout or reboot keeps its Grants. A contained caller (AppContainer or
//! Low integrity) cannot spend the Grants of a session a standard caller owns.
//!
//! Bounds (`[endpoint.local_identity]`): one account holds at most
//! `session_owners_per_principal_max` claims and the table at most `session_owners_max`. Room is
//! made only from claims whose session has no active fleet Grant, the account's own when it is
//! over its quota, so flooding session IDs churns only the flooder's claims. With no such claim the
//! new one is refused and counted for health. Only claims of sessions with an active fleet Grant
//! are persisted: one entry of about 150 bytes per granted session, written with each snapshot and
//! once more when such a session is first claimed.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use grdr_model::Grant;
use grdr_store_local::{PersistedDaemonSnapshot, StoredReceiptOwner, StoredSessionOwner};
use grdr_wire::limits::EmbeddedLimits;
use jiff::Timestamp;

use crate::types::{CallerPrincipal, Containment, DaemonData, DecisionOrigin, ReceiptOwner};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionOwnerLimits {
    pub(crate) total_max: usize,
    pub(crate) per_principal_max: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaimOutcome {
    /// An empty session ID or an unidentified caller: nothing to bind.
    Ignored,
    /// The caller's account already owns the session.
    Refreshed,
    Claimed,
    HeldByOtherAccount,
    /// No room without dropping a claim that guards an active fleet Grant.
    Refused,
}

#[derive(Debug, Clone)]
pub(crate) struct SessionOwners {
    owners: BTreeMap<String, SessionOwner>,
    limits: SessionOwnerLimits,
    refused_claims: u64,
}

#[derive(Debug, Clone)]
struct SessionOwner {
    principal: CallerPrincipal,
    last_seen_s: i64,
}

impl SessionOwnerLimits {
    pub(crate) const fn from_limits(limits: &EmbeddedLimits) -> Self {
        Self {
            total_max: limits.local_session_owners_max,
            per_principal_max: limits.local_session_owners_per_principal_max,
        }
    }
}

impl SessionOwners {
    pub(crate) const fn new(limits: SessionOwnerLimits) -> Self {
        Self {
            owners: BTreeMap::new(),
            limits,
            refused_claims: 0,
        }
    }

    /// Binds `session_id` to the caller's account unless another account holds it.
    /// `fleet_sessions` lists the sessions with an active fleet Grant; it is read only when room
    /// has to be made.
    pub(crate) fn claim(
        &mut self,
        session_id: &str,
        caller: &CallerPrincipal,
        now_s: i64,
        fleet_sessions: impl FnOnce() -> BTreeSet<String>,
    ) -> ClaimOutcome {
        if session_id.is_empty() || !caller.identified() {
            return ClaimOutcome::Ignored;
        }
        if let Some(owner) = self.owners.get_mut(session_id) {
            if !caller.same_account(&owner.principal) {
                return ClaimOutcome::HeldByOtherAccount;
            }
            owner.last_seen_s = owner.last_seen_s.max(now_s);
            if caller.containment == Containment::Standard {
                owner.principal.containment = Containment::Standard;
            }
            return ClaimOutcome::Refreshed;
        }
        let held = self
            .owners
            .values()
            .filter(|owner| owner.principal.same_account(caller))
            .count();
        let room = if held >= self.limits.per_principal_max {
            self.drop_oldest_idle(&fleet_sessions(), |owner| {
                owner.principal.same_account(caller)
            })
        } else if self.owners.len() >= self.limits.total_max {
            self.drop_oldest_idle(&fleet_sessions(), |_| true)
        } else {
            true
        };
        if !room {
            self.refused_claims = self.refused_claims.saturating_add(1);
            return ClaimOutcome::Refused;
        }
        self.owners.insert(
            session_id.to_owned(),
            SessionOwner {
                principal: caller.clone(),
                last_seen_s: now_s,
            },
        );
        ClaimOutcome::Claimed
    }

    fn drop_oldest_idle(
        &mut self,
        fleet_sessions: &BTreeSet<String>,
        eligible: impl Fn(&SessionOwner) -> bool,
    ) -> bool {
        let oldest = self
            .owners
            .iter()
            .filter(|(id, owner)| !fleet_sessions.contains(*id) && eligible(owner))
            .min_by_key(|(_, owner)| owner.last_seen_s)
            .map(|(id, _)| id.clone());
        oldest.is_some_and(|id| self.owners.remove(&id).is_some())
    }

    pub(crate) fn owned_by(&self, session_id: &str, caller: &CallerPrincipal) -> bool {
        self.owners
            .get(session_id)
            .is_some_and(|owner| caller.may_use_grants_of(&owner.principal))
    }

    #[must_use]
    pub(crate) fn principal_of(&self, session_id: &str) -> Option<&CallerPrincipal> {
        self.owners.get(session_id).map(|owner| &owner.principal)
    }

    /// Claims refused since start because every claim in the way guarded an active fleet Grant.
    pub(crate) const fn refused_claims(&self) -> u64 {
        self.refused_claims
    }

    /// The claims worth keeping across a restart: those of sessions with an active fleet Grant.
    pub(crate) fn to_stored(&self, fleet_sessions: &BTreeSet<String>) -> Vec<StoredSessionOwner> {
        self.owners
            .iter()
            .filter(|(session_id, _)| fleet_sessions.contains(*session_id))
            .map(|(session_id, owner)| StoredSessionOwner {
                session_id: session_id.clone(),
                principal: owner.principal.to_stored(),
                last_seen_s: owner.last_seen_s,
            })
            .collect()
    }

    pub(crate) fn from_stored(stored: Vec<StoredSessionOwner>, limits: SessionOwnerLimits) -> Self {
        let mut owners = Self::new(limits);
        let granted: BTreeSet<String> = stored.iter().map(|e| e.session_id.clone()).collect();
        for entry in stored {
            owners.claim(
                &entry.session_id,
                &CallerPrincipal::from_stored(entry.principal),
                entry.last_seen_s,
                || granted.clone(),
            );
        }
        owners.refused_claims = 0;
        owners
    }
}

/// Claims `session_id` for the caller on the interactive decide path. A first claim of a session
/// that already has a fleet Grant is persisted at once, so a crash cannot hand it to whoever
/// decides first after the restart.
pub(crate) fn claim_session(
    data: &mut DaemonData,
    session_id: &str,
    caller: &CallerPrincipal,
    now: Timestamp,
) {
    let (grants, local_owners) = (&data.grants, &data.local_grant_owners);
    let outcome = data
        .session_owners
        .claim(session_id, caller, now.as_second(), || {
            fleet_granted_sessions(grants, local_owners, now)
        });
    match outcome {
        ClaimOutcome::Claimed if has_fleet_grant(grants, local_owners, session_id, now) => {
            if let Err(error) = crate::receipt_audit::persist_snapshot(data) {
                data.persistence_errors = data.persistence_errors.saturating_add(1);
                tracing::warn!(%error, "GRDR-DAEM-0002: session owner not persisted");
            }
        }
        ClaimOutcome::Refused => {
            tracing::warn!("GRDR-DAEM-0004: session owner table full; claim refused");
        }
        ClaimOutcome::Claimed
        | ClaimOutcome::Ignored
        | ClaimOutcome::Refreshed
        | ClaimOutcome::HeldByOtherAccount => {}
    }
}

/// A Grant the fleet issued for a session, as opposed to one approved on this device.
fn is_active_fleet_grant(
    grant: &Grant,
    local_owners: &HashMap<String, CallerPrincipal>,
    now: Timestamp,
) -> bool {
    !grant.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX)
        && !local_owners.contains_key(&grant.grant_id)
        && !grant.session_id.is_empty()
        && grant.is_active(now)
}

pub(crate) fn fleet_granted_sessions(
    grants: &[Grant],
    local_owners: &HashMap<String, CallerPrincipal>,
    now: Timestamp,
) -> BTreeSet<String> {
    grants
        .iter()
        .filter(|grant| is_active_fleet_grant(grant, local_owners, now))
        .map(|grant| grant.session_id.clone())
        .collect()
}

pub(crate) fn has_fleet_grant(
    grants: &[Grant],
    local_owners: &HashMap<String, CallerPrincipal>,
    session_id: &str,
    now: Timestamp,
) -> bool {
    grants.iter().any(|grant| {
        grant.session_id == session_id && is_active_fleet_grant(grant, local_owners, now)
    })
}

/// The session and Receipt owners kept in `snap`, bounded by the configured limits and by the
/// Receipts the snapshot still holds.
pub(crate) fn parse_carried_proxy_principal(
    req: &grdr_wire::messages::DecideRequestFrame,
) -> Result<Option<CallerPrincipal>, ()> {
    if req.session_owner_uid.is_none() && req.session_owner_windows_sid.is_none() {
        return Ok(None);
    }
    if let Some(ref sid) = req.session_owner_windows_sid {
        let trimmed = sid.trim();
        if trimmed.is_empty()
            || trimmed != sid
            || trimmed == "S-1-5-7"
            || trimmed == "S-1-5-32-546"
            || trimmed.ends_with("-501")
        {
            return Err(());
        }
    }
    Ok(Some(CallerPrincipal {
        uid: req.session_owner_uid,
        windows_sid: req.session_owner_windows_sid.clone(),
        containment: Containment::Standard,
        process_key: None,
        logon_session: None,
        peer_hold: None,
    }))
}

pub(crate) fn resolve_grant_caller(
    guard: &DaemonData,
    req: &grdr_wire::messages::DecideRequestFrame,
    origin: DecisionOrigin,
    peer_caller: Option<&CallerPrincipal>,
) -> Option<CallerPrincipal> {
    if origin != DecisionOrigin::SupervisedProxy {
        return peer_caller.cloned();
    }
    if !crate::decision::proxy_payload_is_mediated(origin, req) {
        return None;
    }
    let carried = parse_carried_proxy_principal(req).ok()?;
    let peer_containment = peer_caller.map_or(Containment::Standard, |p| p.containment);
    let session_owner = guard.session_owners.principal_of(&req.session_id);
    match (guard.install_profile, carried) {
        (grdr_model::InstallProfile::Protected, None) => None,
        (grdr_model::InstallProfile::Protected, Some(attr)) => {
            if let Some(so) = session_owner {
                attr.same_account(so).then(|| so.clone())
            } else {
                Some(CallerPrincipal {
                    containment: peer_containment,
                    ..attr
                })
            }
        }
        (grdr_model::InstallProfile::User, Some(attr)) => {
            if !peer_caller.is_some_and(|p| p.same_account(&attr)) {
                return None;
            }
            if let Some(so) = session_owner {
                attr.same_account(so).then(|| so.clone())
            } else {
                Some(CallerPrincipal {
                    containment: peer_containment,
                    ..attr
                })
            }
        }
        (grdr_model::InstallProfile::User, None) => {
            let peer = peer_caller?;
            if session_owner.is_some_and(|so| !peer.may_use_grants_of(so)) {
                return None;
            }
            Some(peer.clone())
        }
    }
}

pub(crate) fn restore_owners(
    snap: Option<&PersistedDaemonSnapshot>,
) -> Result<(SessionOwners, Vec<ReceiptOwner>), String> {
    let limits = grdr_wire::limits::embedded_limits()
        .map(|limits| SessionOwnerLimits::from_limits(&limits))
        .map_err(|e| format!("load local identity limits: {e}"))?;
    let Some(snap) = snap else {
        return Ok((SessionOwners::new(limits), Vec::new()));
    };
    let kept: BTreeSet<&str> = snap
        .receipts
        .iter()
        .map(|receipt| receipt.receipt_id.as_str())
        .collect();
    Ok((
        SessionOwners::from_stored(snap.session_owners.clone(), limits),
        receipt_owners_from_stored(
            snap.receipt_owners.clone(),
            &kept,
            crate::receipt_audit::MAX_RECENT_RECEIPTS,
        ),
    ))
}

pub(crate) fn receipt_owners_to_stored(owners: &[ReceiptOwner]) -> Vec<StoredReceiptOwner> {
    owners
        .iter()
        .map(|owner| StoredReceiptOwner {
            receipt_id: owner.receipt_id.clone(),
            principal: owner.principal.to_stored(),
        })
        .collect()
}

/// Owners of the Receipts still kept, newest last, at most `max`.
pub(crate) fn receipt_owners_from_stored(
    stored: Vec<StoredReceiptOwner>,
    kept_receipt_ids: &BTreeSet<&str>,
    max: usize,
) -> Vec<ReceiptOwner> {
    let kept: Vec<ReceiptOwner> = stored
        .into_iter()
        .filter(|owner| kept_receipt_ids.contains(owner.receipt_id.as_str()))
        .map(|owner| ReceiptOwner {
            receipt_id: owner.receipt_id,
            principal: CallerPrincipal::from_stored(owner.principal),
        })
        .collect();
    let skip = kept.len().saturating_sub(max);
    kept.into_iter().skip(skip).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: SessionOwnerLimits = SessionOwnerLimits {
        total_max: 8,
        per_principal_max: 4,
    };

    fn user(uid: u32, containment: Containment) -> CallerPrincipal {
        CallerPrincipal {
            uid: Some(uid),
            windows_sid: None,
            containment,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        }
    }

    fn none() -> BTreeSet<String> {
        BTreeSet::new()
    }

    #[test]
    fn the_first_account_owns_a_session_in_any_later_login() {
        let mut owners = SessionOwners::new(LIMITS);
        let alice = user(501, Containment::Standard);
        let bob = user(502, Containment::Standard);
        assert_eq!(
            owners.claim("sess-1", &alice, 10, none),
            ClaimOutcome::Claimed
        );
        assert_eq!(
            owners.claim("sess-1", &bob, 11, none),
            ClaimOutcome::HeldByOtherAccount
        );
        assert_eq!(owners.claim("", &bob, 11, none), ClaimOutcome::Ignored);
        let anonymous = CallerPrincipal {
            uid: None,
            windows_sid: None,
            containment: Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        assert_eq!(
            owners.claim("sess-2", &anonymous, 11, none),
            ClaimOutcome::Ignored
        );
        assert!(owners.owned_by("sess-1", &alice));
        assert!(!owners.owned_by("sess-1", &bob));
        assert!(!owners.owned_by("sess-2", &bob));
        assert!(!owners.owned_by("", &bob));
    }

    #[test]
    fn a_session_resumed_after_restart_with_a_new_login_keeps_its_owner() {
        let mut owners = SessionOwners::new(LIMITS);
        let alice = user(501, Containment::Standard);
        owners.claim("sess-resume", &alice, 10, none);
        let granted = BTreeSet::from(["sess-resume".to_owned()]);
        let restored = SessionOwners::from_stored(owners.to_stored(&granted), LIMITS);
        let alice_next_boot = user(501, Containment::Standard);
        assert_eq!(
            SessionOwners::from_stored(owners.to_stored(&none()), LIMITS)
                .owners
                .len(),
            0,
            "a session without a fleet Grant is not persisted"
        );
        let mut restored = restored;
        assert_eq!(
            restored.claim("sess-resume", &alice_next_boot, 20, none),
            ClaimOutcome::Refreshed
        );
        assert!(restored.owned_by("sess-resume", &alice_next_boot));
        assert!(!restored.owned_by("sess-resume", &user(502, Containment::Standard)));
    }

    #[test]
    fn a_contained_caller_cannot_spend_a_standard_owners_grants() {
        let mut owners = SessionOwners::new(LIMITS);
        let agent = user(501, Containment::Standard);
        let sandboxed = user(501, Containment::Contained);
        owners.claim("sess-std", &agent, 10, none);
        assert_eq!(
            owners.claim("sess-std", &sandboxed, 11, none),
            ClaimOutcome::Refreshed
        );
        assert!(owners.owned_by("sess-std", &agent));
        assert!(!owners.owned_by("sess-std", &sandboxed));

        owners.claim("sess-low", &sandboxed, 12, none);
        assert!(owners.owned_by("sess-low", &sandboxed));
        assert!(owners.owned_by("sess-low", &agent));
        owners.claim("sess-low", &agent, 13, none);
        assert!(
            !owners.owned_by("sess-low", &sandboxed),
            "a standard claim upgrades the owner"
        );
    }

    #[test]
    fn flooding_session_ids_churns_only_the_flooders_claims() {
        let mut owners = SessionOwners::new(LIMITS);
        let victim = user(501, Containment::Standard);
        let flooder = user(666, Containment::Standard);
        owners.claim("victim-granted", &victim, 1, none);
        owners.claim("victim-idle", &victim, 2, none);
        let granted = || BTreeSet::from(["victim-granted".to_owned()]);
        for index in 0..10_000_i64 {
            let outcome = owners.claim(&format!("flood-{index}"), &flooder, index, granted);
            assert_eq!(outcome, ClaimOutcome::Claimed);
        }
        assert!(owners.owned_by("victim-granted", &victim));
        assert!(owners.owned_by("victim-idle", &victim));
        assert_eq!(
            owners.owners.len(),
            2_usize.saturating_add(LIMITS.per_principal_max)
        );
        assert_eq!(owners.refused_claims(), 0);
    }

    #[test]
    fn a_full_table_never_drops_a_granted_claim_and_refuses_instead() {
        let mut owners = SessionOwners::new(LIMITS);
        let mut granted = BTreeSet::new();
        for uid in 0..u32::try_from(LIMITS.total_max).expect("max") {
            let session = format!("sess-{uid}");
            owners.claim(&session, &user(uid, Containment::Standard), 1, none);
            granted.insert(session);
        }
        let newcomer = user(9_999, Containment::Standard);
        let all_granted = granted.clone();
        assert_eq!(
            owners.claim("sess-new", &newcomer, 2, move || all_granted),
            ClaimOutcome::Refused
        );
        assert_eq!(owners.refused_claims(), 1);
        assert!(owners.owned_by("sess-0", &user(0, Containment::Standard)));

        granted.remove("sess-3");
        assert_eq!(
            owners.claim("sess-new", &newcomer, 3, move || granted),
            ClaimOutcome::Claimed
        );
        assert!(!owners.owned_by("sess-3", &user(3, Containment::Standard)));
        assert!(owners.owned_by("sess-new", &newcomer));
    }

    #[test]
    fn restored_receipt_owners_are_bounded_to_kept_receipts() {
        let stored: Vec<StoredReceiptOwner> = (0..10)
            .map(|index| StoredReceiptOwner {
                receipt_id: format!("rcpt-{index}"),
                principal: user(501, Containment::Standard).to_stored(),
            })
            .collect();
        let kept = BTreeSet::from(["rcpt-1", "rcpt-7", "rcpt-8", "rcpt-9"]);
        let owners = receipt_owners_from_stored(stored, &kept, 2);
        let ids: Vec<&str> = owners.iter().map(|o| o.receipt_id.as_str()).collect();
        assert_eq!(ids, ["rcpt-8", "rcpt-9"]);
    }
}
