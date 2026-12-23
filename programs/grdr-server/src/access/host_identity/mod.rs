// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Users a host product has already signed in. An organisation registers the host's signing key
//! and the roles the host may assert (`trust`); the host passes a short-lived signed statement
//! per user (`assertion`); the server accepts it within that record and issues a Console session
//! (`session`). No second user store: the host remains the source of who its users are.

mod assertion;
mod session;
mod trust;

pub(crate) use assertion::{ASSERTION_TOKEN_TYPE, Expectations, claimant, verify};
pub(crate) use session::{accept, authenticate, clock};
pub(crate) use trust::{
    HostKeys, HostTrust, TrustDraft, list, recover_pending_audit, register, require_trust, withdraw,
};
