// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The probes of a running server. Each one drives the real component its path depends on and
//! changes nothing a tenant could see.

use std::sync::Arc;

use grdr_model::{ControlPoint, DecideInput};
use jiff::Timestamp;

use super::known_bad::KnownBad;
use super::{Probe, ProbeFailure, ProbeFuture};
use crate::metrics::{Label as _, ProbePath};
use crate::store::AppState;

/// The domain the approval probe signs under; it is never a domain a grant is signed under.
const APPROVAL_PROBE_DOMAIN: &str = "grdr.watchdog.approval-probe.v1";
const APPROVAL_PROBE_PAYLOAD: &[u8] = b"synthetic-sensor";

struct StateProbe {
    path: ProbePath,
    state: AppState,
    sequence: Arc<KnownBad>,
}

/// One probe per path, over this server's state and the embedded known-bad sequence.
pub(crate) fn for_state(state: &AppState, sequence: &Arc<KnownBad>) -> Vec<Box<dyn Probe>> {
    ProbePath::ALL
        .iter()
        .map(|path| {
            Box::new(StateProbe {
                path: *path,
                state: state.clone(),
                sequence: Arc::clone(sequence),
            }) as Box<dyn Probe>
        })
        .collect()
}

impl Probe for StateProbe {
    fn path(&self) -> ProbePath {
        self.path
    }

    fn run(&self) -> ProbeFuture<'_> {
        match self.path {
            ProbePath::Decide => Box::pin(self.decide()),
            ProbePath::Ingest => Box::pin(self.ingest()),
            ProbePath::Detect => Box::pin(self.detect()),
            ProbePath::Approval => Box::pin(self.approval()),
            ProbePath::Query => Box::pin(self.query()),
        }
    }
}

impl StateProbe {
    /// The policy engine answers a dry-run decision; nothing is recorded or signed.
    async fn decide(&self) -> Result<(), ProbeFailure> {
        let Some((attempt, _)) = self.sequence.attempts(Timestamp::now()).into_iter().next() else {
            return Err(ProbeFailure::WrongAnswer);
        };
        let input = DecideInput {
            session_id: None,
            device_id: None,
            device_name: None,
            agent_name: attempt.agent_name,
            action_class: attempt.action_class,
            control_point: Some(ControlPoint::Hook),
            target: attempt.target,
            summary: None,
        };
        self.state
            .evaluate_dry_run(&self.sequence.organisation, input, None)
            .await
            .map(|_| ())
            .map_err(|_| ProbeFailure::Refused)
    }

    /// Every ingested batch commits under the store's write lock, so a wedged one stops ingest.
    async fn ingest(&self) -> Result<(), ProbeFailure> {
        drop(self.state.inner.write().await);
        Ok(())
    }

    /// The shipped detection pack raises its finding on the known-bad sequence.
    async fn detect(&self) -> Result<(), ProbeFailure> {
        let now = Timestamp::now();
        let fired = self
            .state
            .detect
            .judge_on_scratch_store(
                &self.sequence.organisation,
                self.sequence.device(),
                self.sequence.actions(now),
                self.state.detect_clock(now),
            )
            .map_err(|_| ProbeFailure::Refused)?;
        if fired.iter().any(|rule| *rule == self.sequence.expect_rule) {
            return Ok(());
        }
        Err(ProbeFailure::WrongAnswer)
    }

    /// Approvals read the request queue under the store's read lock and sign the grant they issue.
    async fn approval(&self) -> Result<(), ProbeFailure> {
        drop(self.state.inner.read().await);
        let signature = self
            .state
            .signing_key
            .sign_bytes(APPROVAL_PROBE_DOMAIN, APPROVAL_PROBE_PAYLOAD);
        if signature.is_empty() {
            return Err(ProbeFailure::WrongAnswer);
        }
        Ok(())
    }

    /// Queries read a store whose schema is current.
    async fn query(&self) -> Result<(), ProbeFailure> {
        self.state
            .storage_mode()
            .await
            .map_err(|_| ProbeFailure::Refused)?;
        drop(self.state.inner.read().await);
        Ok(())
    }
}
