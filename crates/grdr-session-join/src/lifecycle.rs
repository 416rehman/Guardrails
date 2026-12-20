// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Rule-free session lifecycle state machine, boot isolation, and capacity tracking (`docs/design/06`).

use std::collections::BTreeMap;

use grdr_model::{CodedError, SessionFreezeState, session_join_limits};
use grdr_schema::cold_store::{ColdStore, ColdTable};
use grdr_schema::limits::{EndpointSessionJoinLimits, EndpointSessionLimits};
use serde::{Deserialize, Serialize};

use super::spill::{RefuseSpill, cold_error, decode, encode_session};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecyclePhase {
    Opening,
    Active,
    Frozen,
    Draining,
    Lingering,
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartBasis {
    Launched,
    ObservedExec,
    Adopted,
    Claimed,
    Spawned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionCloseTrigger {
    HookSessionEnd,
    ProcessExit,
    SocketSilenceTimeout,
    BootChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimClosureState {
    Open,
    EndClaimedPendingExit,
    Closed,
}

/// Depth bounds propagated along child session lineage without policy or rule state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageDepthConstraints {
    pub max_depth: u8,
    pub current_depth: u8,
}

/// Identity and lifecycle record for a tracked session (no taint, denial, grant, or ceiling state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub session_id: String,
    pub boot_id: String,
    pub agent_id: String,
    pub phase: SessionLifecyclePhase,
    pub start_basis: StartBasis,
    pub claim_state: ClaimClosureState,
    pub started_before_install: bool,
    pub resumed_from_session_id: Option<String>,
    pub depth: LineageDepthConstraints,
    pub opened_at_ms: u64,
    pub ended_at_ms: Option<u64>,
}

/// Live and recent sessions in memory, with older ended sessions in a cold store.
#[derive(Debug)]
pub struct SessionRegistry {
    active_boot_id: String,
    limits: EndpointSessionJoinLimits,
    sessions: BTreeMap<String, SessionRecord>,
    hot_limit: usize,
    spill_batch: usize,
    cold: Box<dyn ColdStore>,
}

impl LineageDepthConstraints {
    #[must_use]
    pub const fn root(max_depth: u8) -> Self {
        Self {
            max_depth,
            current_depth: 0,
        }
    }

    #[must_use]
    pub const fn from_limits(limits: &EndpointSessionJoinLimits) -> Self {
        Self::root(limits.default_child_max_depth)
    }

    pub fn try_from_embedded() -> Result<Self, CodedError> {
        let limits = session_join_limits()?;
        Ok(Self::from_limits(&limits))
    }

    #[must_use]
    pub fn narrow_for_child(&self, requested_max_depth: u8) -> Self {
        let remaining_parent_depth = self.max_depth.saturating_sub(1);
        let child_depth = self.current_depth.saturating_add(1);
        Self {
            max_depth: remaining_parent_depth.min(requested_max_depth),
            current_depth: child_depth,
        }
    }
}

impl SessionRecord {
    #[must_use]
    pub fn to_freeze_state(&self) -> SessionFreezeState {
        match self.phase {
            SessionLifecyclePhase::Frozen => SessionFreezeState::Frozen,
            SessionLifecyclePhase::Opening
            | SessionLifecyclePhase::Active
            | SessionLifecyclePhase::Draining
            | SessionLifecyclePhase::Lingering
            | SessionLifecyclePhase::Ended => SessionFreezeState::Active,
        }
    }

    #[must_use]
    pub fn accepts_events(&self, event_boot_id: &str) -> bool {
        self.boot_id == event_boot_id && !matches!(self.phase, SessionLifecyclePhase::Ended)
    }

    #[must_use]
    pub const fn started_before_install(&self) -> bool {
        self.started_before_install
    }
}

impl SessionRegistry {
    pub fn new(boot_id: impl Into<String>) -> Result<Self, CodedError> {
        Ok(Self::with_limits(boot_id, session_join_limits()?))
    }

    #[must_use]
    pub fn with_limits(boot_id: impl Into<String>, limits: EndpointSessionJoinLimits) -> Self {
        let hot_limit = limits.max_tracked_sessions;
        Self {
            active_boot_id: boot_id.into(),
            limits,
            sessions: BTreeMap::new(),
            hot_limit,
            spill_batch: 1,
            cold: Box::new(RefuseSpill),
        }
    }

    pub fn with_cold_store(
        boot_id: impl Into<String>,
        session_limits: &EndpointSessionLimits,
        cold: Box<dyn ColdStore>,
    ) -> Result<Self, CodedError> {
        let limits = session_join_limits()?;
        Ok(Self {
            active_boot_id: boot_id.into(),
            limits,
            sessions: BTreeMap::new(),
            hot_limit: session_limits.hot_tracked_sessions,
            spill_batch: session_limits.spill_batch,
            cold,
        })
    }

    #[must_use]
    pub const fn limits(&self) -> &EndpointSessionJoinLimits {
        &self.limits
    }

    #[must_use]
    pub fn active_boot_id(&self) -> &str {
        &self.active_boot_id
    }

    /// A session in memory; use [`Self::recall`] to reach one in the cold store.
    #[must_use]
    pub fn get(&self, session_id: &str) -> Option<&SessionRecord> {
        self.sessions.get(session_id)
    }

    /// Brings a spilled session back into memory; `false` when no such session exists.
    pub fn recall(&mut self, session_id: &str) -> Result<bool, CodedError> {
        if self.sessions.contains_key(session_id) {
            return Ok(true);
        }
        if !self.spilled(session_id)? {
            return Ok(false);
        }
        self.make_room()?;
        let payloads = self
            .cold
            .take_by_key(ColdTable::Sessions, session_id)
            .map_err(cold_error)?;
        let Some(payload) = payloads.first() else {
            return Ok(false);
        };
        let record: SessionRecord = decode(payload)?;
        self.sessions.insert(record.session_id.clone(), record);
        Ok(true)
    }

    fn spilled(&self, session_id: &str) -> Result<bool, CodedError> {
        let rows = self
            .cold
            .by_key(ColdTable::Sessions, session_id)
            .map_err(cold_error)?;
        Ok(!rows.is_empty())
    }

    fn exists(&self, session_id: &str) -> Result<bool, CodedError> {
        Ok(self.sessions.contains_key(session_id) || self.spilled(session_id)?)
    }

    /// Spills the oldest ended sessions once memory is full; live and frozen ones never leave.
    fn make_room(&mut self) -> Result<(), CodedError> {
        if self.sessions.len() < self.hot_limit {
            return Ok(());
        }
        let mut ended: Vec<&SessionRecord> = self
            .sessions
            .values()
            .filter(|rec| rec.phase == SessionLifecyclePhase::Ended)
            .collect();
        ended.sort_by_key(|rec| (rec.ended_at_ms, rec.opened_at_ms));
        let oldest: Vec<SessionRecord> =
            ended.into_iter().take(self.spill_batch).cloned().collect();
        if oldest.is_empty() {
            return Err(CodedError::new(
                "GRDR-SESS-0002",
                "session registry is full of sessions that have not ended",
                "End or freeze sessions, or raise endpoint.session.hot_tracked_sessions.",
            ));
        }
        let rows = oldest
            .iter()
            .map(encode_session)
            .collect::<Result<Vec<_>, _>>()?;
        self.cold
            .append(ColdTable::Sessions, &rows)
            .map_err(cold_error)?;
        for rec in &oldest {
            self.sessions.remove(&rec.session_id);
        }
        Ok(())
    }

    pub fn open_default_session(
        &mut self,
        session_id: impl Into<String>,
        agent_id: impl Into<String>,
        start_basis: StartBasis,
        now_ms: u64,
    ) -> Result<&SessionRecord, CodedError> {
        let depth = LineageDepthConstraints::from_limits(&self.limits);
        self.open_session(session_id, agent_id, start_basis, depth, now_ms)
    }

    pub fn open_session(
        &mut self,
        session_id: impl Into<String>,
        agent_id: impl Into<String>,
        start_basis: StartBasis,
        depth: LineageDepthConstraints,
        now_ms: u64,
    ) -> Result<&SessionRecord, CodedError> {
        self.open_session_with_install_flag(session_id, agent_id, start_basis, false, depth, now_ms)
    }

    pub fn apply_close_trigger(
        &mut self,
        session_id: &str,
        trigger: SessionCloseTrigger,
        now_ms: u64,
    ) -> Result<SessionLifecyclePhase, CodedError> {
        let rec = self.session_mut(
            session_id,
            "cannot close unknown session",
            "Verify session_id exists in the active registry.",
        )?;
        match trigger {
            SessionCloseTrigger::HookSessionEnd => {
                // Doc 06: SessionEnd claim never closes a session by itself.
                rec.claim_state = ClaimClosureState::EndClaimedPendingExit;
                if matches!(
                    rec.phase,
                    SessionLifecyclePhase::Opening | SessionLifecyclePhase::Active
                ) {
                    rec.phase = SessionLifecyclePhase::Draining;
                }
            }
            SessionCloseTrigger::ProcessExit => {
                rec.phase = match rec.phase {
                    SessionLifecyclePhase::Frozen => SessionLifecyclePhase::Frozen,
                    SessionLifecyclePhase::Draining => SessionLifecyclePhase::Ended,
                    SessionLifecyclePhase::Ended => SessionLifecyclePhase::Ended,
                    _ => SessionLifecyclePhase::Lingering,
                };
                if rec.phase == SessionLifecyclePhase::Ended {
                    rec.claim_state = ClaimClosureState::Closed;
                    rec.ended_at_ms = Some(now_ms);
                }
            }
            SessionCloseTrigger::SocketSilenceTimeout | SessionCloseTrigger::BootChanged => {
                if rec.phase != SessionLifecyclePhase::Frozen {
                    rec.phase = SessionLifecyclePhase::Ended;
                    rec.claim_state = ClaimClosureState::Closed;
                    rec.ended_at_ms = Some(now_ms);
                }
            }
        }
        Ok(rec.phase)
    }

    pub fn freeze_session(&mut self, session_id: &str) -> Result<(), CodedError> {
        let rec = self.session_mut(
            session_id,
            "cannot freeze unknown session",
            "Verify session_id exists in the active registry.",
        )?;
        if rec.phase != SessionLifecyclePhase::Ended {
            rec.phase = SessionLifecyclePhase::Frozen;
        }
        Ok(())
    }

    pub fn record_boot_transition(&mut self, new_boot_id: impl Into<String>, now_ms: u64) -> usize {
        let next_boot = new_boot_id.into();
        if next_boot == self.active_boot_id {
            return 0;
        }
        let mut closed = 0usize;
        for rec in self.sessions.values_mut() {
            if !matches!(
                rec.phase,
                SessionLifecyclePhase::Ended | SessionLifecyclePhase::Frozen
            ) {
                rec.phase = SessionLifecyclePhase::Ended;
                rec.claim_state = ClaimClosureState::Closed;
                rec.ended_at_ms = Some(now_ms);
                closed = closed.saturating_add(1);
            }
        }
        self.active_boot_id = next_boot;
        closed
    }

    pub fn resume_session(
        &mut self,
        prior_session_id: &str,
        new_session_id: impl Into<String>,
        now_ms: u64,
    ) -> Result<&SessionRecord, CodedError> {
        self.recall(prior_session_id)?;
        let prior = self
            .sessions
            .get(prior_session_id)
            .cloned()
            .ok_or_else(|| {
                CodedError::new(
                    "GRDR-SESS-0001",
                    "cannot resume from unknown prior session",
                    "Ensure prior session exists before resuming.",
                )
            })?;
        if prior.phase == SessionLifecyclePhase::Frozen {
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                "cannot resume a frozen session",
                "Investigate why the prior session was frozen before starting a fresh session.",
            ));
        }
        let resumed = SessionRecord {
            session_id: new_session_id.into(),
            boot_id: self.active_boot_id.clone(),
            agent_id: prior.agent_id,
            phase: SessionLifecyclePhase::Active,
            start_basis: StartBasis::Adopted,
            claim_state: ClaimClosureState::Open,
            started_before_install: prior.started_before_install,
            resumed_from_session_id: Some(prior.session_id),
            depth: prior.depth,
            opened_at_ms: now_ms,
            ended_at_ms: None,
        };
        self.insert_validated_session(Some(prior_session_id), "resumed", resumed)
    }

    /// The sessions in memory; spilled ones are not listed.
    #[must_use]
    pub fn sessions(&self) -> &BTreeMap<String, SessionRecord> {
        &self.sessions
    }

    pub fn adopt_running_session(
        &mut self,
        session_id: impl Into<String>,
        agent_id: impl Into<String>,
        started_before_hook_install: bool,
        depth: LineageDepthConstraints,
        now_ms: u64,
    ) -> Result<&SessionRecord, CodedError> {
        self.open_session_with_install_flag(
            session_id,
            agent_id,
            StartBasis::Adopted,
            started_before_hook_install,
            depth,
            now_ms,
        )
    }

    fn open_session_with_install_flag(
        &mut self,
        session_id: impl Into<String>,
        agent_id: impl Into<String>,
        start_basis: StartBasis,
        started_before_install: bool,
        depth: LineageDepthConstraints,
        now_ms: u64,
    ) -> Result<&SessionRecord, CodedError> {
        let phase = match start_basis {
            StartBasis::Claimed => SessionLifecyclePhase::Opening,
            StartBasis::Launched
            | StartBasis::ObservedExec
            | StartBasis::Adopted
            | StartBasis::Spawned => SessionLifecyclePhase::Active,
        };
        let record = SessionRecord {
            session_id: session_id.into(),
            boot_id: self.active_boot_id.clone(),
            agent_id: agent_id.into(),
            phase,
            start_basis,
            claim_state: ClaimClosureState::Open,
            started_before_install,
            resumed_from_session_id: None,
            depth,
            opened_at_ms: now_ms,
            ended_at_ms: None,
        };
        self.insert_validated_session(None, "session", record)
    }

    fn session_mut(
        &mut self,
        session_id: &str,
        message: &str,
        next_step: &str,
    ) -> Result<&mut SessionRecord, CodedError> {
        self.recall(session_id)?;
        self.sessions
            .get_mut(session_id)
            .ok_or_else(|| CodedError::new("GRDR-SESS-0001", message, next_step))
    }

    fn insert_validated_session(
        &mut self,
        source_id: Option<&str>,
        kind: &str,
        record: SessionRecord,
    ) -> Result<&SessionRecord, CodedError> {
        if record.session_id.trim().is_empty()
            || source_id.is_some_and(|src| record.session_id == src)
        {
            let msg = match source_id {
                Some(_) => {
                    format!("{kind} session_id must be non-empty and distinct from prior session")
                }
                None => format!("{kind} session_id must not be empty"),
            };
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                msg,
                "Provide a fresh non-empty session identifier.",
            ));
        }
        if self.exists(&record.session_id)? {
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                format!("{kind} session_id already exists"),
                "Choose a unique session identifier.",
            ));
        }
        self.make_room()?;
        let sid = record.session_id.clone();
        Ok(self.sessions.entry(sid).or_insert(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_schema::limits::{EMBEDDED_LIMITS_TOML, parse_limits_toml};

    #[test]
    fn registry_rejects_unknown_empty_duplicate_and_capacity_exhaustion() {
        let mut reg = SessionRegistry::with_limits(
            "boot-neg",
            parse_limits_toml(&EMBEDDED_LIMITS_TOML.replacen(
                "max_tracked_sessions = 4096",
                "max_tracked_sessions = 2",
                1,
            ))
            .unwrap()
            .endpoint
            .session_join,
        );

        assert_eq!(
            reg.apply_close_trigger("missing", SessionCloseTrigger::ProcessExit, 10)
                .unwrap_err()
                .code,
            "GRDR-SESS-0001"
        );
        assert_eq!(
            reg.freeze_session("missing").unwrap_err().code,
            "GRDR-SESS-0001"
        );
        assert_eq!(
            reg.resume_session("missing", "s2", 10).unwrap_err().code,
            "GRDR-SESS-0001"
        );
        assert_eq!(
            reg.open_default_session("  ", "claude-code", StartBasis::Launched, 10)
                .unwrap_err()
                .code,
            "GRDR-SESS-0001"
        );

        reg.open_default_session("s1", "claude-code", StartBasis::Launched, 10)
            .unwrap();
        assert_eq!(
            reg.open_default_session("s1", "claude-code", StartBasis::Launched, 20)
                .unwrap_err()
                .code,
            "GRDR-SESS-0001"
        );
        assert_eq!(
            reg.resume_session("s1", "", 20).unwrap_err().code,
            "GRDR-SESS-0001"
        );
        assert_eq!(
            reg.resume_session("s1", "s1", 20).unwrap_err().code,
            "GRDR-SESS-0001"
        );

        reg.resume_session("s1", "s2", 30).unwrap();
        assert_eq!(
            reg.resume_session("s1", "s2", 40).unwrap_err().code,
            "GRDR-SESS-0001"
        );
        assert_eq!(
            reg.open_default_session("s3", "codex", StartBasis::Launched, 40)
                .unwrap_err()
                .code,
            "GRDR-SESS-0002"
        );
        assert_eq!(
            reg.resume_session("s1", "s4", 50).unwrap_err().code,
            "GRDR-SESS-0002"
        );
    }
}
