// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Session enforcement overlay keyed by session id: taint labels, prior denials,
//! grant inheritance policy, and mode ceiling narrowing (`docs/design/06`).

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::{ActionClass, CodedError, Mode};
use grdr_schema::limits::load_embedded_limits;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantInheritancePolicy {
    NeverInherited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEnforcementConstraints {
    pub ceiling_mode: Mode,
    pub disallowed_classes: Vec<ActionClass>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEnforcementRecord {
    pub session_id: String,
    pub grant_inheritance: GrantInheritancePolicy,
    pub taint_labels: BTreeSet<String>,
    pub prior_denials: u32,
    pub constraints: SessionEnforcementConstraints,
}

#[derive(Debug, Clone)]
pub struct SessionEnforcementOverlay {
    max_tracked_sessions: usize,
    entries: BTreeMap<String, SessionEnforcementRecord>,
}

impl Default for SessionEnforcementConstraints {
    fn default() -> Self {
        Self {
            ceiling_mode: Mode::Watch,
            disallowed_classes: Vec::new(),
        }
    }
}

impl SessionEnforcementConstraints {
    #[must_use]
    pub fn narrow_for_child(
        &self,
        requested_ceiling: Mode,
        extra_disallowed: &[ActionClass],
    ) -> Self {
        let mut disallowed = self.disallowed_classes.clone();
        for cls in extra_disallowed {
            if !disallowed.contains(cls) {
                disallowed.push(*cls);
            }
        }
        Self {
            ceiling_mode: stricter_mode(self.ceiling_mode, requested_ceiling),
            disallowed_classes: disallowed,
        }
    }
}

impl SessionEnforcementOverlay {
    pub fn new() -> Result<Self, CodedError> {
        let cfg = load_embedded_limits().map_err(|err| {
            CodedError::new(
                "GRDR-SESS-0001",
                format!("failed to load embedded [endpoint.session_join] limits: {err}"),
                "Verify contracts/limits.toml passes grdr-schema validation.",
            )
        })?;
        Ok(Self::with_max_tracked_sessions(
            cfg.endpoint.session_join.max_tracked_sessions,
        ))
    }

    #[must_use]
    pub const fn with_max_tracked_sessions(max_tracked_sessions: usize) -> Self {
        Self {
            max_tracked_sessions,
            entries: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn get(&self, session_id: &str) -> Option<&SessionEnforcementRecord> {
        self.entries.get(session_id)
    }

    pub fn register_session(
        &mut self,
        session_id: impl Into<String>,
        constraints: SessionEnforcementConstraints,
    ) -> Result<&SessionEnforcementRecord, CodedError> {
        let sid = session_id.into();
        if sid.trim().is_empty() {
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                "session_id must not be empty",
                "Provide a non-empty session identifier.",
            ));
        }
        if self.entries.contains_key(&sid) {
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                "session_id already exists in enforcement overlay",
                "Choose a unique session identifier.",
            ));
        }
        if self.entries.len() >= self.max_tracked_sessions {
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                "session enforcement overlay capacity limit reached",
                "Close or evict expired sessions before opening new ones.",
            ));
        }
        let rec = SessionEnforcementRecord {
            session_id: sid.clone(),
            grant_inheritance: GrantInheritancePolicy::NeverInherited,
            taint_labels: BTreeSet::new(),
            prior_denials: 0,
            constraints,
        };
        self.entries.insert(sid.clone(), rec);
        self.entries.get(&sid).ok_or_else(|| {
            CodedError::new(
                "GRDR-SESS-0001",
                "missing registered overlay session",
                "Retry registering the session overlay.",
            )
        })
    }

    pub fn add_taint(
        &mut self,
        session_id: &str,
        label: impl Into<String>,
    ) -> Result<(), CodedError> {
        let rec = self.entries.get_mut(session_id).ok_or_else(|| {
            CodedError::new(
                "GRDR-SESS-0001",
                "cannot taint unknown session",
                "Verify session_id exists before adding taint.",
            )
        })?;
        rec.taint_labels.insert(label.into());
        Ok(())
    }

    pub fn record_denial(&mut self, session_id: &str) -> Result<u32, CodedError> {
        let rec = self.entries.get_mut(session_id).ok_or_else(|| {
            CodedError::new(
                "GRDR-SESS-0001",
                "cannot record denial for unknown session",
                "Verify session_id exists before recording denial.",
            )
        })?;
        rec.prior_denials = rec.prior_denials.saturating_add(1);
        Ok(rec.prior_denials)
    }

    pub fn resume_session(
        &mut self,
        prior_session_id: &str,
        new_session_id: impl Into<String>,
    ) -> Result<&SessionEnforcementRecord, CodedError> {
        let prior = self.entries.get(prior_session_id).cloned().ok_or_else(|| {
            CodedError::new(
                "GRDR-SESS-0001",
                "cannot resume overlay from unknown prior session",
                "Ensure prior session exists before resuming.",
            )
        })?;
        let new_id = new_session_id.into();
        if new_id.trim().is_empty() || new_id == prior_session_id {
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                "resumed session_id must be non-empty and distinct from prior session",
                "Provide a fresh non-empty session identifier.",
            ));
        }
        if self.entries.contains_key(&new_id) {
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                "resumed session_id already exists in enforcement overlay",
                "Choose a unique session identifier.",
            ));
        }
        if self.entries.len() >= self.max_tracked_sessions {
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                "session enforcement overlay capacity limit reached",
                "Close or evict expired sessions before opening new ones.",
            ));
        }
        let resumed = SessionEnforcementRecord {
            session_id: new_id.clone(),
            grant_inheritance: GrantInheritancePolicy::NeverInherited,
            taint_labels: prior.taint_labels,
            prior_denials: prior.prior_denials,
            constraints: prior.constraints,
        };
        self.entries.insert(new_id.clone(), resumed);
        self.entries.get(&new_id).ok_or_else(|| {
            CodedError::new(
                "GRDR-SESS-0001",
                "missing resumed overlay session",
                "Retry resuming the session overlay.",
            )
        })
    }

    pub fn spawn_child_session(
        &mut self,
        parent_session_id: &str,
        child_session_id: impl Into<String>,
        requested_ceiling: Mode,
        extra_disallowed: &[ActionClass],
    ) -> Result<&SessionEnforcementRecord, CodedError> {
        let parent = self
            .entries
            .get(parent_session_id)
            .cloned()
            .ok_or_else(|| {
                CodedError::new(
                    "GRDR-SESS-0001",
                    "cannot spawn child overlay from unknown parent session",
                    "Register the parent session overlay before spawning children.",
                )
            })?;
        let child_id = child_session_id.into();
        if child_id.trim().is_empty() || child_id == parent_session_id {
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                "child session_id must be non-empty and distinct from parent session",
                "Provide a fresh non-empty child session identifier.",
            ));
        }
        if self.entries.contains_key(&child_id) {
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                "child session_id already exists in enforcement overlay",
                "Choose a unique child session identifier.",
            ));
        }
        if self.entries.len() >= self.max_tracked_sessions {
            return Err(CodedError::new(
                "GRDR-SESS-0001",
                "session enforcement overlay capacity limit reached",
                "Close or evict expired sessions before opening new ones.",
            ));
        }
        let child = SessionEnforcementRecord {
            session_id: child_id.clone(),
            grant_inheritance: GrantInheritancePolicy::NeverInherited,
            taint_labels: parent.taint_labels,
            prior_denials: 0,
            constraints: parent
                .constraints
                .narrow_for_child(requested_ceiling, extra_disallowed),
        };
        self.entries.insert(child_id.clone(), child);
        self.entries.get(&child_id).ok_or_else(|| {
            CodedError::new(
                "GRDR-SESS-0001",
                "missing spawned child overlay session",
                "Retry spawning the child session overlay.",
            )
        })
    }
}

#[must_use]
pub fn stricter_mode(a: Mode, b: Mode) -> Mode {
    if mode_rank(a) >= mode_rank(b) { a } else { b }
}

const fn mode_rank(mode: Mode) -> u8 {
    match mode {
        Mode::Off => 0,
        Mode::Watch => 1,
        Mode::Ask => 2,
        Mode::Block => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_preserves_taint_denials_never_inherited_grants_and_stricter_ceiling() {
        let mut overlay = SessionEnforcementOverlay::new().expect("overlay loads limits");
        overlay
            .register_session(
                "parent",
                SessionEnforcementConstraints {
                    ceiling_mode: Mode::Ask,
                    disallowed_classes: vec![ActionClass::Elevate],
                },
            )
            .unwrap();
        overlay.add_taint("parent", "secret-read").unwrap();
        assert_eq!(overlay.record_denial("parent").unwrap(), 1);

        let resumed = overlay.resume_session("parent", "parent-resumed").unwrap();
        assert_eq!(
            resumed.grant_inheritance,
            GrantInheritancePolicy::NeverInherited
        );
        assert!(resumed.taint_labels.contains("secret-read"));
        assert_eq!(resumed.prior_denials, 1);
        assert_eq!(resumed.constraints.ceiling_mode, Mode::Ask);

        let child = overlay
            .spawn_child_session("parent", "child", Mode::Watch, &[ActionClass::NetConnect])
            .unwrap();
        assert_eq!(
            child.grant_inheritance,
            GrantInheritancePolicy::NeverInherited
        );
        assert_eq!(child.constraints.ceiling_mode, Mode::Ask);
        assert!(
            child
                .constraints
                .disallowed_classes
                .contains(&ActionClass::Elevate)
        );
        assert!(
            child
                .constraints
                .disallowed_classes
                .contains(&ActionClass::NetConnect)
        );
        assert!(child.taint_labels.contains("secret-read"));
        assert_eq!(stricter_mode(Mode::Watch, Mode::Block), Mode::Block);
    }
}
