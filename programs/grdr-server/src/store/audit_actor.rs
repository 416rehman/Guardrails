// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Who an audit entry names. The principal is always the one the request authenticated as, never
//! a name from the request body or a constant.

use grdr_model::error::CODE_UNAUTHORIZED;
use grdr_model::{AuditActorKind, AuditEntry, CodedError};
use jiff::Timestamp;
use uuid::Uuid;

use crate::auth::{AuthContext, AuthPlane, PrincipalKind};

pub(crate) const SYSTEM_ACTOR: &str = "system";
const UNAUTHENTICATED_ACTOR: &str = "unauthenticated";

/// The principal behind an audit entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuditActor {
    pub(crate) id: String,
    pub(crate) kind: AuditActorKind,
    pub(crate) acting_as: Option<String>,
}

impl AuditActor {
    /// The principal the request authenticated as. A request with no principal id is refused,
    /// so nothing is ever recorded under a placeholder name.
    pub(crate) fn from_auth(auth: &AuthContext) -> Result<Self, CodedError> {
        if auth.principal_id.trim().is_empty() {
            return Err(CodedError::new(
                CODE_UNAUTHORIZED,
                "This change has no signed-in principal to record it under.",
                "Sign in again and retry.",
            ));
        }
        Ok(Self {
            id: auth.principal_id.clone(),
            kind: match auth.plane {
                AuthPlane::Operator => AuditActorKind::Operator,
                AuthPlane::Console | AuthPlane::Device => kind_of(auth.kind),
            },
            acting_as: None,
        })
    }

    /// A new entry written by this principal at `at`.
    pub(crate) fn entry(
        &self,
        at: Timestamp,
        kind: impl Into<String>,
        target: impl Into<String>,
        summary: impl Into<String>,
        org_id: Option<String>,
    ) -> AuditEntry {
        AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: at,
            kind: kind.into(),
            actor: self.id.clone(),
            actor_kind: self.kind,
            acting_as: self.acting_as.clone(),
            repeat_count: None,
            summary: summary.into(),
            target: target.into(),
            org_id,
            policy_change: None,
        }
    }

    pub(crate) fn acting_as(mut self, organisation: impl Into<String>) -> Self {
        self.acting_as = Some(organisation.into());
        self
    }

    pub(crate) fn new(id: impl Into<String>, kind: AuditActorKind) -> Self {
        Self {
            id: id.into(),
            kind,
            acting_as: None,
        }
    }

    /// A person verified outside the console, such as the sender of a signed chat callback.
    pub(crate) fn person(id: impl Into<String>) -> Self {
        Self::new(id, AuditActorKind::Person)
    }

    /// An integration or automation acting under its own identity, such as a feed connector.
    pub(crate) fn service(id: impl Into<String>) -> Self {
        Self::new(id, AuditActorKind::ServiceAccount)
    }

    pub(crate) fn device(id: impl Into<String>) -> Self {
        Self::new(id, AuditActorKind::Device)
    }

    /// A caller that presented no valid credential.
    pub(crate) fn unauthenticated() -> Self {
        Self {
            id: UNAUTHENTICATED_ACTOR.to_owned(),
            kind: AuditActorKind::Anonymous,
            acting_as: None,
        }
    }

    /// The server acting on its own, such as a seeded or scheduled change.
    pub(crate) fn system() -> Self {
        Self {
            id: SYSTEM_ACTOR.to_owned(),
            kind: AuditActorKind::System,
            acting_as: None,
        }
    }
}

fn kind_of(kind: PrincipalKind) -> AuditActorKind {
    match kind {
        PrincipalKind::Person => AuditActorKind::Person,
        PrincipalKind::ServiceAccount => AuditActorKind::ServiceAccount,
        PrincipalKind::AgentSession => AuditActorKind::AgentSession,
        PrincipalKind::Device => AuditActorKind::Device,
    }
}
