// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Who is calling: the context every authorisation decision is made for.

use crate::auth::{AuthPlane, ConfirmAssertion};

/// What kind of caller a credential belongs to; it picks the Cedar principal type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalKind {
    Person,
    ServiceAccount,
    AgentSession,
    Device,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    pub principal_id: String,
    pub tenant_id: String,
    pub plane: AuthPlane,
    pub kind: PrincipalKind,
    /// Built-in or custom role ids bound to the principal.
    pub roles: Vec<String>,
    /// OAuth scopes of the delegated access token the caller presented, which bound what its
    /// roles grant; `None` when no token bounds it.
    pub token_scopes: Option<Vec<String>>,
    /// The person an agent session acts for; `None` for every other caller.
    pub sponsor: Option<String>,
    pub confirmation: ConfirmAssertion,
}

impl AuthContext {
    /// A signed-in console person with no roles, for tests that need a named principal.
    #[cfg(test)]
    pub(crate) fn test_console(tenant_id: &str, principal_id: &str) -> Self {
        Self {
            principal_id: principal_id.to_owned(),
            tenant_id: tenant_id.to_owned(),
            plane: AuthPlane::Console,
            kind: PrincipalKind::Person,
            roles: Vec::new(),
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::None,
        }
    }

    /// Whether a delegated access token carries an OAuth scope.
    pub fn has_token_scope(&self, scope: &str) -> bool {
        self.token_scopes
            .as_ref()
            .is_some_and(|scopes| scopes.iter().any(|s| s == scope))
    }

    pub(crate) fn with_confirm_note(&self, summary: impl Into<String>) -> String {
        let mut out = summary.into();
        if let Some(note) = self.confirmation.audit_note()
            && !out.contains("[confirm:")
        {
            out.push_str(" [confirm: ");
            out.push_str(&note);
            out.push(']');
        }
        out
    }

    pub(crate) fn mark_confirm_audit_recorded(&self) {
        self.confirmation.mark_audit_recorded();
    }
}
