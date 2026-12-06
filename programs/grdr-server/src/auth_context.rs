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
    /// Whether a delegated access token carries an OAuth scope.
    pub fn has_token_scope(&self, scope: &str) -> bool {
        self.token_scopes
            .as_ref()
            .is_some_and(|scopes| scopes.iter().any(|s| s == scope))
    }
}
