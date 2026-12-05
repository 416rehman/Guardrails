// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The roles bound to each configured Console principal, so a decision can be made for a subject
//! other than the caller (AuthZEN). Configuration is the source: the principals file and the
//! accounts of each sign-in provider register here when they load.

use std::collections::BTreeMap;
use std::sync::RwLock;

use crate::auth::{AuthPlane, PrincipalIdentity, PrincipalKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    pub kind: PrincipalKind,
    pub roles: Vec<String>,
}

/// Bindings keyed by organisation and principal id.
#[derive(Debug, Default)]
pub(crate) struct RoleBindings(RwLock<BTreeMap<(String, String), Binding>>);

impl RoleBindings {
    pub(crate) fn bind(&self, tenant: &str, principal: &str, binding: Binding) {
        if let Ok(mut map) = self.0.write() {
            map.insert((tenant.to_owned(), principal.to_owned()), binding);
        }
    }

    /// Registers the Console principals of the principals file.
    pub(crate) fn bind_principals<'a>(
        &self,
        identities: impl Iterator<Item = &'a PrincipalIdentity>,
    ) {
        for identity in identities.filter(|id| id.plane == AuthPlane::Console) {
            self.bind(
                &identity.tenant_id,
                &identity.principal_id,
                Binding {
                    kind: identity.kind,
                    roles: identity.roles.clone(),
                },
            );
        }
    }

    pub(crate) fn get(&self, tenant: &str, principal: &str) -> Option<Binding> {
        self.0
            .read()
            .ok()?
            .get(&(tenant.to_owned(), principal.to_owned()))
            .cloned()
    }
}
