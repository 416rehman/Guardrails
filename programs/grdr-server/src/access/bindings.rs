// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The one store of which roles each configured principal holds. The principals file, the
//! accounts of each browser sign-in provider and the built-in sign-ins register here when they
//! load, and every request resolves the caller's roles from here, so a session never keeps roles
//! its principal no longer holds. One principal id has exactly one binding: two sources that give
//! the same id different roles or kinds stop the server at start.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;

use crate::auth::{AuthPlane, PrincipalIdentity, PrincipalKind};

/// Two sources bind one principal id to different roles.
pub(crate) const CODE_ROLE_BINDING_CONFLICT: &str = "GRDR-AUTH-0501";
/// A binding names a custom role its organisation has not defined.
pub(crate) const CODE_ROLE_UNRESOLVED: &str = "GRDR-AUTH-0502";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    pub kind: PrincipalKind,
    pub roles: Vec<String>,
}

/// Where a binding came from, so a conflict names both sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindingSource {
    PrincipalsFile,
    BrowserSignIn,
    LocalConsole,
    OperatorBootstrap,
}

impl BindingSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::PrincipalsFile => "the principals file",
            Self::BrowserSignIn => "the browser sign-in accounts",
            Self::LocalConsole => "the local console",
            Self::OperatorBootstrap => "the Operator bootstrap account",
        }
    }
}

/// Two sources bound one principal id differently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BindingConflict {
    pub tenant: String,
    pub principal: String,
    pub first: BindingSource,
    pub second: BindingSource,
}

impl fmt::Display for BindingConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "principal `{}` of `{}` is bound by {} and differently by {}; give one id one set of roles",
            self.principal,
            self.tenant,
            self.first.as_str(),
            self.second.as_str()
        )
    }
}

/// Bindings keyed by organisation (or the Operator realm's tenant) and principal id.
#[derive(Debug, Default)]
pub(crate) struct RoleBindings(RwLock<BTreeMap<(String, String), (BindingSource, Binding)>>);

impl RoleBindings {
    /// Records `binding`. The same binding from a second source is accepted; a different one is a
    /// conflict and changes nothing.
    pub(crate) fn bind(
        &self,
        source: BindingSource,
        tenant: &str,
        principal: &str,
        binding: Binding,
    ) -> Result<(), BindingConflict> {
        let Ok(mut map) = self.0.write() else {
            return Ok(());
        };
        let key = (tenant.to_owned(), principal.to_owned());
        if let Some((first, existing)) = map.get(&key)
            && *existing != binding
        {
            return Err(BindingConflict {
                tenant: key.0,
                principal: key.1,
                first: *first,
                second: source,
            });
        }
        map.entry(key).or_insert((source, binding));
        Ok(())
    }

    /// Registers the principals of the principals file, Console and Operator alike.
    pub(crate) fn bind_principals<'a>(
        &self,
        identities: impl Iterator<Item = &'a PrincipalIdentity>,
    ) -> Result<(), BindingConflict> {
        for identity in identities.filter(|id| id.plane != AuthPlane::Device) {
            self.bind(
                BindingSource::PrincipalsFile,
                &identity.tenant_id,
                &identity.principal_id,
                Binding {
                    kind: identity.kind,
                    roles: identity.roles.clone(),
                },
            )?;
        }
        Ok(())
    }

    /// Replaces a binding whatever its source, for tests that sign one account in with
    /// different roles.
    #[cfg(test)]
    pub(crate) fn rebind(&self, tenant: &str, principal: &str, binding: Binding) {
        if let Ok(mut map) = self.0.write() {
            map.insert(
                (tenant.to_owned(), principal.to_owned()),
                (BindingSource::BrowserSignIn, binding),
            );
        }
    }

    pub(crate) fn get(&self, tenant: &str, principal: &str) -> Option<Binding> {
        self.0
            .read()
            .ok()?
            .get(&(tenant.to_owned(), principal.to_owned()))
            .map(|(_, binding)| binding.clone())
    }

    /// The roles bound to a principal now; none when it is no longer configured.
    pub(crate) fn roles(&self, tenant: &str, principal: &str) -> Vec<String> {
        self.get(tenant, principal)
            .map(|binding| binding.roles)
            .unwrap_or_default()
    }

    /// Every principal of `tenant` bound to role `role`, ordered by id.
    pub(crate) fn holders(&self, tenant: &str, role: &str) -> Vec<String> {
        self.0
            .read()
            .map(|map| {
                map.iter()
                    .filter(|((t, _), (_, binding))| {
                        t == tenant && binding.roles.iter().any(|r| r == role)
                    })
                    .map(|((_, principal), _)| principal.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Each (organisation, role id) bound to some principal, for the start-up check that every
    /// custom role a binding names exists.
    pub(crate) fn bound_roles(&self) -> Vec<(String, String)> {
        let Ok(map) = self.0.read() else {
            return Vec::new();
        };
        let mut out: Vec<(String, String)> = map
            .iter()
            .flat_map(|((tenant, _), (_, binding))| {
                binding
                    .roles
                    .iter()
                    .map(move |role| (tenant.clone(), role.clone()))
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(kind: PrincipalKind, roles: &[&str]) -> Binding {
        Binding {
            kind,
            roles: roles.iter().map(ToString::to_string).collect(),
        }
    }

    #[test]
    fn one_principal_id_has_one_binding_across_sources() {
        let bindings = RoleBindings::default();
        let auditor = binding(PrincipalKind::Person, &["auditor"]);
        bindings
            .bind(
                BindingSource::BrowserSignIn,
                "org",
                "acc_a",
                auditor.clone(),
            )
            .unwrap();
        bindings
            .bind(
                BindingSource::BrowserSignIn,
                "org",
                "acc_a",
                auditor.clone(),
            )
            .unwrap();
        let conflict = bindings
            .bind(
                BindingSource::PrincipalsFile,
                "org",
                "acc_a",
                binding(PrincipalKind::ServiceAccount, &["auditor"]),
            )
            .unwrap_err();
        assert_eq!(conflict.first, BindingSource::BrowserSignIn);
        assert_eq!(conflict.second, BindingSource::PrincipalsFile);
        assert!(
            bindings
                .bind(
                    BindingSource::PrincipalsFile,
                    "org",
                    "acc_a",
                    binding(PrincipalKind::Person, &["owner"]),
                )
                .is_err()
        );
        assert_eq!(bindings.get("org", "acc_a"), Some(auditor));
        assert_eq!(bindings.roles("org", "acc_missing"), Vec::<String>::new());
        assert_eq!(bindings.holders("org", "auditor"), vec!["acc_a".to_owned()]);
        assert!(bindings.holders("other", "auditor").is_empty());
    }
}
