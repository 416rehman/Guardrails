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

/// Why a binding was not recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BindingError {
    /// Two sources bound one principal id differently.
    Conflict {
        tenant: String,
        principal: String,
        first: BindingSource,
        second: BindingSource,
    },
    /// The bindings could not be read, so a conflict could not be ruled out.
    Unavailable,
}

/// Bindings keyed by organisation (or the Operator realm's tenant) and principal id.
#[derive(Debug, Default)]
pub(crate) struct RoleBindings(RwLock<BTreeMap<(String, String), (BindingSource, Binding)>>);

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

impl fmt::Display for BindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict {
                tenant,
                principal,
                first,
                second,
            } => write!(
                f,
                "principal `{principal}` of `{tenant}` is bound by {} and differently by {}; give one id one set of roles",
                first.as_str(),
                second.as_str()
            ),
            Self::Unavailable => write!(
                f,
                "the role bindings are unavailable after an earlier failure; restart the server"
            ),
        }
    }
}

impl RoleBindings {
    /// Records `binding`. The same binding from a second source is accepted; a different one is a
    /// conflict and changes nothing.
    pub(crate) fn bind(
        &self,
        source: BindingSource,
        tenant: &str,
        principal: &str,
        binding: Binding,
    ) -> Result<(), BindingError> {
        let mut map = self.0.write().map_err(|_| BindingError::Unavailable)?;
        let key = (tenant.to_owned(), principal.to_owned());
        if let Some((first, existing)) = map.get(&key)
            && *existing != binding
        {
            return Err(BindingError::Conflict {
                tenant: key.0,
                principal: key.1,
                first: *first,
                second: source,
            });
        }
        map.entry(key).or_insert((source, binding));
        Ok(())
    }

    /// Registers the principals of the principals file that belong to `plane`.
    pub(crate) fn bind_principals<'a>(
        &self,
        plane: AuthPlane,
        identities: impl Iterator<Item = &'a PrincipalIdentity>,
    ) -> Result<(), BindingError> {
        if plane == AuthPlane::Device {
            return Ok(());
        }
        for identity in identities.filter(|id| id.plane == plane) {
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
        assert_eq!(
            conflict,
            BindingError::Conflict {
                tenant: "org".into(),
                principal: "acc_a".into(),
                first: BindingSource::BrowserSignIn,
                second: BindingSource::PrincipalsFile,
            }
        );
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

    #[test]
    fn a_poisoned_store_refuses_bindings_instead_of_dropping_them() {
        let bindings = std::sync::Arc::new(RoleBindings::default());
        let poisoner = std::sync::Arc::clone(&bindings);
        let poisoned = std::thread::spawn(move || {
            let _held = poisoner.0.write();
            panic!("poison the bindings lock");
        })
        .join();
        assert!(poisoned.is_err());
        assert_eq!(
            bindings.bind(
                BindingSource::PrincipalsFile,
                "org",
                "acc_a",
                binding(PrincipalKind::Person, &["auditor"]),
            ),
            Err(BindingError::Unavailable)
        );
    }

    #[test]
    fn bind_principals_filters_by_plane_and_ignores_device_tokens() {
        let identities = [
            PrincipalIdentity {
                principal_id: "svc_console".into(),
                tenant_id: "org_a".into(),
                plane: AuthPlane::Console,
                kind: PrincipalKind::ServiceAccount,
                roles: vec!["gateway".into()],
                assurance: crate::auth::ConfirmAssertion::None,
            },
            PrincipalIdentity {
                principal_id: "opr_admin".into(),
                tenant_id: crate::bff::OPERATOR_TENANT.into(),
                plane: AuthPlane::Operator,
                kind: PrincipalKind::ServiceAccount,
                roles: vec!["platform-operator".into()],
                assurance: crate::auth::ConfirmAssertion::None,
            },
            PrincipalIdentity {
                principal_id: "dev_1".into(),
                tenant_id: "org_a".into(),
                plane: AuthPlane::Device,
                kind: PrincipalKind::Device,
                roles: vec!["owner".into()],
                assurance: crate::auth::ConfirmAssertion::None,
            },
        ];

        let console = RoleBindings::default();
        console
            .bind_principals(AuthPlane::Console, identities.iter())
            .unwrap();
        assert_eq!(
            console.roles("org_a", "svc_console"),
            vec!["gateway".to_owned()]
        );
        assert!(
            console
                .get(crate::bff::OPERATOR_TENANT, "opr_admin")
                .is_none()
        );
        assert!(console.get("org_a", "dev_1").is_none());

        let operator = RoleBindings::default();
        operator
            .bind_principals(AuthPlane::Operator, identities.iter())
            .unwrap();
        assert_eq!(
            operator.roles(crate::bff::OPERATOR_TENANT, "opr_admin"),
            vec!["platform-operator".to_owned()]
        );
        assert!(operator.get("org_a", "svc_console").is_none());
        assert!(operator.get("org_a", "dev_1").is_none());

        let device = RoleBindings::default();
        device
            .bind_principals(AuthPlane::Device, identities.iter())
            .unwrap();
        assert!(device.bound_roles().is_empty());
    }
}
