// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The permission catalogue and the built-in roles (`contracts/access/`, D-55): every action a
//! role can allow, named once, and the job-shaped sets of them.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::codes::CODE_SCHEMA_ACCESS_CATALOGUE;

pub const PERMISSIONS_TOML: &str = include_str!("../../../contracts/access/permissions.toml");
pub const ROLES_TOML: &str = include_str!("../../../contracts/access/roles.toml");
pub const CONSOLE_BASE_POLICY: &str = include_str!("../../../contracts/access/console.cedar");
pub const OPERATOR_BASE_POLICY: &str = include_str!("../../../contracts/access/operator.cedar");

const PERMISSIONS_SCHEMA: &str = "grdr.access.permissions.v1alpha1";
const ROLES_SCHEMA: &str = "grdr.access.roles.v1alpha1";

static CATALOGUE: OnceLock<Result<Catalogue, AccessError>> = OnceLock::new();

/// Which credentials can hold a permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Realm {
    Console,
    Operator,
    Device,
}

/// What exercising a permission does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionKind {
    Read,
    Propose,
    Write,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permission {
    pub id: String,
    pub realm: Realm,
    pub resource: String,
    pub kind: PermissionKind,
    pub widens: bool,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuiltinRole {
    pub id: String,
    pub realm: Realm,
    pub name: String,
    pub summary: String,
    pub permissions: Vec<String>,
}

/// An operation with side effects that a `read` permission may still guard, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadSideEffect {
    pub operation: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogue {
    permissions: Vec<Permission>,
    roles: Vec<BuiltinRole>,
    read_side_effects: Vec<ReadSideEffect>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessError {
    pub detail: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionsFile {
    schema: String,
    permission: Vec<Permission>,
    #[serde(default)]
    read_side_effect: Vec<ReadSideEffect>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolesFile {
    schema: String,
    role: Vec<BuiltinRole>,
}

impl Realm {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Console => "console",
            Self::Operator => "operator",
            Self::Device => "device",
        }
    }
}

impl PermissionKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Propose => "propose",
            Self::Write => "write",
        }
    }
}

impl AccessError {
    fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }

    #[must_use]
    pub const fn code(&self) -> &'static str {
        CODE_SCHEMA_ACCESS_CATALOGUE
    }
}

impl fmt::Display for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: access catalogue: {}", self.code(), self.detail)
    }
}

impl std::error::Error for AccessError {}

impl Catalogue {
    #[must_use]
    pub fn permissions(&self) -> &[Permission] {
        &self.permissions
    }

    #[must_use]
    pub fn roles(&self) -> &[BuiltinRole] {
        &self.roles
    }

    #[must_use]
    pub fn permission(&self, id: &str) -> Option<&Permission> {
        self.permissions.iter().find(|p| p.id == id)
    }

    #[must_use]
    pub fn role(&self, id: &str) -> Option<&BuiltinRole> {
        self.roles.iter().find(|r| r.id == id)
    }

    pub fn realm_permissions(&self, realm: Realm) -> impl Iterator<Item = &Permission> {
        self.permissions.iter().filter(move |p| p.realm == realm)
    }

    /// Whether `operation` (an RPC `package.Service/Method` or a REST `operation_id`) may change
    /// state under a `read` permission, by an explicit catalogue entry.
    #[must_use]
    pub fn allows_read_side_effect(&self, operation: &str) -> bool {
        self.read_side_effects
            .iter()
            .any(|entry| entry.operation == operation)
    }
}

/// The catalogue embedded in this build, parsed and checked once.
pub fn catalogue() -> Result<&'static Catalogue, AccessError> {
    CATALOGUE
        .get_or_init(|| parse_catalogue(PERMISSIONS_TOML, ROLES_TOML))
        .as_ref()
        .map_err(Clone::clone)
}

pub fn parse_catalogue(permissions_toml: &str, roles_toml: &str) -> Result<Catalogue, AccessError> {
    let permissions: PermissionsFile = toml::from_str(permissions_toml)
        .map_err(|e| AccessError::new(format!("permissions.toml: {e}")))?;
    let roles: RolesFile =
        toml::from_str(roles_toml).map_err(|e| AccessError::new(format!("roles.toml: {e}")))?;
    if permissions.schema != PERMISSIONS_SCHEMA || roles.schema != ROLES_SCHEMA {
        return Err(AccessError::new("unknown schema version"));
    }
    let catalogue = Catalogue {
        permissions: permissions.permission,
        roles: roles.role,
        read_side_effects: permissions.read_side_effect,
    };
    validate(&catalogue)?;
    Ok(catalogue)
}

/// A permission id: lowercase dot-separated words, such as `policy.change.approve`.
#[must_use]
pub fn is_permission_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.split('.').all(|word| {
            word.starts_with(|c: char| c.is_ascii_lowercase())
                && word
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
}

/// A role id: lowercase words joined by hyphens, such as `policy-author`.
#[must_use]
pub fn is_role_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.split('-').all(|word| {
            word.starts_with(|c: char| c.is_ascii_lowercase())
                && word
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

fn is_type_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
        && name.chars().all(|c| c.is_ascii_alphanumeric())
}

fn validate(catalogue: &Catalogue) -> Result<(), AccessError> {
    let mut ids = BTreeSet::new();
    for p in &catalogue.permissions {
        if !is_permission_id(&p.id) || !ids.insert(p.id.as_str()) {
            return Err(AccessError::new(format!(
                "permission `{}` is malformed or repeated",
                p.id
            )));
        }
        if !is_type_name(&p.resource) || p.summary.trim().is_empty() {
            return Err(AccessError::new(format!(
                "permission `{}` needs a resource type and a summary",
                p.id
            )));
        }
    }
    if let Some(entry) = catalogue
        .read_side_effects
        .iter()
        .find(|e| e.operation.trim().is_empty() || e.reason.trim().is_empty())
    {
        return Err(AccessError::new(format!(
            "read side-effect entry `{}` needs an operation and a reason",
            entry.operation
        )));
    }
    let mut role_ids = BTreeSet::new();
    for role in &catalogue.roles {
        if !is_role_id(&role.id) || !role_ids.insert(role.id.as_str()) {
            return Err(AccessError::new(format!(
                "role `{}` is malformed or repeated",
                role.id
            )));
        }
        if role.realm == Realm::Device
            || role.name.trim().is_empty()
            || role.summary.trim().is_empty()
            || role.permissions.is_empty()
        {
            return Err(AccessError::new(format!(
                "role `{}` needs a Console or Operator realm, a name, a summary and permissions",
                role.id
            )));
        }
        let mut held = BTreeSet::new();
        for id in &role.permissions {
            let in_realm = catalogue
                .permission(id)
                .is_some_and(|p| p.realm == role.realm);
            if !in_realm || !held.insert(id.as_str()) {
                return Err(AccessError::new(format!(
                    "role `{}` names `{id}`, which is repeated or not a {} permission",
                    role.id,
                    role.realm.as_str()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "access_tests.rs"]
mod tests;
