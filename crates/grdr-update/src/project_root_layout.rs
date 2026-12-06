// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The project root's key layout (docs/design/22 section 6.1, D-37). Root, `targets` and
//! `binaries` each take one key from the release-signer environment and one from the rebuilder
//! environment, 2 of 2; `content`, `rollout`, snapshot and timestamp each take their own
//! release-signer key. No key serves two roles, so a release job never loads a root key.

use std::collections::{BTreeMap, BTreeSet};

use crate::UpdateError;
use crate::ceremony_phases::{CeremonyContribution, normalize_env};
use crate::tuf_types::{RootKeyRole, RootMetadata, TufRole};

/// Who holds a project key: each custodian is one GitHub Actions environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProjectCustodian {
    ReleaseSigner,
    Rebuilder,
}

/// One key of the project root: the ceremony role that contributes it, its custodian and the
/// TUF role it signs for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectRootKey {
    pub role: &'static str,
    pub custodian: ProjectCustodian,
    pub tuf_role: TufRole,
}

/// Every key the project ceremony makes. A TUF role's threshold is the number of its keys here.
pub const PROJECT_ROOT_KEYS: [ProjectRootKey; 10] = [
    project_key(
        "release-signer-root",
        ProjectCustodian::ReleaseSigner,
        TufRole::Root,
    ),
    project_key(
        "release-signer-targets",
        ProjectCustodian::ReleaseSigner,
        TufRole::Targets,
    ),
    project_key(
        "release-signer-binaries",
        ProjectCustodian::ReleaseSigner,
        TufRole::Binaries,
    ),
    project_key(
        "release-signer-content",
        ProjectCustodian::ReleaseSigner,
        TufRole::Content,
    ),
    project_key(
        "release-signer-rollout",
        ProjectCustodian::ReleaseSigner,
        TufRole::Rollout,
    ),
    project_key(
        "release-signer-snapshot",
        ProjectCustodian::ReleaseSigner,
        TufRole::Snapshot,
    ),
    project_key(
        "release-signer-timestamp",
        ProjectCustodian::ReleaseSigner,
        TufRole::Timestamp,
    ),
    project_key("rebuilder-root", ProjectCustodian::Rebuilder, TufRole::Root),
    project_key(
        "rebuilder-targets",
        ProjectCustodian::Rebuilder,
        TufRole::Targets,
    ),
    project_key(
        "rebuilder-binaries",
        ProjectCustodian::Rebuilder,
        TufRole::Binaries,
    ),
];

/// Roles that need a signature from both environments.
const TWO_ENVIRONMENT_ROLES: [TufRole; 3] = [TufRole::Root, TufRole::Targets, TufRole::Binaries];
/// Roles signed online by one release-signer key each.
const ONLINE_ROLES: [TufRole; 4] = [
    TufRole::Timestamp,
    TufRole::Snapshot,
    TufRole::Content,
    TufRole::Rollout,
];

const fn project_key(
    role: &'static str,
    custodian: ProjectCustodian,
    tuf_role: TufRole,
) -> ProjectRootKey {
    ProjectRootKey {
        role,
        custodian,
        tuf_role,
    }
}

/// The project root's roles from the ceremony contributions: one contribution per entry of
/// [`PROJECT_ROOT_KEYS`], every key of a custodian from one environment, and the two custodians
/// in different environments.
pub(crate) fn project_roles(
    contributions: &[CeremonyContribution],
) -> Result<BTreeMap<TufRole, RootKeyRole>, UpdateError> {
    if contributions.len() != PROJECT_ROOT_KEYS.len() {
        let expected: Vec<&str> = PROJECT_ROOT_KEYS.iter().map(|k| k.role).collect();
        return Err(UpdateError::UnauthorizedRoot(format!(
            "project ceremony takes exactly the contributions {}",
            expected.join(", ")
        )));
    }
    let mut environments: BTreeMap<ProjectCustodian, String> = BTreeMap::new();
    let mut roles: BTreeMap<TufRole, RootKeyRole> = BTreeMap::new();
    for key in PROJECT_ROOT_KEYS {
        let contribution = single_contribution(contributions, key.role)?;
        let environment = normalize_env(&contribution.environment);
        let custodian_env = environments
            .entry(key.custodian)
            .or_insert_with(|| environment.clone());
        if *custodian_env != environment {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "`{}` must contribute from the same environment as the other {:?} keys",
                key.role, key.custodian
            )));
        }
        let role = roles.entry(key.tuf_role).or_insert(RootKeyRole {
            key_ids: Vec::new(),
            threshold: 0,
        });
        role.key_ids.push(contribution.key_id.clone());
        role.threshold = role.threshold.saturating_add(1);
    }
    let release_signer = environments.get(&ProjectCustodian::ReleaseSigner);
    if release_signer.is_none() || release_signer == environments.get(&ProjectCustodian::Rebuilder)
    {
        return Err(UpdateError::UnauthorizedRoot(
            "release-signer and rebuilder must contribute from different environments".into(),
        ));
    }
    Ok(roles)
}

/// The separation every project root must keep, whether a ceremony made it or not: root,
/// `targets` and `binaries` need at least two distinct keys; root keys sign nothing else; each
/// online role has its own keys, shared with no other role; and the deployment `fleet` role is
/// absent (D-37).
pub fn check_project_root_separation(root: &RootMetadata) -> Result<(), UpdateError> {
    if root.roles.contains_key(&TufRole::Fleet) {
        return Err(UpdateError::UnauthorizedRoot(
            "project root must not declare the deployment fleet role".into(),
        ));
    }
    let mut role_keys: BTreeMap<TufRole, BTreeSet<&str>> = BTreeMap::new();
    for role_name in TWO_ENVIRONMENT_ROLES.iter().chain(ONLINE_ROLES.iter()) {
        let role = root.roles.get(role_name).ok_or_else(|| {
            UpdateError::UnauthorizedRoot(format!("project root lacks the {role_name:?} role"))
        })?;
        let distinct: BTreeSet<&str> = role.key_ids.iter().map(String::as_str).collect();
        let minimum = if TWO_ENVIRONMENT_ROLES.contains(role_name) {
            2
        } else {
            1
        };
        let distinct_count = u32::try_from(distinct.len()).unwrap_or(u32::MAX);
        if role.threshold < minimum || distinct_count < role.threshold {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "project {role_name:?} role needs threshold >= {minimum} over distinct keys"
            )));
        }
        if let Some(missing) = distinct.iter().find(|kid| !root.keys.contains_key(**kid)) {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "project {role_name:?} role names missing key `{missing}`"
            )));
        }
        role_keys.insert(*role_name, distinct);
    }
    let root_keys = role_keys.get(&TufRole::Root).cloned().unwrap_or_default();
    let mut pipeline_keys: BTreeSet<&str> = BTreeSet::new();
    for role_name in [TufRole::Targets, TufRole::Binaries] {
        pipeline_keys.extend(role_keys.get(&role_name).into_iter().flatten());
    }
    if !root_keys.is_disjoint(&pipeline_keys) {
        return Err(UpdateError::UnauthorizedRoot(
            "project root keys must stay separate from targets and binaries keys".into(),
        ));
    }
    let mut online_keys: BTreeSet<&str> = BTreeSet::new();
    for role_name in ONLINE_ROLES {
        for kid in role_keys.get(&role_name).into_iter().flatten() {
            if root_keys.contains(kid) || pipeline_keys.contains(kid) {
                return Err(UpdateError::UnauthorizedRoot(format!(
                    "online {role_name:?} role reuses root, targets or binaries key `{kid}`"
                )));
            }
            if !online_keys.insert(kid) {
                return Err(UpdateError::UnauthorizedRoot(format!(
                    "online {role_name:?} role reuses another online role's key `{kid}`"
                )));
            }
        }
    }
    Ok(())
}

fn single_contribution<'a>(
    contributions: &'a [CeremonyContribution],
    role: &str,
) -> Result<&'a CeremonyContribution, UpdateError> {
    let mut matches = contributions.iter().filter(|c| c.role.trim() == role);
    match (matches.next(), matches.next()) {
        (Some(only), None) => Ok(only),
        _ => Err(UpdateError::UnauthorizedRoot(format!(
            "project ceremony needs exactly one `{role}` contribution"
        ))),
    }
}
