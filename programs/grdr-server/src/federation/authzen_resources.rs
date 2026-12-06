// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The resource an AuthZEN evaluation names, looked up in the caller's organisation. A decision
//! is made only about a resource that exists there, and with the facts the base policies need:
//! the author of a policy change and the requester of an Exception or re-identification, as
//! stored, never as the gateway asserts them.

use grdr_schema::access::catalogue;

use crate::access::Target;
use crate::auth::DEFAULT_TENANT;
use crate::routes::gitops::store::{NS_CHANGES, tenant_key};
use crate::routes::gitops::types::PolicyChangeRecord;
use crate::store::AppState;

/// Who a stored resource belongs to, for the self-approval forbids.
pub(crate) enum Owner {
    None,
    Author(String),
    Requester(String),
}

/// A resource that exists in the organisation.
pub(crate) struct Resolved<'a> {
    id: &'a str,
    owner: Owner,
}

impl<'a> Resolved<'a> {
    pub(crate) fn target(&self) -> Target<'_> {
        match &self.owner {
            Owner::None => Target::Named { id: self.id },
            Owner::Author(author) => Target::PolicyChange {
                id: self.id,
                author,
            },
            Owner::Requester(requester) => Target::Requested {
                id: self.id,
                requester,
            },
        }
    }
}

/// The resource `resource_type`/`id` of `tenant`, or `None` when it does not exist there or is of
/// a type an evaluation cannot name.
pub(crate) async fn resolve<'a>(
    app: &AppState,
    tenant: &str,
    resource_type: &str,
    id: &'a str,
) -> Option<Resolved<'a>> {
    let owner = match resource_type {
        "Organisation" | "AuditLog" | "PrivacySettings" | "Compliance" => {
            (id == tenant).then_some(Owner::None)?
        }
        "PolicyChange" => app
            .kv
            .get::<PolicyChangeRecord>(NS_CHANGES, &tenant_key(tenant, id))
            .ok()
            .flatten()
            .map(|rec| Owner::Author(rec.value.proposer_id))?,
        "Role" => {
            let built_in = catalogue().is_ok_and(|c| c.role(id).is_some());
            let custom = matches!(
                crate::access::custom_roles::get(&app.kv, tenant, id),
                Ok(Some(_))
            );
            (built_in || custom).then_some(Owner::None)?
        }
        "Account" | "ServiceAccount" => app.role_bindings.get(tenant, id).map(|_| Owner::None)?,
        _ => stored(app, tenant, resource_type, id).await?,
    };
    Some(Resolved { id, owner })
}

/// Records kept in the store. Re-identification requests name their organisation; every other
/// record belongs to the organisation the store holds, so it exists for no other.
async fn stored(app: &AppState, tenant: &str, resource_type: &str, id: &str) -> Option<Owner> {
    let data = app.inner.read().await;
    if resource_type == "Reidentification" {
        return data
            .surfaces
            .compliance
            .as_ref()?
            .reid_requests
            .iter()
            .find(|r| r.request_id == id && r.organisation == tenant)
            .map(|r| Owner::Requester(r.requester.clone()));
    }
    if tenant != DEFAULT_TENANT {
        return None;
    }
    let found = match resource_type {
        "Device" => data.devices.iter().any(|d| d.id == id),
        "Finding" => data.findings.iter().any(|f| f.id == id),
        "Integration" => data.integrations.iter().any(|i| i.id == id),
        "PolicyPack" => data.packs.iter().any(|p| p.id == id),
        "PolicyRule" => data
            .packs
            .iter()
            .any(|p| p.rules.iter().any(|r| r.id == id)),
        "Approval" => {
            return data
                .approvals
                .iter()
                .find(|a| a.id == id)
                .map(|a| Owner::Requester(a.session_id.clone()));
        }
        _ => false,
    };
    found.then_some(Owner::None)
}

#[cfg(test)]
#[path = "authzen_tests.rs"]
mod tests;
