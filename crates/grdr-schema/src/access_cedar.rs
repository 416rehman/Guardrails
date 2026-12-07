// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cedar for the Console and Operator realms, derived from the permission catalogue: one action
//! per permission (grouped by kind) and one permit per permission for the roles that grant it.

use std::fmt::Write as _;

use cedar_policy::{PolicySet, Schema, SchemaFragment};

use crate::access::{Catalogue, PermissionKind, Realm, catalogue};
use crate::cedar::{CedarPlane, CedarSchemaError, validate_policy_set};

const KINDS: [PermissionKind; 3] = [
    PermissionKind::Read,
    PermissionKind::Propose,
    PermissionKind::Write,
];

/// How one realm is expressed in Cedar.
struct RealmCedar {
    realm: Realm,
    namespace: &'static str,
    principals: &'static str,
    context: &'static str,
    entities: &'static str,
    base_policy: &'static str,
}

impl RealmCedar {
    fn of(plane: CedarPlane) -> Option<Self> {
        match plane {
            CedarPlane::Runtime => None,
            CedarPlane::Console => Some(Self {
                realm: Realm::Console,
                namespace: "Grdr::Console",
                principals: "Account, ServiceAccount, AgentSession",
                context: "ConsoleContext",
                entities: crate::cedar::CONSOLE_V1ALPHA1,
                base_policy: crate::access::CONSOLE_BASE_POLICY,
            }),
            CedarPlane::Operator => Some(Self {
                realm: Realm::Operator,
                namespace: "Grdr::Operator",
                principals: "OperatorUser, OperatorServiceAccount",
                context: "OperatorContext",
                entities: crate::cedar::OPERATOR_V1ALPHA1,
                base_policy: crate::access::OPERATOR_BASE_POLICY,
            }),
        }
    }

    /// The realm's action declarations, as Cedar schema text.
    fn actions_schema(&self, catalogue: &Catalogue) -> String {
        let mut out = format!("namespace {} {{\n", self.namespace);
        for kind in KINDS {
            let _ = writeln!(out, "  action \"{}\";", kind.as_str());
        }
        for p in catalogue.realm_permissions(self.realm) {
            let _ = writeln!(
                out,
                "  action \"{}\" in [\"{}\"] appliesTo {{ principal: [{}], resource: [{}], context: {} }};",
                p.id,
                p.kind.as_str(),
                self.principals,
                p.resource,
                self.context
            );
        }
        out.push_str("}\n");
        out
    }

    /// One permit per permission: a principal may take an action when a role it holds (or, for
    /// an agent session, its token) grants the permission of the same id.
    fn permit_policies(&self, catalogue: &Catalogue) -> String {
        let mut out = String::new();
        for p in catalogue.realm_permissions(self.realm) {
            let _ = writeln!(
                out,
                "@id(\"permit:{id}\")\npermit (principal in {ns}::Permission::\"{id}\", action == {ns}::Action::\"{id}\", resource);",
                id = p.id,
                ns = self.namespace
            );
        }
        out
    }
}

fn realm_cedar(plane: CedarPlane) -> Result<(RealmCedar, &'static Catalogue), CedarSchemaError> {
    let cedar = RealmCedar::of(plane).ok_or_else(|| CedarSchemaError::SchemaParse {
        plane,
        detail: "the runtime plane has no role catalogue".into(),
    })?;
    let catalogue = catalogue().map_err(|e| CedarSchemaError::SchemaParse {
        plane,
        detail: e.to_string(),
    })?;
    Ok((cedar, catalogue))
}

/// The full schema of the Console or Operator realm: its entity types plus catalogue actions.
pub fn realm_schema(plane: CedarPlane) -> Result<Schema, CedarSchemaError> {
    let (cedar, catalogue) = realm_cedar(plane)?;
    let actions = cedar.actions_schema(catalogue);
    let parse_err = |detail: String| CedarSchemaError::SchemaParse { plane, detail };
    let fragments = [cedar.entities, actions.as_str()]
        .into_iter()
        .map(|text| {
            SchemaFragment::from_cedarschema_str(text)
                .map(|(fragment, _warnings)| fragment)
                .map_err(|e| parse_err(e.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Schema::from_schema_fragments(fragments).map_err(|e| parse_err(e.to_string()))
}

/// The base policy set of the Console or Operator realm (its forbids plus one permit per
/// permission), strictly validated against the realm schema.
pub fn realm_policy_set(plane: CedarPlane) -> Result<PolicySet, CedarSchemaError> {
    let (cedar, catalogue) = realm_cedar(plane)?;
    let source = format!(
        "{}\n{}",
        cedar.base_policy,
        cedar.permit_policies(catalogue)
    );
    validate_policy_set(plane, &source)
}
