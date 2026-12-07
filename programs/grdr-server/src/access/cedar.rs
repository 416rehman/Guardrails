// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! One Cedar decision: the caller as a principal that is a member of its roles, each role a
//! member of the permissions it grants, evaluated against the realm's base policy set.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use cedar_policy::{
    ActionConstraint, Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request,
    Schema,
};
use grdr_schema::access::{Catalogue, Permission, Realm};
use grdr_schema::cedar::CedarPlane;
use serde_json::{Map, Value, json};

use super::{Denial, GrantedRole, Target};
use crate::auth::{AuthContext, CONSOLE_ADMIN_ID, PrincipalKind};

const DEPLOYMENT_ID: &str = "deployment";
/// The Cedar type of each kind of caller. These types carry the `subject` they stand for.
const PRINCIPAL_TYPES: &[(Realm, PrincipalKind, &str)] = &[
    (Realm::Console, PrincipalKind::Person, "Account"),
    (
        Realm::Console,
        PrincipalKind::ServiceAccount,
        "ServiceAccount",
    ),
    (Realm::Console, PrincipalKind::AgentSession, "AgentSession"),
    (Realm::Operator, PrincipalKind::Person, "OperatorUser"),
    (
        Realm::Operator,
        PrincipalKind::ServiceAccount,
        "OperatorServiceAccount",
    ),
];

static CONSOLE: LazyLock<Option<RealmCedar>> =
    LazyLock::new(|| RealmCedar::load(CedarPlane::Console, "Grdr::Console"));
static OPERATOR: LazyLock<Option<RealmCedar>> =
    LazyLock::new(|| RealmCedar::load(CedarPlane::Operator, "Grdr::Operator"));

/// The compiled Cedar of one realm, built once from the catalogue embedded in this build.
struct RealmCedar {
    namespace: &'static str,
    schema: Schema,
    policies: PolicySet,
    /// Actions whose base forbid inspects `author` or `requester` on a record and therefore must
    /// not be decided on `Target::Collection` or `Target::Named`.
    requires_record_actions: BTreeSet<String>,
}

/// The resource of a request: the organisation or deployment itself, or a record inside it.
struct Resource {
    uid: Value,
    /// The entity to add, unless the resource is the root already in the entity list.
    entity: Option<Value>,
}

impl Resource {
    fn of(cedar: &RealmCedar, entry: &Permission, auth: &AuthContext, target: Target<'_>) -> Self {
        let root = cedar.root(entry.realm, auth);
        if entry.resource == cedar.root_type(entry.realm) {
            return Self {
                uid: root,
                entity: None,
            };
        }
        let (id, mut attrs) = match target {
            Target::Collection => (auth.tenant_id.as_str(), json!({})),
            Target::Named { id } => (id, json!({})),
            Target::PolicyChange {
                id,
                author,
                author_sponsor,
            } => (id, owner_attrs("author", author, author_sponsor)),
            Target::Requested {
                id,
                requester,
                requester_sponsor,
            } => (id, owner_attrs("requester", requester, requester_sponsor)),
        };
        if PRINCIPAL_TYPES
            .iter()
            .any(|(_, _, name)| *name == entry.resource)
        {
            attrs = json!({ "subject": id });
        }
        let uid = cedar.uid(&entry.resource, id);
        Self {
            entity: Some(json!({ "uid": uid, "attrs": attrs, "parents": [root] })),
            uid,
        }
    }
}

impl RealmCedar {
    fn load(plane: CedarPlane, namespace: &'static str) -> Option<Self> {
        let schema = grdr_schema::cedar::parse_schema(plane).ok()?;
        let policies = grdr_schema::access_cedar::realm_policy_set(plane).ok()?;
        let mut requires_record_actions = BTreeSet::new();
        for policy in policies.policies() {
            if policy.annotation("requires_record") == Some("true") {
                match policy.action_constraint() {
                    ActionConstraint::Eq(uid) => {
                        requires_record_actions.insert(uid.id().unescaped().to_owned());
                    }
                    ActionConstraint::In(uids) => {
                        for uid in uids {
                            requires_record_actions.insert(uid.id().unescaped().to_owned());
                        }
                    }
                    ActionConstraint::Any => {}
                }
            }
        }
        Some(Self {
            namespace,
            schema,
            policies,
            requires_record_actions,
        })
    }

    fn of(realm: Realm) -> Option<&'static Self> {
        match realm {
            Realm::Console => CONSOLE.as_ref(),
            Realm::Operator => OPERATOR.as_ref(),
            Realm::Device => None,
        }
    }

    fn uid(&self, kind: &str, id: &str) -> Value {
        json!({ "type": format!("{}::{kind}", self.namespace), "id": id })
    }

    /// The entity every resource of the realm sits in: the organisation or the deployment.
    fn root(&self, realm: Realm, auth: &AuthContext) -> Value {
        match realm {
            Realm::Console => self.uid("Organisation", &auth.tenant_id),
            Realm::Operator | Realm::Device => self.uid("Deployment", DEPLOYMENT_ID),
        }
    }

    fn root_type(&self, realm: Realm) -> &'static str {
        match realm {
            Realm::Console => "Organisation",
            Realm::Operator | Realm::Device => "Deployment",
        }
    }

    fn principal_type(&self, realm: Realm, kind: PrincipalKind) -> Option<&'static str> {
        PRINCIPAL_TYPES
            .iter()
            .find(|(r, k, _)| *r == realm && *k == kind)
            .map(|(_, _, name)| *name)
    }
}

/// Loads both realms, so a broken catalogue stops the server at start rather than refusing
/// every request later.
pub(crate) fn preflight() -> Result<(), String> {
    for (realm, name) in [(Realm::Console, "Console"), (Realm::Operator, "Operator")] {
        if RealmCedar::of(realm).is_none() {
            return Err(format!(
                "GRDR-AUTH-0500: the {name} access policy did not load from the permission catalogue"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn requires_record(realm: Realm, permission: &str) -> bool {
    RealmCedar::of(realm).is_some_and(|c| c.requires_record_actions.contains(permission))
}

pub(super) fn evaluate(
    catalogue: &Catalogue,
    entry: &Permission,
    auth: &AuthContext,
    granted: &[GrantedRole],
    target: Target<'_>,
    proof_age_s: i64,
) -> Result<(), Denial> {
    let cedar = RealmCedar::of(entry.realm).ok_or(Denial::Unavailable)?;
    if cedar.requires_record_actions.contains(&entry.id)
        && matches!(target, Target::Collection | Target::Named { .. })
    {
        return Err(Denial::Forbidden {
            reason: "RECORD_OWNER_REQUIRED".into(),
            message: format!(
                "`{}` acts on one record whose owner must be checked; collection targets are refused.",
                entry.id
            ),
            fix:
                "Decide this permission on the specific record target with its author or requester."
                    .into(),
        });
    }
    evaluate_with(cedar, catalogue, entry, auth, granted, target, proof_age_s)
}

/// Edge route-middleware precheck before a handler loads a record and decides with `require_on`.
pub(super) fn evaluate_route_capability(
    catalogue: &Catalogue,
    entry: &Permission,
    auth: &AuthContext,
    granted: &[GrantedRole],
    proof_age_s: i64,
) -> Result<(), Denial> {
    let cedar = RealmCedar::of(entry.realm).ok_or(Denial::Unavailable)?;
    evaluate_with(
        cedar,
        catalogue,
        entry,
        auth,
        granted,
        Target::Collection,
        proof_age_s,
    )
}

fn evaluate_with(
    cedar: &RealmCedar,
    catalogue: &Catalogue,
    entry: &Permission,
    auth: &AuthContext,
    granted: &[GrantedRole],
    target: Target<'_>,
    proof_age_s: i64,
) -> Result<(), Denial> {
    let principal_type = cedar
        .principal_type(entry.realm, auth.kind)
        .ok_or(Denial::Missing)?;
    let principal = cedar.uid(principal_type, &auth.principal_id);
    let resource = Resource::of(cedar, entry, auth, target);
    let entities = entities(
        cedar,
        catalogue,
        entry.realm,
        auth,
        &principal,
        granted,
        &resource,
    );
    let entities = Entities::from_json_value(entities, Some(&cedar.schema))
        .map_err(|_| Denial::Unavailable)?;
    let action: EntityUid = format!("{}::Action::\"{}\"", cedar.namespace, entry.id)
        .parse()
        .map_err(|_| Denial::Unavailable)?;
    let context = Context::from_json_value(
        json!({ "person_proof_age_s": proof_age_s }),
        Some((&cedar.schema, &action)),
    )
    .map_err(|_| Denial::Unavailable)?;
    let request = Request::new(
        EntityUid::from_json(principal).map_err(|_| Denial::Unavailable)?,
        action,
        EntityUid::from_json(resource.uid).map_err(|_| Denial::Unavailable)?,
        context,
        Some(&cedar.schema),
    )
    .map_err(|_| Denial::Missing)?;
    let response = Authorizer::new().is_authorized(&request, &cedar.policies, &entities);
    if response.decision() == Decision::Allow {
        return Ok(());
    }
    Err(response
        .diagnostics()
        .reason()
        .filter_map(|id| cedar.policies.policy(id))
        .find_map(|policy| {
            Some(Denial::Forbidden {
                reason: policy.annotation("reason")?.to_owned(),
                message: policy.annotation("message")?.to_owned(),
                fix: policy.annotation("fix")?.to_owned(),
            })
        })
        .unwrap_or(Denial::Missing))
}

/// `{owner: id}`, plus `{owner_sponsor: person}` when an agent session stands for that person.
fn owner_attrs(owner: &str, id: &str, sponsor: Option<&str>) -> Value {
    let mut attrs = Map::new();
    attrs.insert(owner.into(), Value::String(id.to_owned()));
    if let Some(sponsor) = sponsor {
        attrs.insert(
            format!("{owner}_sponsor"),
            Value::String(sponsor.to_owned()),
        );
    }
    Value::Object(attrs)
}

fn entities(
    cedar: &RealmCedar,
    catalogue: &Catalogue,
    realm: Realm,
    auth: &AuthContext,
    principal: &Value,
    granted: &[GrantedRole],
    resource: &Resource,
) -> Value {
    let realm_permission = |id: &str| catalogue.permission(id).is_some_and(|p| p.realm == realm);
    let mut permissions = BTreeSet::new();
    let mut out = Vec::new();
    for role in granted {
        let parents: Vec<Value> = role
            .permissions
            .iter()
            .filter(|p| realm_permission(p))
            .map(|p| {
                permissions.insert(p.clone());
                cedar.uid("Permission", p)
            })
            .collect();
        out.push(json!({ "uid": cedar.uid("Role", &role.id), "attrs": {}, "parents": parents }));
    }
    let mut principal_parents: Vec<Value> = granted
        .iter()
        .map(|role| cedar.uid("Role", &role.id))
        .collect();
    let root = cedar.root(realm, auth);
    if realm == Realm::Console {
        principal_parents.push(root.clone());
    }
    out.push(json!({ "uid": root, "attrs": {}, "parents": [] }));
    for p in permissions {
        out.push(json!({ "uid": cedar.uid("Permission", &p), "attrs": {}, "parents": [] }));
    }
    let mut principal_attrs = Map::new();
    principal_attrs.insert("subject".into(), Value::String(auth.principal_id.clone()));
    if realm == Realm::Console
        && auth.kind == PrincipalKind::ServiceAccount
        && auth.principal_id == CONSOLE_ADMIN_ID
    {
        principal_attrs.insert("deployment_credential".into(), Value::Bool(true));
    }
    out.push(json!({ "uid": principal, "attrs": principal_attrs, "parents": principal_parents }));
    if let Some(entity) = &resource.entity {
        add_or_merge(&mut out, entity);
    }
    Value::Array(out)
}

/// Adds the resource entity, or folds it into the role or principal entity of the same uid (a
/// question about one's own account, or a role one holds): Cedar refuses an entity list that names
/// one uid twice.
fn add_or_merge(out: &mut Vec<Value>, entity: &Value) {
    let Some(existing) = out.iter_mut().find(|e| e.get("uid") == entity.get("uid")) else {
        out.push(entity.clone());
        return;
    };
    if let (Some(Value::Object(into)), Some(Value::Object(from))) =
        (existing.get_mut("attrs"), entity.get("attrs"))
    {
        for (key, value) in from {
            into.entry(key.clone()).or_insert_with(|| value.clone());
        }
    }
    if let (Some(Value::Array(into)), Some(Value::Array(from))) =
        (existing.get_mut("parents"), entity.get("parents"))
    {
        for parent in from {
            if !into.contains(parent) {
                into.push(parent.clone());
            }
        }
    }
}
