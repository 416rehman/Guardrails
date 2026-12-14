// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;
#[cfg(feature = "cedar")]
use crate::access_cedar::{realm_policy_set, realm_schema};
#[cfg(feature = "cedar")]
use crate::cedar::CedarPlane;

const ONE_PERMISSION: &str = r#"
schema = "grdr.access.permissions.v1alpha1"
[[permission]]
id = "audit.read"
realm = "console"
resource = "AuditLog"
kind = "read"
widens = false
summary = "Read the audit log"
"#;

fn roles(body: &str) -> String {
    format!("schema = \"grdr.access.roles.v1alpha1\"\n{body}")
}

#[cfg(feature = "cedar")]
#[test]
fn the_embedded_catalogue_parses_and_every_realm_compiles_to_cedar() {
    let catalogue = catalogue().unwrap();
    assert!(catalogue.permission("policy.change.approve").is_some());
    assert!(catalogue.role("auditor").is_some());
    for plane in [CedarPlane::Console, CedarPlane::Operator] {
        realm_schema(plane).unwrap();
        realm_policy_set(plane).unwrap();
    }
}

#[test]
fn the_operator_realm_can_name_no_organisation_resource() {
    #[cfg(feature = "cedar")]
    {
        let schema = realm_schema(CedarPlane::Operator).unwrap();
        let types: Vec<String> = schema.entity_types().map(ToString::to_string).collect();
        for tenant_content in [
            "Session",
            "Finding",
            "Reidentification",
            "PolicyChange",
            "AuditLog",
        ] {
            assert!(
                !types
                    .iter()
                    .any(|t| t.ends_with(&format!("::{tenant_content}"))),
                "the Operator schema declares `{tenant_content}`"
            );
        }
    }
    let catalogue = catalogue().unwrap();
    for p in catalogue.realm_permissions(Realm::Operator) {
        assert!(
            !matches!(
                p.resource.as_str(),
                "Organisation"
                    | "Session"
                    | "Finding"
                    | "Reidentification"
                    | "PolicyChange"
                    | "AuditLog"
            ),
            "Operator catalogue permission `{}` names organisation resource `{}`",
            p.id,
            p.resource
        );
        assert!(!p.id.starts_with("session.") && !p.id.starts_with("reidentify."));
    }
}

#[test]
fn no_built_in_role_holds_both_policy_write_and_response_execution() {
    let catalogue = catalogue().unwrap();
    for role in catalogue.roles() {
        let holds = |id: &str| role.permissions.iter().any(|p| p == id);
        assert!(
            !(holds("policy.draft.write")
                && (holds("response.execute") || holds("response.execute.wide"))),
            "{} holds both",
            role.id
        );
    }
}

#[test]
fn a_role_naming_an_unknown_or_foreign_permission_is_refused() {
    let unknown = roles(
        r#"[[role]]
id = "reader"
realm = "console"
name = "Reader"
summary = "Reads"
permissions = ["audit.export"]"#,
    );
    assert!(parse_catalogue(ONE_PERMISSION, &unknown).is_err());

    let foreign = roles(
        r#"[[role]]
id = "reader"
realm = "operator"
name = "Reader"
summary = "Reads"
permissions = ["audit.read"]"#,
    );
    assert!(parse_catalogue(ONE_PERMISSION, &foreign).is_err());

    let fine = roles(
        r#"[[role]]
id = "reader"
realm = "console"
name = "Reader"
summary = "Reads"
permissions = ["audit.read"]"#,
    );
    assert!(parse_catalogue(ONE_PERMISSION, &fine).is_ok());
}

#[test]
fn repeated_or_malformed_ids_are_refused() {
    let repeated = format!(
        "{ONE_PERMISSION}\n[[permission]]\nid = \"audit.read\"\nrealm = \"console\"\nresource = \"AuditLog\"\nkind = \"read\"\nwidens = false\nsummary = \"Again\"\n"
    );
    assert!(parse_catalogue(&repeated, &roles("role = []")).is_err());
    let malformed = ONE_PERMISSION.replace("audit.read", "Audit:Read");
    assert!(parse_catalogue(&malformed, &roles("role = []")).is_err());
    assert!(is_permission_id("legal_hold.manage"));
    assert!(!is_permission_id("policy..read"));
    assert!(is_role_id("policy-author"));
    assert!(!is_role_id("Policy_Author"));
    assert!(!is_role_id("-author"));
}

#[cfg(feature = "cedar")]
#[test]
fn every_base_forbid_tells_the_caller_why_and_what_to_do() {
    let policies = realm_policy_set(CedarPlane::Console).unwrap();
    let forbids: Vec<_> = policies
        .policies()
        .filter(|p| p.effect() == cedar_policy::Effect::Forbid)
        .collect();
    assert!(!forbids.is_empty());
    for policy in forbids {
        for key in ["reason", "message", "fix"] {
            assert!(
                policy.annotation(key).is_some_and(|v| !v.trim().is_empty()),
                "forbid {} lacks @{key}",
                policy.id()
            );
        }
    }
}
