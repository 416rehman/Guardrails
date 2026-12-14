// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Every RPC method, REST operation and federation route names a permission from the catalogue
//! (`contracts/access/permissions.toml`) of the realm that serves it, and an operation that can
//! change state names a `read` permission only by an explicit `read_side_effect` entry of the
//! catalogue (`GRDR-LINT-0010`). Agent sessions are refused only non-`read` permissions, so a
//! mutating operation tagged `read` would slip past that refusal.

use std::collections::BTreeMap;
use std::path::Path;

use grdr_proto::descriptor::{DescriptorSet, read_string_option, read_varint_option};
use grdr_schema::access::{Catalogue, PermissionKind, Realm, catalogue};
use serde::Deserialize;

use crate::io_safe::read_bounded_regular_file;
use crate::{LintDomain, LintError, LintFinding, LintSeverity, MAX_LINT_FILE_BYTES};

const CODE: &str = "GRDR-LINT-0010";
const REST_MANIFEST: &str = "programs/grdr-server/src/rest/endpoints.json";
/// The authenticated federation routes (AuthZEN, SCIM, SSF, OAuth administration, enrolment),
/// served outside `/v1` to console callers.
const FEDERATION_ROUTES: &str = "programs/grdr-server/src/federation/routes.json";
const OPERATOR_PROTO_DIR: &str = "operator/";
/// The control-plane API the server authorises; the daemon, fleet and embedding services
/// authenticate their callers by other means.
const CONTROL_PLANE_PROTO_DIRS: &[&str] = &["api/", OPERATOR_PROTO_DIR];
/// `google.protobuf.MethodOptions.idempotency_level` and its `NO_SIDE_EFFECTS` value.
const IDEMPOTENCY_LEVEL_TAG: i32 = 34;
const NO_SIDE_EFFECTS: u64 = 1;

#[derive(Deserialize)]
struct RestManifest {
    endpoints: Vec<RestEndpoint>,
}

#[derive(Deserialize)]
struct RestEndpoint {
    operation_id: String,
    method: String,
    #[serde(default)]
    planes: Option<Vec<String>>,
    #[serde(default)]
    permission: Option<RestPermission>,
}

/// One permission id, any of several ids, or one per plane for an operation served on several planes.
#[derive(Deserialize)]
#[serde(untagged)]
enum RestPermission {
    One(String),
    Any(Vec<String>),
    PerPlane(BTreeMap<String, String>),
}

impl RestEndpoint {
    fn permissions_for(&self, plane: &str) -> Vec<&str> {
        match self.permission.as_ref() {
            Some(RestPermission::One(id)) => vec![id.as_str()],
            Some(RestPermission::Any(ids)) => ids.iter().map(String::as_str).collect(),
            Some(RestPermission::PerPlane(ids)) => {
                ids.get(plane).map(String::as_str).into_iter().collect()
            }
            None => Vec::new(),
        }
    }
}

#[derive(Deserialize)]
struct FederationRoutes {
    routes: Vec<FederationRoute>,
}

#[derive(Deserialize)]
struct FederationRoute {
    method: String,
    path: String,
    permission: Option<String>,
    /// A POST that changes nothing, such as a Connect-style list or validation.
    #[serde(default)]
    read_only: bool,
}

fn finding(target: String, message: String) -> LintFinding {
    LintFinding {
        code: CODE.into(),
        domain: LintDomain::Proto,
        severity: LintSeverity::Error,
        target,
        message,
    }
}

/// Why a `read` permission cannot guard `operation`, which can change state, if it cannot.
fn side_effect_refusal(
    catalogue: &Catalogue,
    operation: &str,
    permission: Option<&str>,
) -> Option<String> {
    let id = permission?;
    let entry = catalogue.permission(id)?;
    (entry.kind == PermissionKind::Read && !catalogue.allows_read_side_effect(operation)).then(|| {
        format!(
            "can change state but names `{id}`, a read permission; name a propose or write permission, or add a `read_side_effect` entry to the catalogue"
        )
    })
}

/// Why `permission` cannot guard an operation served to `realms`, if it cannot.
fn refusal(catalogue: &Catalogue, permission: Option<&str>, realms: &[Realm]) -> Option<String> {
    let Some(id) = permission.filter(|id| !id.is_empty()) else {
        return Some("names no permission".into());
    };
    match catalogue.permission(id) {
        None => Some(format!(
            "names `{id}`, which is not in the permission catalogue"
        )),
        Some(p) if !realms.contains(&p.realm) => Some(format!(
            "names `{id}`, a {} permission, on a surface served to another realm",
            p.realm.as_str()
        )),
        Some(_) => None,
    }
}

fn catalogue_or_finding(
    target: &str,
    findings: &mut Vec<LintFinding>,
) -> Option<&'static Catalogue> {
    match catalogue() {
        Ok(c) => Some(c),
        Err(e) => {
            findings.push(finding(target.into(), e.to_string()));
            None
        }
    }
}

/// Checks the `permission` method option of every control-plane service in the descriptor set.
pub(crate) fn check_method_permissions(
    set: &DescriptorSet,
    ns_path_prefix: &str,
    permission_tag: i32,
    findings: &mut Vec<LintFinding>,
) {
    let Some(catalogue) = catalogue_or_finding("contracts/access", findings) else {
        return;
    };
    for (file, local) in set.files.iter().filter_map(|f| {
        let local = f.name.strip_prefix(ns_path_prefix)?;
        CONTROL_PLANE_PROTO_DIRS
            .iter()
            .any(|dir| local.starts_with(dir))
            .then_some((f, local))
    }) {
        let realms: &[Realm] = if local.starts_with(OPERATOR_PROTO_DIR) {
            &[Realm::Operator]
        } else {
            &[Realm::Console, Realm::Device]
        };
        for service in &file.services {
            for method in &service.methods {
                let target = format!("{}.{}/{}", file.package, service.name, method.name);
                let permission = if permission_tag > 0 {
                    read_string_option(&method.raw_options, permission_tag)
                        .ok()
                        .flatten()
                } else {
                    None
                };
                let read_only = read_varint_option(&method.raw_options, IDEMPOTENCY_LEVEL_TAG)
                    .ok()
                    .flatten()
                    == Some(NO_SIDE_EFFECTS);
                let why = refusal(catalogue, permission.as_deref(), realms).or_else(|| {
                    (!read_only)
                        .then(|| side_effect_refusal(catalogue, &target, permission.as_deref()))
                        .flatten()
                });
                if let Some(why) = why {
                    findings.push(finding(target, why));
                }
            }
        }
    }
}

/// Reads the JSON declaration at `rel`, or `None` in a tree that does not ship the server.
fn read_declaration<T: serde::de::DeserializeOwned>(
    canon_root: &Path,
    rel: &str,
) -> Result<Option<T>, LintError> {
    if !canon_root.join(rel).is_file() {
        return Ok(None);
    }
    let raw = read_bounded_regular_file(canon_root, &canon_root.join(rel), MAX_LINT_FILE_BYTES)?;
    serde_json::from_str(&raw)
        .map(Some)
        .map_err(|e| LintError::ProtoViolation {
            file: rel.into(),
            detail: e.to_string(),
        })
}

/// Checks the `permission` of every non-public operation in the REST endpoint manifest and of
/// every authenticated federation route, in a tree that ships the server.
pub(crate) fn check_rest_permissions(
    canon_root: &Path,
    findings: &mut Vec<LintFinding>,
) -> Result<(), LintError> {
    if let Some(routes) = read_declaration::<FederationRoutes>(canon_root, FEDERATION_ROUTES)? {
        check_federation_routes(&routes, findings);
    }
    let Some(manifest) = read_declaration::<RestManifest>(canon_root, REST_MANIFEST)? else {
        return Ok(());
    };
    let Some(catalogue) = catalogue_or_finding(REST_MANIFEST, findings) else {
        return Ok(());
    };
    for endpoint in &manifest.endpoints {
        let target = format!("{REST_MANIFEST}#{}", endpoint.operation_id);
        let planes = endpoint
            .planes
            .clone()
            .unwrap_or_else(|| vec!["console".into()]);
        for plane in &planes {
            if let Some(why) = rest_refusal(catalogue, endpoint, plane) {
                findings.push(finding(target.clone(), why));
            }
        }
    }
    Ok(())
}

fn check_federation_routes(routes: &FederationRoutes, findings: &mut Vec<LintFinding>) {
    let Some(catalogue) = catalogue_or_finding(FEDERATION_ROUTES, findings) else {
        return;
    };
    for route in &routes.routes {
        if let Some(why) = federation_refusal(catalogue, route) {
            let target = format!("{FEDERATION_ROUTES}#{} {}", route.method, route.path);
            findings.push(finding(target, why));
        }
    }
}

/// Why `route`, served to console callers, cannot be guarded by the permission it names.
fn federation_refusal(catalogue: &Catalogue, route: &FederationRoute) -> Option<String> {
    let permission = route.permission.as_deref();
    let read_only =
        route.read_only || matches!(route.method.to_ascii_lowercase().as_str(), "get" | "head");
    refusal(catalogue, permission, &[Realm::Console]).or_else(|| {
        (!read_only)
            .then(|| side_effect_refusal(catalogue, &route.path, permission))
            .flatten()
    })
}

/// Why `endpoint` cannot be served on `plane` with the permission it names for it, if it cannot.
fn rest_refusal(catalogue: &Catalogue, endpoint: &RestEndpoint, plane: &str) -> Option<String> {
    let permissions = endpoint.permissions_for(plane);
    let realm = match plane {
        "public" => {
            return endpoint
                .permission
                .is_some()
                .then(|| "a public operation needs no permission".into());
        }
        "console" => Realm::Console,
        "operator" => Realm::Operator,
        "device" => Realm::Device,
        other => return Some(format!("unknown plane `{other}`")),
    };
    if permissions.is_empty() {
        return Some("names no permission".into());
    }
    let read_only = matches!(
        endpoint.method.to_ascii_lowercase().as_str(),
        "get" | "head"
    );
    permissions.into_iter().find_map(|id| {
        refusal(catalogue, Some(id), &[realm]).or_else(|| {
            (!read_only)
                .then(|| side_effect_refusal(catalogue, &endpoint.operation_id, Some(id)))
                .flatten()
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_missing_and_foreign_permissions_are_refused() {
        let catalogue = catalogue().unwrap();
        let console = [Realm::Console, Realm::Device];
        assert!(refusal(catalogue, Some("audit.read"), &console).is_none());
        assert!(refusal(catalogue, Some("audit:read"), &console).is_some());
        assert!(refusal(catalogue, None, &console).is_some());
        assert!(refusal(catalogue, Some(""), &console).is_some());
        assert!(refusal(catalogue, Some("setting.write"), &console).is_some());
        assert!(refusal(catalogue, Some("setting.write"), &[Realm::Operator]).is_none());
    }

    #[test]
    fn a_shared_rest_operation_names_a_permission_of_each_plane() {
        let catalogue = catalogue().unwrap();
        let endpoint = |permission: &str| -> RestEndpoint {
            serde_json::from_str(&format!(
                r#"{{"operation_id":"issue_step_up_challenge","method":"post","planes":["console","operator"],"permission":{permission}}}"#
            ))
            .unwrap()
        };
        let shared =
            endpoint(r#"{"console":"step_up.request","operator":"operator_step_up.request"}"#);
        assert!(rest_refusal(catalogue, &shared, "console").is_none());
        assert!(rest_refusal(catalogue, &shared, "operator").is_none());
        let one = endpoint(r#""step_up.request""#);
        assert!(rest_refusal(catalogue, &one, "console").is_none());
        assert!(rest_refusal(catalogue, &one, "operator").is_some());
        let any: RestEndpoint = serde_json::from_str(
            r#"{"operation_id":"cancel_policy_change","method":"post","planes":["console"],"permission":["policy.change.propose","policy.draft.write","policy.change.approve"]}"#,
        )
        .unwrap();
        assert!(rest_refusal(catalogue, &any, "console").is_none());
        let bad_any: RestEndpoint = serde_json::from_str(
            r#"{"operation_id":"cancel_policy_change","method":"post","planes":["console"],"permission":["policy.change.propose","audit.read"]}"#,
        )
        .unwrap();
        assert!(rest_refusal(catalogue, &bad_any, "console").is_some());
    }

    #[test]
    fn a_state_changing_operation_names_a_read_permission_only_by_an_explicit_entry() {
        let catalogue = catalogue().unwrap();
        assert!(side_effect_refusal(catalogue, "x.Svc/Delete", Some("audit.read")).is_some());
        assert!(side_effect_refusal(catalogue, "x.Svc/Delete", Some("finding.update")).is_none());
        assert!(
            side_effect_refusal(
                catalogue,
                "grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket",
                Some("overview.read")
            )
            .is_none()
        );
    }

    #[test]
    fn a_federation_route_names_a_console_permission_fit_for_its_method() {
        let catalogue = catalogue().unwrap();
        let route = |method: &str, permission: Option<&str>, read_only: bool| FederationRoute {
            method: method.into(),
            path: "/scim/v2/Users".into(),
            permission: permission.map(Into::into),
            read_only,
        };
        assert!(federation_refusal(catalogue, &route("get", Some("idp.read"), false)).is_none());
        assert!(federation_refusal(catalogue, &route("post", Some("idp.manage"), false)).is_none());
        assert!(federation_refusal(catalogue, &route("post", Some("idp.read"), true)).is_none());
        assert!(federation_refusal(catalogue, &route("post", Some("idp.read"), false)).is_some());
        assert!(federation_refusal(catalogue, &route("get", None, false)).is_some());
        assert!(federation_refusal(catalogue, &route("get", Some("idp:read"), false)).is_some());
        assert!(
            federation_refusal(catalogue, &route("get", Some("setting.write"), false)).is_some()
        );
    }
}
