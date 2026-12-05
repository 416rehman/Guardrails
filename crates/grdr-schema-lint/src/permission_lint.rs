// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Every RPC method and REST operation names a permission from the catalogue
//! (`contracts/access/permissions.toml`) of the realm that serves it (`GRDR-LINT-0010`).

use std::path::Path;

use grdr_proto::descriptor::{DescriptorSet, read_string_option};
use grdr_schema::access::{Catalogue, Realm, catalogue};
use serde::Deserialize;

use crate::io_safe::read_bounded_regular_file;
use crate::{LintDomain, LintError, LintFinding, LintSeverity, MAX_LINT_FILE_BYTES};

const CODE: &str = "GRDR-LINT-0010";
const REST_MANIFEST: &str = "programs/grdr-server/src/rest/endpoints.json";
const OPERATOR_PROTO_DIR: &str = "operator/";
/// The control-plane API the server authorises; the daemon, fleet and embedding services
/// authenticate their callers by other means.
const CONTROL_PLANE_PROTO_DIRS: &[&str] = &["api/", OPERATOR_PROTO_DIR];

#[derive(Deserialize)]
struct RestManifest {
    endpoints: Vec<RestEndpoint>,
}

#[derive(Deserialize)]
struct RestEndpoint {
    operation_id: String,
    #[serde(default)]
    plane: Option<String>,
    #[serde(default)]
    permission: Option<String>,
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
                if let Some(why) = refusal(catalogue, permission.as_deref(), realms) {
                    findings.push(finding(target, why));
                }
            }
        }
    }
}

/// Checks the `permission` of every non-public operation in the REST endpoint manifest, in a
/// tree that ships the server.
pub(crate) fn check_rest_permissions(
    canon_root: &Path,
    findings: &mut Vec<LintFinding>,
) -> Result<(), LintError> {
    if !canon_root.join(REST_MANIFEST).is_file() {
        return Ok(());
    }
    let raw = read_bounded_regular_file(
        canon_root,
        &canon_root.join(REST_MANIFEST),
        MAX_LINT_FILE_BYTES,
    )?;
    let manifest: RestManifest =
        serde_json::from_str(&raw).map_err(|e| LintError::ProtoViolation {
            file: REST_MANIFEST.into(),
            detail: e.to_string(),
        })?;
    let Some(catalogue) = catalogue_or_finding(REST_MANIFEST, findings) else {
        return Ok(());
    };
    for endpoint in &manifest.endpoints {
        let target = format!("{REST_MANIFEST}#{}", endpoint.operation_id);
        let realm = match endpoint.plane.as_deref() {
            Some("public") => {
                if endpoint.permission.is_some() {
                    findings.push(finding(
                        target,
                        "a public operation needs no permission".into(),
                    ));
                }
                continue;
            }
            None | Some("console") => Realm::Console,
            Some("operator") => Realm::Operator,
            Some("device") => Realm::Device,
            Some(other) => {
                findings.push(finding(target, format!("unknown plane `{other}`")));
                continue;
            }
        };
        if let Some(why) = refusal(catalogue, endpoint.permission.as_deref(), &[realm]) {
            findings.push(finding(target, why));
        }
    }
    Ok(())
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
}
