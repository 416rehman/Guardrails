// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Principals the operator configures: who may call the API, on which plane, with which scopes.
//! Tokens are stored as SHA-256 digests, never in clear. A principal may also register an
//! Ed25519 public key; the GitOps lock proves each approval with it.

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::validate_public_key_b64;
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_server_config::BootConfig;
use serde::Deserialize;

use crate::auth::{
    AuthPlane, CONSOLE_ADMIN_ID, ConfirmAssertion, DEFAULT_TENANT, DEVICE_ENROLLER_ID,
    OPERATOR_ADMIN_ID, PrincipalIdentity,
};
use crate::bff::{BOOTSTRAP_PRINCIPAL_ID, OPERATOR_TENANT};
use crate::console_launch::LAUNCH_PRINCIPAL_ID;
use crate::rpc::PUBLIC_HEALTH_PRINCIPAL_ID;

const SCHEMA: &str = "grdr.principals.v1alpha1";
const SHA256_HEX_LEN: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalsFile {
    schema: String,
    principals: Vec<PrincipalEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalEntry {
    id: String,
    tenant: String,
    plane: PlaneName,
    scopes: Vec<String>,
    #[serde(default)]
    assurance: AssuranceName,
    token_sha256: String,
    #[serde(default)]
    step_up_public_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PlaneName {
    Console,
    Operator,
}

#[derive(Debug, Clone, Copy, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum AssuranceName {
    #[default]
    None,
    ConfirmedIntent,
}

/// The configured principals, keyed the way the auth layer looks them up.
#[derive(Debug, Clone, Default)]
pub struct LoadedPrincipals {
    pub by_token_sha256: BTreeMap<String, PrincipalIdentity>,
    pub step_up_public_keys: BTreeMap<String, String>,
}

pub fn load_principals(boot: &BootConfig) -> Result<LoadedPrincipals, CodedError> {
    match boot.read_principals_file(&crate::boot_config::verify_boot_file_trust)? {
        Some(raw) => parse_principals(&raw),
        None => Ok(LoadedPrincipals::default()),
    }
}

impl PlaneName {
    fn as_auth_plane(self) -> AuthPlane {
        match self {
            Self::Console => AuthPlane::Console,
            Self::Operator => AuthPlane::Operator,
        }
    }
}

pub(crate) fn is_reserved_principal_id(id: &str) -> bool {
    let id_lower = id.to_ascii_lowercase();
    id_lower.starts_with("agent:")
        || id_lower.starts_with("session:")
        || matches!(
            id_lower.as_str(),
            CONSOLE_ADMIN_ID
                | OPERATOR_ADMIN_ID
                | LAUNCH_PRINCIPAL_ID
                | DEVICE_ENROLLER_ID
                | BOOTSTRAP_PRINCIPAL_ID
                | PUBLIC_HEALTH_PRINCIPAL_ID
        )
}

/// An `operator:` scope some Operator Plane method requires: the method table is the one list,
/// so a new operator role needs no change here.
fn is_operator_method_scope(scope: &str) -> bool {
    scope.starts_with("operator:")
        && grdr_proto::common::all_methods().any(|method| {
            method.service.starts_with("grdr.operator.")
                && (method.scope == scope || method.alt_scope == Some(scope))
        })
}

pub(crate) fn is_valid_plane_scope(plane: AuthPlane, scope: &str) -> bool {
    !scope.is_empty()
        && scope.trim() == scope
        && !scope.chars().any(|c| c.is_control() || c.is_whitespace())
        && match plane {
            AuthPlane::Console => {
                scope != "*"
                    && !scope.ends_with(":*")
                    && !scope.starts_with("provider:")
                    && !scope.starts_with("operator:")
            }
            AuthPlane::Operator => {
                matches!(
                    scope,
                    "operator:*"
                        | "operator:read"
                        | "operator:write"
                        | "operator:backup"
                        | "operator:audit:read"
                        | "operator:step-up"
                ) || is_operator_method_scope(scope)
            }
            AuthPlane::Device => false,
        }
}

pub fn parse_principals(raw: &str) -> Result<LoadedPrincipals, CodedError> {
    let file: PrincipalsFile =
        serde_json::from_str(raw).map_err(|e| invalid(format!("principals file: {e}")))?;
    if file.schema != SCHEMA {
        return Err(invalid(format!(
            "unsupported principals schema `{}`",
            file.schema
        )));
    }
    let mut loaded = LoadedPrincipals::default();
    let mut ids = BTreeSet::new();
    let mut approval_keys = BTreeSet::new();
    for entry in file.principals {
        let digest = entry.token_sha256.to_ascii_lowercase();
        if digest.len() != SHA256_HEX_LEN || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid(format!(
                "principal `{}`: token_sha256 must be 64 hex digits",
                entry.id
            )));
        }
        validate_entry(&entry)?;
        if !ids.insert(entry.id.clone()) {
            return Err(invalid(format!("duplicate principal id `{}`", entry.id)));
        }
        if let Some(key) = &entry.step_up_public_key {
            validate_public_key_b64(key).map_err(|e| {
                invalid(format!("principal `{}`: step_up_public_key: {e}", entry.id))
            })?;
            if !approval_keys.insert(key.clone()) {
                return Err(invalid(format!(
                    "principal `{}` shares its step_up_public_key with another principal; \
                     one key holder must not count as two operators",
                    entry.id
                )));
            }
            loaded
                .step_up_public_keys
                .insert(entry.id.clone(), key.clone());
        }
        let identity = PrincipalIdentity {
            principal_id: entry.id.clone(),
            tenant_id: entry.tenant,
            plane: entry.plane.as_auth_plane(),
            scopes: entry.scopes,
            assurance: match entry.assurance {
                AssuranceName::None => ConfirmAssertion::None,
                AssuranceName::ConfirmedIntent => ConfirmAssertion::ConfirmedIntent,
            },
        };
        if loaded.by_token_sha256.insert(digest, identity).is_some() {
            return Err(invalid(format!(
                "principal `{}` reuses another principal's token",
                entry.id
            )));
        }
    }
    Ok(loaded)
}

fn validate_entry(entry: &PrincipalEntry) -> Result<(), CodedError> {
    let clean = |value: &str| {
        !value.is_empty() && value.trim() == value && !value.chars().any(char::is_control)
    };
    if !clean(&entry.id) || !clean(&entry.tenant) || entry.scopes.is_empty() {
        return Err(invalid(
            "every principal needs a valid id, tenant, and at least one scope".into(),
        ));
    }
    let id_lower = entry.id.to_ascii_lowercase();
    let tenant_lower = entry.tenant.to_ascii_lowercase();
    if is_reserved_principal_id(&entry.id) {
        return Err(invalid(format!(
            "principal `{}` uses a reserved server identity",
            entry.id
        )));
    }
    let tenant_allowed = match entry.plane {
        PlaneName::Console => {
            !id_lower.starts_with("opr_")
                && tenant_lower != OPERATOR_TENANT
                && !tenant_lower.starts_with("opr_")
                && !tenant_lower.starts_with("operator-")
        }
        PlaneName::Operator => {
            !id_lower.starts_with("acc_")
                && tenant_lower != DEFAULT_TENANT
                && !tenant_lower.starts_with("org_")
                && !tenant_lower.starts_with("org-")
        }
    };
    if !tenant_allowed {
        return Err(invalid(format!(
            "principal `{}` crosses Console and Operator plane boundaries",
            entry.id
        )));
    }
    let auth_plane = entry.plane.as_auth_plane();
    for scope in &entry.scopes {
        if !is_valid_plane_scope(auth_plane, scope) {
            return Err(invalid(format!(
                "principal `{}` requests invalid or cross-plane scope `{scope}`",
                entry.id
            )));
        }
    }
    Ok(())
}

fn invalid(message: String) -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        message,
        "Fix the principals file named by --principals-file.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    fn file(extra: &str) -> String {
        format!(
            r#"{{"schema":"{SCHEMA}","principals":[{{"id":"op-1","tenant":"operator-realm","plane":"operator","scopes":["operator:write"],"token_sha256":"{DIGEST}"{extra}}}]}}"#
        )
    }

    #[test]
    fn loads_principals_keyed_by_token_digest() {
        let loaded = parse_principals(&file("")).unwrap();
        let id = &loaded.by_token_sha256[DIGEST];
        assert_eq!(id.principal_id, "op-1");
        assert_eq!(id.plane, AuthPlane::Operator);
        assert!(loaded.step_up_public_keys.is_empty());
    }

    #[test]
    fn one_approval_key_cannot_back_two_principals() {
        let key = grdr_crypto::SigningKeypair::from_seed(grdr_crypto::sha256_digest(b"shared"))
            .public_key_b64();
        let entry = |id: &str, digest: &str| {
            format!(
                r#"{{"id":"{id}","tenant":"operator-realm","plane":"operator","scopes":["operator:read"],"token_sha256":"{digest}","step_up_public_key":"{key}"}}"#
            )
        };
        let other = DIGEST.replace('1', "2");
        let both = format!(
            r#"{{"schema":"{SCHEMA}","principals":[{},{}]}}"#,
            entry("op-1", DIGEST),
            entry("op-2", &other)
        );
        let err = parse_principals(&both).unwrap_err();
        assert!(err.message.contains("shares its step_up_public_key"));
        let one = format!(
            r#"{{"schema":"{SCHEMA}","principals":[{}]}}"#,
            entry("op-1", DIGEST)
        );
        assert!(parse_principals(&one).is_ok());
    }

    #[test]
    fn rejects_unknown_fields_bad_digests_duplicates_and_bad_keys() {
        assert!(parse_principals(&file(r#","token":"plain""#)).is_err());
        assert!(parse_principals(&file("").replace(DIGEST, "abc")).is_err());
        assert!(parse_principals(&file(r#","step_up_public_key":"not-a-key""#)).is_err());
        let entry = r#"{"id":"op-1","tenant":"operator-realm","plane":"operator","scopes":["operator:read"],"token_sha256":"DIGEST"}"#
            .replace("DIGEST", DIGEST);
        let doubled = format!(r#"{{"schema":"{SCHEMA}","principals":[{entry},{entry}]}}"#);
        assert!(parse_principals(&doubled).is_err());
        assert!(parse_principals(&file("").replace(SCHEMA, "other")).is_err());
        let bad_op_tenant = r#"{"id":"op-t","tenant":"org-1","plane":"operator","scopes":["operator:read"],"token_sha256":"DIGEST"}"#
            .replace("DIGEST", DIGEST);
        assert!(
            parse_principals(&format!(
                r#"{{"schema":"{SCHEMA}","principals":[{bad_op_tenant}]}}"#
            ))
            .is_err()
        );
        let bad_console_tenant = r#"{"id":"c-t","tenant":"operator-realm","plane":"console","scopes":["overview:read"],"token_sha256":"DIGEST"}"#
            .replace("DIGEST", DIGEST);
        assert!(
            parse_principals(&format!(
                r#"{{"schema":"{SCHEMA}","principals":[{bad_console_tenant}]}}"#
            ))
            .is_err()
        );
        let cross_op = r#"{"id":"op-x","tenant":"operator-realm","plane":"operator","scopes":["policy:write"],"token_sha256":"DIGEST"}"#
            .replace("DIGEST", DIGEST);
        assert!(
            parse_principals(&format!(
                r#"{{"schema":"{SCHEMA}","principals":[{cross_op}]}}"#
            ))
            .is_err()
        );
        let cross_console = r#"{"id":"c-x","tenant":"org-1","plane":"console","scopes":["operator:write"],"token_sha256":"DIGEST"}"#
            .replace("DIGEST", DIGEST);
        assert!(
            parse_principals(&format!(
                r#"{{"schema":"{SCHEMA}","principals":[{cross_console}]}}"#
            ))
            .is_err()
        );
    }

    #[test]
    fn rejects_reserved_identities_wildcards_and_cross_plane_principals() {
        for reserved in [
            CONSOLE_ADMIN_ID,
            OPERATOR_ADMIN_ID,
            LAUNCH_PRINCIPAL_ID,
            DEVICE_ENROLLER_ID,
            BOOTSTRAP_PRINCIPAL_ID,
            PUBLIC_HEALTH_PRINCIPAL_ID,
            "OPERATOR-ADMIN",
            "agent:triage",
            "session:123",
        ] {
            let raw = format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"{reserved}","tenant":"t","plane":"console","scopes":["overview:read"],"token_sha256":"{DIGEST}"}}]}}"#
            );
            assert!(parse_principals(&raw).is_err(), "reserved id `{reserved}`");
        }
        for bad in [
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"acc_1","tenant":" ","plane":"console","scopes":["overview:read"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"acc_1","tenant":"org-default","plane":"console","scopes":["*"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"acc_1","tenant":"org-default","plane":"console","scopes":["overview:*"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"acc_1","tenant":"org-default","plane":"console","scopes":["provider:admin"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"acc_1","tenant":"org-default","plane":"console","scopes":["operator:write"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"OPR_1","tenant":"org-default","plane":"console","scopes":["overview:read"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"acc_1","tenant":"operator-realm","plane":"console","scopes":["overview:read"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"ACC_1","tenant":"operator-realm","plane":"operator","scopes":["operator:read"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"opr_1","tenant":"org-default","plane":"operator","scopes":["operator:read"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"opr_1","tenant":"operator-realm","plane":"operator","scopes":["device:checkin"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"opr_1","tenant":"operator-realm","plane":"operator","scopes":["overview:read"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
            format!(
                r#"{{"schema":"{SCHEMA}","principals":[{{"id":"opr_1","tenant":"operator-realm","plane":"operator","scopes":["policy:*"],"token_sha256":"{DIGEST}"}}]}}"#
            ),
        ] {
            assert!(parse_principals(&bad).is_err(), "expected rejection: {bad}");
        }
    }

    #[test]
    fn load_principals_enforces_boot_file_limits_and_trust() {
        let dir = crate::boot_config::private_test_base_dir()
            .join(format!("grdr-principals-{}", uuid::Uuid::now_v7().simple()));
        crate::boot_config::create_private_scratch_dir(&dir);
        let path = dir.join("principals.json");
        std::fs::write(&path, file("")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut settings = grdr_server_config::BootSettings::load(
            None,
            &|_| None,
            &crate::boot_config::verify_boot_file_trust,
        )
        .unwrap();
        settings
            .set("server.principals_file", path.to_str().unwrap())
            .unwrap();
        let boot = settings.resolve().unwrap();
        assert!(
            load_principals(&boot)
                .unwrap()
                .by_token_sha256
                .contains_key(DIGEST)
        );

        let max_bytes = usize::try_from(
            grdr_schema::limits::load_embedded_limits()
                .unwrap()
                .server
                .operator
                .boot_file_max_bytes,
        )
        .unwrap();
        let oversized = dir.join("oversized.json");
        std::fs::write(&oversized, " ".repeat(max_bytes + 1)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&oversized, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut oversized_settings = grdr_server_config::BootSettings::load(
            None,
            &|_| None,
            &crate::boot_config::verify_boot_file_trust,
        )
        .unwrap();
        oversized_settings
            .set("server.principals_file", oversized.to_str().unwrap())
            .unwrap();
        assert_eq!(
            load_principals(&oversized_settings.resolve().unwrap())
                .unwrap_err()
                .code,
            grdr_server_config::CODE_BOOT_CONFIG_UNREADABLE
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert_eq!(
                load_principals(&boot).unwrap_err().code,
                grdr_server_config::CODE_BOOT_CONFIG_UNREADABLE
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
