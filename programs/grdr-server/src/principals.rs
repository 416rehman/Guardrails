// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Principals the operator configures: who may call the API, on which plane, with which scopes.
//! Tokens are stored as SHA-256 digests, never in clear. A principal may also register an
//! Ed25519 public key; the GitOps lock proves each approval with it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use grdr_crypto::validate_public_key_b64;
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use serde::Deserialize;

use crate::auth::{
    AuthPlane, CONSOLE_ADMIN_ID, ConfirmAssertion, OPERATOR_ADMIN_ID, PrincipalIdentity,
};
use crate::console_launch::LAUNCH_PRINCIPAL_ID;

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

#[derive(Debug, Clone, Copy, Deserialize)]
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

pub fn load_principals(path: &Path) -> Result<LoadedPrincipals, CodedError> {
    let raw = grdr_server_config::read_trusted_file(
        path,
        grdr_server_config::BootFileKind::BootConfig,
        &crate::boot_config::verify_boot_file_trust,
    )?;
    parse_principals(&raw)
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
        if entry.id.trim().is_empty() || entry.scopes.is_empty() {
            return Err(invalid(
                "every principal needs an id and at least one scope".into(),
            ));
        }
        if matches!(
            entry.id.as_str(),
            CONSOLE_ADMIN_ID | OPERATOR_ADMIN_ID | LAUNCH_PRINCIPAL_ID
        ) {
            return Err(invalid(format!(
                "principal `{}` uses a reserved server identity",
                entry.id
            )));
        }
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
            plane: match entry.plane {
                PlaneName::Console => AuthPlane::Console,
                PlaneName::Operator => AuthPlane::Operator,
            },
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
            r#"{{"schema":"{SCHEMA}","principals":[{{"id":"op-1","tenant":"operator-realm","plane":"operator","scopes":["policy:write"],"token_sha256":"{DIGEST}"{extra}}}]}}"#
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
                r#"{{"id":"{id}","tenant":"t","plane":"operator","scopes":["a"],"token_sha256":"{digest}","step_up_public_key":"{key}"}}"#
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
        let entry = r#"{"id":"op-1","tenant":"t","plane":"operator","scopes":["a"],"token_sha256":"DIGEST"}"#
            .replace("DIGEST", DIGEST);
        let doubled = format!(r#"{{"schema":"{SCHEMA}","principals":[{entry},{entry}]}}"#);
        assert!(parse_principals(&doubled).is_err());
        assert!(parse_principals(&file("").replace(SCHEMA, "other")).is_err());
    }

    #[test]
    fn load_principals_enforces_file_trust_and_size_limit() {
        let dir =
            std::env::temp_dir().join(format!("grdr-principals-{}", uuid::Uuid::now_v7().simple()));
        crate::boot_config::create_private_scratch_dir(&dir);
        let valid_path = dir.join("principals.json");
        std::fs::write(&valid_path, file("")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&valid_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(load_principals(&valid_path).is_ok());

        let max_bytes = usize::try_from(
            grdr_schema::limits::load_embedded_limits()
                .unwrap()
                .server
                .operator
                .boot_file_max_bytes,
        )
        .unwrap();
        let oversized_path = dir.join("oversized.json");
        std::fs::write(&oversized_path, " ".repeat(max_bytes + 1)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&oversized_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        assert!(load_principals(&oversized_path).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&valid_path, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert!(load_principals(&valid_path).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
