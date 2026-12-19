// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The key-value namespaces that belong only to the operator realm (`D-70`). The server writes
//! them to `operator_kv`, and nothing in them may ever be stored in or copied into `tenant_kv`.

pub const GITOPS_BINDING: &str = "gitops.binding";
pub const GITOPS_OPERATIONS: &str = "gitops.operations";
pub const OPERATOR_GOVERNANCE: &str = "operator.governance";
pub const OPERATOR_AUDIT: &str = "operator.audit";
pub const OPERATOR_AUDIT_HWM: &str = "operator.audit_hwm";
pub const OPERATOR_AUDIT_ARCHIVE: &str = "operator.audit_archive";
pub const OPERATOR_HEALTH: &str = "operator.health";
pub const OPERATOR_ACCESS_AUDIT: &str = "operator.access_audit";
pub const BFF_OPERATOR_REALM: &str = "bff.operator.v1";
pub const SERVER_TLS_ROTATION: &str = "operator.server_tls_rotation";
pub const OPERATOR_DEPLOYMENT_KEYS: &str = "operator.deployment_keys";
pub const OPERATOR_SHRED_CLAIMS: &str = "operator.shred_claims";
pub const OPERATOR_DISK_PURGES: &str = "operator.disk_purges";
pub const OPERATOR_ORG_DEPLOYMENTS: &str = "operator.org_deployments";
pub const SUPPORT_GRANTS: &str = "operator.support_grants";
pub const SUPPORT_SETTINGS: &str = "operator.support_settings";
pub const SUPPORT_READS: &str = "operator.support_reads";
pub const SUPPORT_QUOTAS: &str = "operator.support_quotas";
pub const SUPPORT_PENDING_AUDIT: &str = "operator.support_pending_audit";

pub const OPERATOR_ONLY_NAMESPACES: &[&str] = &[
    GITOPS_BINDING,
    GITOPS_OPERATIONS,
    OPERATOR_GOVERNANCE,
    OPERATOR_AUDIT,
    OPERATOR_AUDIT_HWM,
    OPERATOR_AUDIT_ARCHIVE,
    OPERATOR_HEALTH,
    OPERATOR_ACCESS_AUDIT,
    BFF_OPERATOR_REALM,
    SERVER_TLS_ROTATION,
    OPERATOR_DEPLOYMENT_KEYS,
    OPERATOR_SHRED_CLAIMS,
    OPERATOR_DISK_PURGES,
    OPERATOR_ORG_DEPLOYMENTS,
    SUPPORT_GRANTS,
    SUPPORT_SETTINGS,
    SUPPORT_READS,
    SUPPORT_QUOTAS,
    SUPPORT_PENDING_AUDIT,
];

pub fn is_operator_only_namespace(namespace: &str) -> bool {
    OPERATOR_ONLY_NAMESPACES.contains(&namespace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_covers_operator_state_and_not_tenant_state() {
        assert!(is_operator_only_namespace("operator.audit"));
        assert!(is_operator_only_namespace("operator.audit_archive"));
        assert!(is_operator_only_namespace("operator.access_audit"));
        assert!(!is_operator_only_namespace("audit.access"));
        assert!(is_operator_only_namespace("gitops.binding"));
        assert!(is_operator_only_namespace("bff.operator.v1"));
        assert!(is_operator_only_namespace("operator.server_tls_rotation"));
        assert!(is_operator_only_namespace("operator.support_grants"));
        assert!(is_operator_only_namespace("operator.support_settings"));
        assert!(is_operator_only_namespace("operator.support_reads"));
        assert!(is_operator_only_namespace("operator.support_quotas"));
        assert!(is_operator_only_namespace("operator.support_pending_audit"));
        assert!(!is_operator_only_namespace("gitops.changes"));
        assert!(!is_operator_only_namespace("bff.console.v1"));
        assert!(!is_operator_only_namespace("server_state"));
    }
}
