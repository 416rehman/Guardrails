// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The catalogue permissions server code names directly, beyond the `permission` of each RPC
//! method, REST manifest entry and federation route. Code names a permission only through these
//! constants; a test fails any other permission literal in the server's sources and any constant
//! missing from the catalogue, so a typo cannot become a silent deny.

pub(crate) const ACCESS_EVALUATE_ANY: &str = "access.evaluate.any";
pub(crate) const ACCOUNT_READ: &str = "account.read";
pub(crate) const DEVICE_SELF_PENDING_COMMANDS: &str = "device.self.pending_commands";
pub(crate) const DEVICE_SELF_REPORT_UPDATE: &str = "device.self.report_update";
pub(crate) const EXCEPTION_APPROVE: &str = "exception.approve";
pub(crate) const FINDING_READ: &str = "finding.read";
pub(crate) const FINDING_UPDATE: &str = "finding.update";
pub(crate) const IDP_READ: &str = "idp.read";
pub(crate) const INVENTORY_READ: &str = "inventory.read";
pub(crate) const OVERVIEW_READ: &str = "overview.read";
pub(crate) const POLICY_CHANGE_APPROVE: &str = "policy.change.approve";
pub(crate) const POLICY_CHANGE_PROPOSE: &str = "policy.change.propose";
pub(crate) const POLICY_DRAFT_WRITE: &str = "policy.draft.write";
pub(crate) const POLICY_READ: &str = "policy.read";
pub(crate) const PRIVACY_SETTINGS_READ: &str = "privacy.settings.read";
pub(crate) const REIDENTIFY_APPROVE: &str = "reidentify.approve";
#[cfg(test)]
pub(crate) const RESPONSE_EXECUTE: &str = "response.execute";
pub(crate) const RESPONSE_EXECUTE_WIDE: &str = "response.execute.wide";
pub(crate) const ROLE_READ: &str = "role.read";
pub(crate) const SESSION_METADATA_READ: &str = "session.metadata.read";
pub(crate) const SETTING_WRITE: &str = "setting.write";
pub(crate) const SUPPORT_ACCESS_READ: &str = "support_access.read";
pub(crate) const SUPPORT_APPROVE: &str = "support.approve";
pub(crate) const TELEMETRY_INGEST: &str = "telemetry.ingest";
pub(crate) const VERDICT_EVALUATE: &str = "verdict.evaluate";

#[cfg(test)]
pub(crate) const ALL: &[&str] = &[
    ACCESS_EVALUATE_ANY,
    ACCOUNT_READ,
    DEVICE_SELF_PENDING_COMMANDS,
    DEVICE_SELF_REPORT_UPDATE,
    EXCEPTION_APPROVE,
    FINDING_READ,
    FINDING_UPDATE,
    IDP_READ,
    INVENTORY_READ,
    OVERVIEW_READ,
    POLICY_CHANGE_APPROVE,
    POLICY_CHANGE_PROPOSE,
    POLICY_DRAFT_WRITE,
    POLICY_READ,
    PRIVACY_SETTINGS_READ,
    REIDENTIFY_APPROVE,
    RESPONSE_EXECUTE,
    RESPONSE_EXECUTE_WIDE,
    ROLE_READ,
    SESSION_METADATA_READ,
    SETTING_WRITE,
    SUPPORT_ACCESS_READ,
    SUPPORT_APPROVE,
    TELEMETRY_INGEST,
    VERDICT_EVALUATE,
];
