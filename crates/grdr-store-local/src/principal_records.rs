// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Persisted ownership of agent sessions and Receipts by the local principal that made them, so
//! a restart keeps each user's Receipts and session-scoped Grants their own.

use serde::{Deserialize, Serialize};

/// A local OS principal: the account (uid or SID) and whether it ran contained.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredPrincipal {
    pub uid: Option<u32>,
    pub windows_sid: Option<String>,
    #[serde(default)]
    pub containment: StoredContainment,
}

/// Whether the principal ran in an AppContainer or at Low integrity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredContainment {
    #[default]
    Standard,
    Contained,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredSessionOwner {
    pub session_id: String,
    pub principal: StoredPrincipal,
    pub last_seen_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredReceiptOwner {
    pub receipt_id: String,
    pub principal: StoredPrincipal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredLocalApproval {
    #[serde(serialize_with = "serialize_approval_without_owner_view")]
    pub approval: grdr_model::LocalApproval,
    /// Who queued the request, account and containment.
    pub owner: StoredPrincipal,
    pub policy_context: Option<String>,
    pub target_fingerprint: String,
}

/// Omit the view-only `requested_by` field so `owner.containment` remains the single stored fact.
fn serialize_approval_without_owner_view<S: serde::Serializer>(
    approval: &grdr_model::LocalApproval,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut value = serde_json::to_value(approval).map_err(serde::ser::Error::custom)?;
    if let Some(map) = value.as_object_mut() {
        map.remove("requested_by");
    }
    value.serialize(serializer)
}
