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
