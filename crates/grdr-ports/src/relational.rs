// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use grdr_model::{CodedError, Device, Finding, PolicyPack, SessionSummary};

use crate::schema_migration::MigrationRecord;
use crate::tenant::{ProfileKind, SingleCtx, TenantCtx};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Device,
    Agent,
    McpServer,
    Rule,
    User,
    Finding,
    Session,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitySearchHit {
    pub entity_kind: EntityKind,
    pub entity_id: String,
    pub title: String,
    pub subtitle: String,
    pub rank_score: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantUserRecord {
    pub id: String,
    pub display_name: String,
    pub email: String,
    pub department: String,
    pub idp_source: String,
    pub pseudonym_id: String,
}

pub trait DeviceRepo {
    fn upsert_device(&self, ctx: &SingleCtx, device: &Device) -> Result<(), CodedError>;
    fn get_device(&self, ctx: &TenantCtx, device_id: &str) -> Result<Option<Device>, CodedError>;
    fn list_devices(&self, ctx: &TenantCtx) -> Result<Vec<Device>, CodedError>;
    fn delete_device(&self, ctx: &SingleCtx, device_id: &str) -> Result<(), CodedError>;
}

pub trait SessionSummaryRepo {
    fn upsert_session_summary(
        &self,
        ctx: &SingleCtx,
        summary: &SessionSummary,
    ) -> Result<(), CodedError>;
    fn get_session_summary(
        &self,
        ctx: &TenantCtx,
        session_id: &str,
    ) -> Result<Option<SessionSummary>, CodedError>;
    fn list_session_summaries(&self, ctx: &TenantCtx) -> Result<Vec<SessionSummary>, CodedError>;
    fn delete_session_summary(&self, ctx: &SingleCtx, session_id: &str) -> Result<(), CodedError>;
}

pub trait FindingRepo {
    fn upsert_finding(&self, ctx: &SingleCtx, finding: &Finding) -> Result<(), CodedError>;
    fn get_finding(&self, ctx: &TenantCtx, finding_id: &str)
    -> Result<Option<Finding>, CodedError>;
    fn list_findings(&self, ctx: &TenantCtx) -> Result<Vec<Finding>, CodedError>;
    fn delete_finding(&self, ctx: &SingleCtx, finding_id: &str) -> Result<(), CodedError>;
}

#[derive(serde::Deserialize)]
pub struct StoredPolicyPack {
    pub row_id: String,
    pub payload_json: String,
}

pub trait PolicyRepo {
    fn upsert_pack(&self, ctx: &SingleCtx, pack: &PolicyPack) -> Result<(), CodedError>;
    fn delete_pack_if_unchanged(
        &self,
        ctx: &SingleCtx,
        stored: &StoredPolicyPack,
    ) -> Result<bool, CodedError>;
    fn get_pack(&self, ctx: &TenantCtx, pack_id: &str) -> Result<Option<PolicyPack>, CodedError>;
    fn list_pack_rows(&self, ctx: &TenantCtx) -> Result<Vec<StoredPolicyPack>, CodedError>;
    fn list_packs(&self, ctx: &TenantCtx) -> Result<Vec<PolicyPack>, CodedError> {
        self.list_pack_rows(ctx)?
            .iter()
            .map(StoredPolicyPack::decode)
            .collect()
    }
}

pub trait UserRepo {
    fn upsert_user(&self, ctx: &SingleCtx, user: &TenantUserRecord) -> Result<(), CodedError>;
    fn get_user(
        &self,
        ctx: &TenantCtx,
        user_id: &str,
    ) -> Result<Option<TenantUserRecord>, CodedError>;
    fn list_users(&self, ctx: &TenantCtx) -> Result<Vec<TenantUserRecord>, CodedError>;
}

pub trait KvSnapshotRepo {
    fn put_kv(
        &self,
        ctx: &SingleCtx,
        namespace: &str,
        key: &str,
        value_json: &str,
    ) -> Result<(), CodedError>;
    /// Writes `value_json` only when the entry still holds `expected` (`None` means the entry
    /// must be absent). Returns whether the write happened, so concurrent writers cannot both win.
    /// `expected` must be the exact text `get_kv` returned.
    fn put_kv_if_unchanged(
        &self,
        ctx: &SingleCtx,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value_json: &str,
    ) -> Result<bool, CodedError>;
    fn get_kv(
        &self,
        ctx: &TenantCtx,
        namespace: &str,
        key: &str,
    ) -> Result<Option<String>, CodedError>;
    fn list_kv(
        &self,
        ctx: &TenantCtx,
        namespace: &str,
    ) -> Result<Vec<(String, String)>, CodedError>;
    fn delete_kv(&self, ctx: &SingleCtx, namespace: &str, key: &str) -> Result<(), CodedError>;
}

pub trait OperatorKvRepo {
    fn put_operator_kv(
        &self,
        namespace: &str,
        key: &str,
        value_json: &str,
    ) -> Result<(), CodedError>;
    fn put_operator_kv_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value_json: &str,
    ) -> Result<bool, CodedError>;
    fn get_operator_kv(&self, namespace: &str, key: &str) -> Result<Option<String>, CodedError>;
    fn list_operator_kv(&self, namespace: &str) -> Result<Vec<(String, String)>, CodedError>;
    fn delete_operator_kv(&self, namespace: &str, key: &str) -> Result<(), CodedError>;
    /// Deletes the entry only while it still holds `expected`, the exact text
    /// `get_operator_kv` returned. Returns whether it was deleted.
    fn delete_operator_kv_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: &str,
    ) -> Result<bool, CodedError>;
}

pub trait RelationalStorePort:
    DeviceRepo
    + SessionSummaryRepo
    + FindingRepo
    + PolicyRepo
    + UserRepo
    + KvSnapshotRepo
    + OperatorKvRepo
    + crate::token_use::TokenUseRepo
{
    fn profile(&self) -> ProfileKind;
    fn search_entities(
        &self,
        ctx: &TenantCtx,
        query: &str,
        limit: usize,
    ) -> Result<Vec<EntitySearchHit>, CodedError>;
    fn applied_migrations(&self) -> Result<Vec<MigrationRecord>, CodedError>;

    /// Current UTC time in milliseconds from a shared database clock, or `None` when the store is
    /// local to this process and shares its clock.
    fn trusted_clock_ms(&self) -> Result<Option<i64>, CodedError> {
        Ok(None)
    }
}

impl StoredPolicyPack {
    pub fn decode(&self) -> Result<PolicyPack, CodedError> {
        serde_json::from_str(&self.payload_json).map_err(|_| {
            CodedError::new(
                grdr_model::error::CODE_STORE_CORRUPT,
                "Could not read a stored policy pack.",
                "Inspect the policy pack in the relational store.",
            )
        })
    }

    pub fn from_pack(pack: &PolicyPack) -> Result<Self, CodedError> {
        let payload_json = serde_json::to_string(pack).map_err(|_| {
            CodedError::new(
                grdr_model::error::CODE_STORE_IO,
                "Could not encode a policy pack.",
                "Check the pack and retry.",
            )
        })?;
        Ok(Self {
            row_id: pack.id.clone(),
            payload_json,
        })
    }
}

impl EntityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Agent => "agent",
            Self::McpServer => "mcp_server",
            Self::Rule => "rule",
            Self::User => "user",
            Self::Finding => "finding",
            Self::Session => "session",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "device" => Some(Self::Device),
            "agent" => Some(Self::Agent),
            "mcp_server" => Some(Self::McpServer),
            "rule" => Some(Self::Rule),
            "user" => Some(Self::User),
            "finding" => Some(Self::Finding),
            "session" => Some(Self::Session),
            _ => None,
        }
    }
}
