// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The `audit.access` trail (design/23 rule 9 and section 13): who read which sensitive data,
//! through which channel and in which request. It is its own append-only stream: each record is
//! one row under a fresh key, so reads never push `audit.admin` records out of the bounded admin
//! trail, and any replica, the writer or a standby, can record the reads it serves.

use grdr_model::CodedError;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::AppState;
use super::kv::{DurableKv, KvError};

const NAMESPACE: &str = "audit.access";
const OPERATOR_NAMESPACE: &str = grdr_ports::operator_namespaces::OPERATOR_ACCESS_AUDIT;

/// How the reader reached the data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AccessChannel {
    /// A Connect call from the console, the CLI or an SDK.
    Api,
    /// A tool call of an agent session through the MCP endpoint, acting for `principal`.
    Mcp,
}

/// One sensitive read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AccessRecord {
    pub id: String,
    pub timestamp: Timestamp,
    /// The request id the response carried, so the read joins the request's other records.
    pub request_id: Option<String>,
    pub organisation: String,
    /// The user the read was made for.
    pub principal: String,
    pub channel: AccessChannel,
    /// `Service/Method`.
    pub method: String,
    /// The resource the request named, or the method when it named none.
    pub target: String,
    /// How many records the response held.
    pub rows: u64,
}

/// What a read names; the record adds its id and time.
pub(crate) struct AccessRead<'a> {
    pub request_id: Option<&'a str>,
    pub organisation: &'a str,
    pub principal: &'a str,
    pub channel: AccessChannel,
    /// Whether the reader is on the Operator Plane, whose trail never enters the tenant store.
    pub operator: bool,
    pub method: String,
    pub target: String,
    pub rows: u64,
}

impl AppState {
    /// Appends the read to the organisation's access trail and returns its store key. The caller
    /// refuses the read when this fails, so no sensitive data leaves without its record.
    pub(crate) fn record_access(&self, read: AccessRead<'_>) -> Result<String, CodedError> {
        let (kv, namespace) = self.access_store(read.operator);
        record_kv_access(kv, namespace, read)
    }

    /// Removes a newly written access record when a post-audit commit fails so the trail never
    /// retains an entry for a refused read.
    pub(crate) fn delete_access_record(&self, operator: bool, key: &str) -> Result<(), CodedError> {
        let (kv, namespace) = self.access_store(operator);
        delete_kv_access(kv, namespace, key)
    }

    fn access_store(&self, operator: bool) -> (&DurableKv, &str) {
        if operator {
            (&self.operator_plane.kv, OPERATOR_NAMESPACE)
        } else {
            (&self.kv, NAMESPACE)
        }
    }

    /// The organisation's access records, newest first.
    #[cfg(test)]
    pub(crate) fn access_records(
        &self,
        organisation: &str,
    ) -> Result<Vec<AccessRecord>, CodedError> {
        self.list_access_records(false, organisation)
    }

    /// The organisation's operator-realm access records, newest first.
    #[cfg(test)]
    pub(crate) fn operator_access_records(
        &self,
        organisation: &str,
    ) -> Result<Vec<AccessRecord>, CodedError> {
        self.list_access_records(true, organisation)
    }

    #[cfg(test)]
    fn list_access_records(
        &self,
        operator: bool,
        organisation: &str,
    ) -> Result<Vec<AccessRecord>, CodedError> {
        let (kv, namespace) = self.access_store(operator);
        let mut records: Vec<AccessRecord> = kv
            .list::<AccessRecord>(namespace, &format!("{organisation}/"))
            .map_err(access_error)?
            .into_iter()
            .map(|(_, versioned)| versioned.value)
            .collect();
        records.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(records)
    }
}

pub(crate) fn operator_access_namespace() -> &'static str {
    OPERATOR_NAMESPACE
}

pub(crate) fn record_kv_access(
    kv: &DurableKv,
    namespace: &str,
    read: AccessRead<'_>,
) -> Result<String, CodedError> {
    let record = AccessRecord {
        id: format!("acc_{}", Uuid::now_v7().simple()),
        timestamp: Timestamp::now(),
        request_id: read.request_id.map(ToOwned::to_owned),
        organisation: read.organisation.to_owned(),
        principal: read.principal.to_owned(),
        channel: read.channel,
        method: read.method,
        target: read.target,
        rows: read.rows,
    };
    let key = format!("{}/{}", record.organisation, record.id);
    kv.append(namespace, &key, &record).map_err(access_error)?;
    Ok(key)
}

pub(crate) fn delete_kv_access(
    kv: &DurableKv,
    namespace: &str,
    key: &str,
) -> Result<(), CodedError> {
    kv.delete(namespace, key).map_err(access_error)
}

fn access_error(err: KvError) -> CodedError {
    match err {
        KvError::Storage(coded) => coded,
        KvError::Mismatch { .. } => CodedError::new(
            grdr_model::error::CODE_STORE_IO,
            "The access record could not be written under a fresh key.",
            "Retry the read.",
        ),
    }
}
