// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! How lineage edges and ended sessions cross to the cold tier (`docs/design/06`,
//! `docs/design/11` section 4). The crate does no I/O: the host supplies a [`ColdStore`], and a
//! host with none attaches [`RefuseSpill`].

use grdr_model::CodedError;
use grdr_schema::cold_store::{ColdRow, ColdStore, ColdStoreError, ColdTable};
use grdr_schema::limits::{EndpointSessionLimits, embedded_limits};

use super::graph::LineageEdge;
use super::lifecycle::SessionRecord;

/// The host has no local store: nothing spills, and a full hot cache is a loud capacity error.
#[derive(Debug, Clone, Copy, Default)]
pub struct RefuseSpill;

impl ColdStore for RefuseSpill {
    fn append(&mut self, table: ColdTable, _rows: &[ColdRow]) -> Result<(), ColdStoreError> {
        Err(ColdStoreError {
            detail: format!(
                "no local store is attached for {table:?}; raise endpoint.session limits"
            ),
        })
    }

    fn by_key(&self, _table: ColdTable, _key: &str) -> Result<Vec<Vec<u8>>, ColdStoreError> {
        Ok(Vec::new())
    }

    fn by_link(&self, _table: ColdTable, _link: &str) -> Result<Vec<Vec<u8>>, ColdStoreError> {
        Ok(Vec::new())
    }

    fn take_by_key(
        &mut self,
        _table: ColdTable,
        _key: &str,
    ) -> Result<Vec<Vec<u8>>, ColdStoreError> {
        Ok(Vec::new())
    }
}

/// The `endpoint.session` limits built into this binary, for a host that sizes the hot caches.
pub fn embedded_session_limits() -> Result<EndpointSessionLimits, CodedError> {
    embedded_limits()
        .map(|limits| limits.endpoint.session.clone())
        .map_err(|err| {
            CodedError::new(
                "GRDR-SESS-0005",
                format!("embedded session limits are unavailable: {err}"),
                "Reinstall: the limits file built into this binary is invalid.",
            )
        })
}

pub(crate) fn cold_error(err: ColdStoreError) -> CodedError {
    CodedError::new(
        "GRDR-SESS-0005",
        format!("session cold store failed: {}", err.detail),
        "Check that the local spill store is attached, has disk space and is writable, then retry.",
    )
}

pub(crate) fn encode_edge(edge: &LineageEdge) -> Result<ColdRow, CodedError> {
    Ok(ColdRow {
        key: edge.from_id.clone(),
        link: edge.to_id.clone(),
        payload: encode(edge)?,
    })
}

pub(crate) fn encode_session(record: &SessionRecord) -> Result<ColdRow, CodedError> {
    Ok(ColdRow {
        key: record.session_id.clone(),
        link: String::new(),
        payload: encode(record)?,
    })
}

pub(crate) fn decode<T: serde::de::DeserializeOwned>(payload: &[u8]) -> Result<T, CodedError> {
    serde_json::from_slice(payload).map_err(|err| {
        CodedError::new(
            "GRDR-SESS-0005",
            format!("spilled session record is unreadable: {err}"),
            "Delete the local spill store; it is rebuilt from live sessions.",
        )
    })
}

fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, CodedError> {
    serde_json::to_vec(value).map_err(|err| {
        CodedError::new(
            "GRDR-SESS-0005",
            format!("session record cannot be encoded for the cold store: {err}"),
            "Report this defect.",
        )
    })
}
