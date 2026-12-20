// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The cold tier behind the session hot caches (`D-54`, `P15`): a bounded, ordered table of opaque
//! records that the hot side encodes and the local store keeps. The schema crate holds only the
//! port, so the core crate and the local store meet here without linking each other.

use std::fmt::{self, Debug};

/// The cold tables, each with its own bound in `endpoint.session`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColdTable {
    /// Lineage edges: `key` is the edge's source node, `link` its target node.
    LineageEdges,
    /// Ended sessions: `key` is the session id, unique in the table; `link` is empty.
    Sessions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdRow {
    pub key: String,
    pub link: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdStoreError {
    pub detail: String,
}

pub trait ColdStore: Debug + Send {
    /// Appends `rows`, oldest first, all or none, then deletes the oldest rows of the table past
    /// its cold bound.
    fn append(&mut self, table: ColdTable, rows: &[ColdRow]) -> Result<(), ColdStoreError>;

    /// Payloads of the rows whose `key` is `key`, oldest first.
    fn by_key(&self, table: ColdTable, key: &str) -> Result<Vec<Vec<u8>>, ColdStoreError>;

    /// Payloads of the rows whose `link` is `link`, oldest first.
    fn by_link(&self, table: ColdTable, link: &str) -> Result<Vec<Vec<u8>>, ColdStoreError>;

    /// Removes the rows whose `key` is `key` and returns their payloads, oldest first.
    fn take_by_key(&mut self, table: ColdTable, key: &str) -> Result<Vec<Vec<u8>>, ColdStoreError>;
}

impl fmt::Display for ColdStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for ColdStoreError {}
