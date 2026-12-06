// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Lake operations only tests call.

use grdr_model::CodedError;
use grdr_ports::{LakeCompactionResult, LakeFlushResult, LakeQueryIr, LakeQueryResult};

use super::AppState;

impl AppState {
    pub(crate) fn flush_lake(&self, now_ms: i64) -> Result<LakeFlushResult, CodedError> {
        self.disk_storage("Lake flush")?.flush_lake(now_ms)
    }

    pub(crate) fn compact_lake(&self, now_ms: i64) -> Result<LakeCompactionResult, CodedError> {
        self.disk_storage("Lake compaction")?.compact_lake(now_ms)
    }

    pub(crate) fn query_lake(&self, query: &LakeQueryIr) -> Result<LakeQueryResult, CodedError> {
        self.disk_storage("Lake query")?.query_lake(query)
    }
}
