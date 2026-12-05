// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Lake operations only tests call.

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{
    LakeCompactionResult, LakeFlushResult, LakeManifest, LakeQueryIr, LakeQueryResult,
};

use super::AppState;

impl AppState {
    pub(crate) fn flush_lake(&self, now_ms: i64) -> Result<LakeFlushResult, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake flush requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.flush_lake(now_ms)
    }

    pub(crate) fn compact_lake(&self, now_ms: i64) -> Result<LakeCompactionResult, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake compaction requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.compact_lake(now_ms)
    }

    pub(crate) fn query_lake(&self, query: &LakeQueryIr) -> Result<LakeQueryResult, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake query requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.query_lake(query)
    }

    pub(crate) fn lake_manifest(&self) -> Result<Option<LakeManifest>, CodedError> {
        let Some(store) = &self.storage else {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Lake manifest requires disk-backed EmbeddedStorage.",
                "Initialize server with StorageBackend::Disk.",
            ));
        };
        store.lake_manifest()
    }
}
