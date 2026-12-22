// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use parquet::encryption::decrypt::{
    DecryptionPropertiesBuilderWithRetriever, FileDecryptionProperties, KeyRetriever,
};
use parquet::encryption::encrypt::FileEncryptionProperties;
use parquet::errors::{ParquetError, Result as ParquetResult};
use zeroize::Zeroizing;

use grdr_crypto::{AeadKey, fill_random, open_token, seal_token};
use grdr_model::CodedError;
use grdr_ports::{CODE_LAKE_IO, OrgId};

use crate::crypto::build_aad;
use crate::errors::{parquet_err, segment_err};

const FILE_KEY_WRAP_DOMAIN: &str = "lake.parquet.file_key.v1";
const FILE_KEY_LEN: usize = 32;

/// Where one lake object sits in the key hierarchy: its day key wraps the object's own file key,
/// and its identity is bound into every encrypted page as the AAD prefix.
pub(crate) struct ObjectKeys<'a> {
    pub(crate) org_id: &'a OrgId,
    pub(crate) class_label: &'a str,
    pub(crate) day: &'a str,
    pub(crate) data_key_id: &'a str,
    pub(crate) rel_key: &'a str,
    pub(crate) day_dek: &'a AeadKey,
}

struct DayKeyRetriever {
    day_dek: AeadKey,
    aad_prefix: Vec<u8>,
}

impl ObjectKeys<'_> {
    pub(crate) fn aad_prefix(&self) -> Vec<u8> {
        build_aad(&[
            self.org_id.as_str(),
            self.class_label,
            self.day,
            self.data_key_id,
            self.rel_key,
        ])
    }

    /// Encryption properties for a new object: a fresh random file key, wrapped under the day key
    /// and stored in the footer key metadata, with the AAD prefix kept out of the file.
    pub(crate) fn encryption(&self) -> Result<Arc<FileEncryptionProperties>, CodedError> {
        let aad_prefix = self.aad_prefix();
        let mut file_key = Zeroizing::new([0u8; FILE_KEY_LEN]);
        fill_random(file_key.as_mut()).map_err(|e| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Failed generating a lake file key: {e}"),
                "Verify OS entropy availability.",
            )
        })?;
        let wrapped = seal_token(
            self.day_dek,
            FILE_KEY_WRAP_DOMAIN,
            &aad_prefix,
            file_key.as_slice(),
        )
        .map_err(|e| segment_err(format!("file key wrapping failed: {e}")))?;
        FileEncryptionProperties::builder(file_key.to_vec())
            .with_footer_key_metadata(wrapped.into_bytes())
            .with_aad_prefix(aad_prefix)
            .with_aad_prefix_storage(false)
            .build()
            .map_err(parquet_err)
    }

    pub(crate) fn decryption(&self) -> Result<Arc<FileDecryptionProperties>, CodedError> {
        let aad_prefix = self.aad_prefix();
        let retriever = DayKeyRetriever {
            day_dek: self.day_dek.clone(),
            aad_prefix: aad_prefix.clone(),
        };
        DecryptionPropertiesBuilderWithRetriever::new(Arc::new(retriever))
            .with_aad_prefix(aad_prefix)
            .build()
            .map_err(parquet_err)
    }
}

impl KeyRetriever for DayKeyRetriever {
    fn retrieve_key(&self, key_metadata: &[u8]) -> ParquetResult<Vec<u8>> {
        let token = std::str::from_utf8(key_metadata)
            .map_err(|_| ParquetError::General("lake file key metadata is not text".into()))?;
        open_token(&self.day_dek, FILE_KEY_WRAP_DOMAIN, &self.aad_prefix, token)
            .map_err(|_| ParquetError::General("lake file key failed authentication".into()))
    }
}
