// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use parquet::file::metadata::ParquetMetaData;

use grdr_model::CodedError;
use grdr_ports::CODE_LAKE_IO;

use crate::crypto::sha256_hex;
use crate::errors::segment_err;
use crate::segment_read::FetchedRanges;

const CIPHER_LEN_BYTES: usize = 4;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const MIN_CIPHERTEXT_LEN: usize = NONCE_BYTES + TAG_BYTES;

/// Verifies a full object's SHA-256 digest against the catalogue row before decoding it.
pub(crate) fn verify_blob_digest(
    bytes: &[u8],
    expected_digest: &str,
    object_key: &str,
) -> Result<(), CodedError> {
    if sha256_hex(bytes) != expected_digest {
        return Err(CodedError::new(
            CODE_LAKE_IO,
            format!("Lake object `{object_key}` does not match its catalogue digest."),
            "Restore the object from backup before reading or rewriting it.",
        ));
    }
    Ok(())
}

// Pre-checks parquet-60.2.0's unvalidated 4-byte ciphertext_len before allocation or underflow.
pub(crate) fn validate_page_ciphertext_headers(
    fetched: &FetchedRanges,
    metadata: &ParquetMetaData,
    row_group_index: usize,
    leaves: &[usize],
    max_segment_bytes: u64,
) -> Result<(), CodedError> {
    let group = metadata
        .row_groups()
        .get(row_group_index)
        .ok_or_else(|| segment_err("row group index out of range"))?;
    let page_index = metadata.page_index_for_row_group(row_group_index);
    for leaf in leaves {
        let column = group
            .columns()
            .get(*leaf)
            .ok_or_else(|| segment_err("column index out of range"))?;
        if let Some(dict_offset) = column.dictionary_page_offset() {
            validate_ciphertext_header_at(fetched, dict_offset, max_segment_bytes)?;
        }
        validate_ciphertext_header_at(fetched, column.data_page_offset(), max_segment_bytes)?;
        if let Some(pages) = page_index.offset_index(*leaf) {
            for page in pages.page_locations() {
                validate_ciphertext_header_at(fetched, page.offset, max_segment_bytes)?;
            }
        }
    }
    Ok(())
}

fn validate_ciphertext_header_at(
    fetched: &FetchedRanges,
    raw_offset: i64,
    max_segment_bytes: u64,
) -> Result<(), CodedError> {
    let offset = u64::try_from(raw_offset).map_err(|_| segment_err("negative page offset"))?;
    let remaining = fetched
        .slice_from(offset)
        .map_err(|_| segment_err("page offset lies outside fetched column range"))?;
    let header = remaining
        .get(..CIPHER_LEN_BYTES)
        .ok_or_else(|| segment_err("page ciphertext length header is truncated"))?;
    let len_bytes: [u8; CIPHER_LEN_BYTES] = header
        .try_into()
        .map_err(|_| segment_err("unreadable page ciphertext length header"))?;
    let ct_len = usize::try_from(u32::from_le_bytes(len_bytes))
        .map_err(|_| segment_err("page ciphertext length exceeds platform size"))?;
    let total = CIPHER_LEN_BYTES
        .checked_add(ct_len)
        .ok_or_else(|| segment_err("page ciphertext length overflow"))?;
    if ct_len < MIN_CIPHERTEXT_LEN
        || u64::try_from(ct_len).is_ok_and(|n| n > max_segment_bytes)
        || total > remaining.len()
    {
        return Err(segment_err("page ciphertext length is out of bounds"));
    }
    Ok(())
}
