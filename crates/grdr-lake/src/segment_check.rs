// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::io::Cursor;
use std::sync::Arc;

use bytes::Bytes;
use parquet::encryption::decrypt::FileDecryptionProperties;
use parquet::errors::{ParquetError, Result as ParquetResult};
use parquet::file::metadata::{
    ColumnChunkMask, PageIndexPolicy, ParquetMetaData, ParquetMetaDataReader,
};
use parquet::file::reader::{ChunkReader, Length};

use grdr_model::CodedError;
use grdr_ports::{BlobPort, CODE_LAKE_IO};

use crate::crypto::sha256_hex;
use crate::errors::{parquet_err, segment_err};
use crate::segment_read::{FetchedRanges, SegmentSource};

const CIPHER_LEN_BYTES: usize = 4;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const MIN_CIPHERTEXT_LEN: usize = NONCE_BYTES + TAG_BYTES;

struct IndexSliceReader {
    file_len: u64,
    start: u64,
    bytes: Bytes,
}

impl Length for IndexSliceReader {
    fn len(&self) -> u64 {
        self.file_len
    }
}

impl ChunkReader for IndexSliceReader {
    type T = Cursor<Bytes>;

    fn get_read(&self, start: u64) -> ParquetResult<Self::T> {
        let len = self.bytes.len().saturating_sub(
            usize::try_from(start.saturating_sub(self.start)).unwrap_or(usize::MAX),
        );
        Ok(Cursor::new(self.get_bytes(start, len)?))
    }

    fn get_bytes(&self, start: u64, length: usize) -> ParquetResult<Bytes> {
        let offset = start
            .checked_sub(self.start)
            .and_then(|o| usize::try_from(o).ok())
            .ok_or_else(|| ParquetError::General("offset index read before range".into()))?;
        let end = offset
            .checked_add(length)
            .filter(|e| *e <= self.bytes.len())
            .ok_or_else(|| ParquetError::General("offset index read past range".into()))?;
        Ok(self.bytes.slice(offset..end))
    }
}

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

// Pre-checks parquet-60.2.0's unvalidated 4-byte ciphertext_len on the offset index and on every
// dictionary/data page location before parquet allocates or subtracts from it.
pub(crate) fn validate_page_ciphertext_headers<B: BlobPort + Sync>(
    source: &SegmentSource<'_, B>,
    fetched: &FetchedRanges,
    metadata: &ParquetMetaData,
    decryption: &Arc<FileDecryptionProperties>,
    row_group_index: usize,
    leaves: &[usize],
    max_segment_bytes: u64,
) -> Result<(), CodedError> {
    let group = metadata
        .row_groups()
        .get(row_group_index)
        .ok_or_else(|| segment_err("row group index out of range"))?;
    for leaf in leaves {
        let column = group
            .columns()
            .get(*leaf)
            .ok_or_else(|| segment_err("column index out of range"))?;
        if let Some(dict_offset) = column.dictionary_page_offset() {
            validate_ciphertext_header_at(fetched, dict_offset, max_segment_bytes)?;
        }
        validate_ciphertext_header_at(fetched, column.data_page_offset(), max_segment_bytes)?;

        let (Some(raw_off), Some(raw_len)) =
            (column.offset_index_offset(), column.offset_index_length())
        else {
            return Err(segment_err("column chunk lacks an offset index"));
        };
        let off =
            u64::try_from(raw_off).map_err(|_| segment_err("negative offset index offset"))?;
        let len =
            u64::try_from(raw_len).map_err(|_| segment_err("negative offset index length"))?;
        if len > max_segment_bytes || off.checked_add(len).is_none_or(|end| end > source.size) {
            return Err(segment_err("offset index range exceeds segment bounds"));
        }
        let idx_bytes = source.fetch(off, len)?;
        validate_ciphertext_block(&idx_bytes, max_segment_bytes, "offset index")?;
        let slice_reader = IndexSliceReader {
            file_len: source.size,
            start: off,
            bytes: Bytes::from(idx_bytes),
        };
        let mut idx_reader = ParquetMetaDataReader::new_with_metadata(metadata.clone())
            .with_decryption_properties(Some(Arc::clone(decryption)))
            .with_column_index_policy(PageIndexPolicy::Skip)
            .with_offset_index_policy(PageIndexPolicy::Required)
            .with_offset_index_mask(ColumnChunkMask::columns([*leaf]));
        idx_reader
            .read_page_indexes_sized(&slice_reader, source.size)
            .map_err(parquet_err)?;
        let idx_meta = idx_reader.finish().map_err(parquet_err)?;
        let page_index = idx_meta.page_index_for_row_group(row_group_index);
        let Some(pages) = page_index.offset_index(*leaf) else {
            return Err(segment_err("column chunk offset index failed to load"));
        };
        if column.num_values() > 0 && pages.page_locations().is_empty() {
            return Err(segment_err("non-empty column chunk has empty offset index"));
        }
        for page in pages.page_locations() {
            validate_ciphertext_header_at(fetched, page.offset, max_segment_bytes)?;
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
    validate_ciphertext_block(&remaining, max_segment_bytes, "page")
}

fn validate_ciphertext_block(
    bytes: &[u8],
    max_segment_bytes: u64,
    what: &str,
) -> Result<(), CodedError> {
    let header = bytes
        .get(..CIPHER_LEN_BYTES)
        .ok_or_else(|| segment_err(format!("{what} ciphertext length header is truncated")))?;
    let len_bytes: [u8; CIPHER_LEN_BYTES] = header
        .try_into()
        .map_err(|_| segment_err(format!("unreadable {what} ciphertext length header")))?;
    let ct_len = usize::try_from(u32::from_le_bytes(len_bytes))
        .map_err(|_| segment_err(format!("{what} ciphertext length exceeds platform size")))?;
    let total = CIPHER_LEN_BYTES
        .checked_add(ct_len)
        .ok_or_else(|| segment_err(format!("{what} ciphertext length overflow")))?;
    if ct_len < MIN_CIPHERTEXT_LEN
        || u64::try_from(ct_len).is_ok_and(|n| n > max_segment_bytes)
        || total > bytes.len()
    {
        return Err(segment_err(format!(
            "{what} ciphertext length is out of bounds"
        )));
    }
    Ok(())
}
