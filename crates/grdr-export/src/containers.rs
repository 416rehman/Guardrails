// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ExportError;
use crate::redaction::BrandExportIdentity;

const ZSTD_MAGIC_LE: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const ZSTD_BLOCK_MAX_BYTES: usize = 128 * 1024;
const MAX_EXPORT_CONTAINER_BYTES: usize = 64 * 1024 * 1024;
const PARQUET_MAGIC: &[u8; 4] = b"PAR1";

const XXH_PRIME1: u64 = 0x9E37_79B1_85EB_CA87;
const XXH_PRIME2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const XXH_PRIME3: u64 = 0x1656_67B1_9E37_79F9;
const XXH_PRIME4: u64 = 0x85EB_CA77_C2B2_AE63;
const XXH_PRIME5: u64 = 0x27D4_EB2F_1656_67C5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplunkAppPackage {
    pub app_name: String,
    pub props_conf: String,
    pub transforms_conf: String,
    pub saved_searches_conf: String,
}

pub fn compress_ndjson_zstd_frame(input: &[u8]) -> Result<Vec<u8>, ExportError> {
    if input.len() > MAX_EXPORT_CONTAINER_BYTES {
        return Err(ExportError::Serialization(format!(
            "zstd payload length {} exceeds {} MiB cap",
            input.len(),
            MAX_EXPORT_CONTAINER_BYTES / (1024 * 1024)
        )));
    }
    let fcs = u32::try_from(input.len()).map_err(|_| {
        ExportError::Serialization(format!("zstd payload length {} exceeds u32", input.len()))
    })?;
    let mut out = Vec::with_capacity(input.len().saturating_add(16));
    out.extend_from_slice(&ZSTD_MAGIC_LE);
    out.push(0xA4);
    out.extend_from_slice(&fcs.to_le_bytes());

    if input.is_empty() {
        write_zstd_block_header(&mut out, true, 0, 0);
    } else {
        let chunks: Vec<&[u8]> = input.chunks(ZSTD_BLOCK_MAX_BYTES).collect();
        let last_idx = chunks.len().saturating_sub(1);
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let is_last = idx == last_idx;
            let len_u32 = u32::try_from(chunk.len()).unwrap_or(0);
            write_zstd_block_header(&mut out, is_last, 0, len_u32);
            out.extend_from_slice(chunk);
        }
    }

    let cksum = u32::try_from(xxh64(input) & 0xFFFF_FFFF).unwrap_or(0);
    out.extend_from_slice(&cksum.to_le_bytes());
    Ok(out)
}

pub fn format_security_lake_object_key(
    source_name: &str,
    region: &str,
    account_id: &str,
    event_day_yyyymmdd: &str,
    class_uid: i64,
    cursor_range: &str,
) -> Result<String, ExportError> {
    for (label, part) in [
        ("source_name", source_name),
        ("region", region),
        ("account_id", account_id),
        ("event_day", event_day_yyyymmdd),
        ("cursor_range", cursor_range),
    ] {
        validate_path_segment(label, part)?;
    }
    Ok(format!(
        "ext/{source_name}/region={region}/accountId={account_id}/eventDay={event_day_yyyymmdd}/ocsf_{class_uid}_{cursor_range}.parquet"
    ))
}

pub fn format_object_storage_key(
    org_id: &str,
    stream: &str,
    hour_bucket: &str,
    device_id: Option<&str>,
    cursor_range: &str,
    ext: &str,
) -> Result<String, ExportError> {
    for (label, part) in [
        ("org_id", org_id),
        ("stream", stream),
        ("hour_bucket", hour_bucket),
        ("cursor_range", cursor_range),
        ("ext", ext),
    ] {
        validate_path_segment(label, part)?;
    }
    if let Some(dev_id) = device_id {
        if dev_id.is_empty() {
            return Err(ExportError::Serialization(
                "object key device_id must not be empty".to_owned(),
            ));
        }
        let prefix: String = sha256_hex(dev_id.as_bytes()).chars().take(2).collect();
        Ok(format!(
            "{prefix}/{org_id}/{stream}/{hour_bucket}/{cursor_range}.{ext}"
        ))
    } else {
        Ok(format!(
            "{org_id}/{stream}/{hour_bucket}/{cursor_range}.{ext}"
        ))
    }
}

fn validate_path_segment(label: &str, part: &str) -> Result<(), ExportError> {
    if part.is_empty()
        || part == "."
        || part.contains("..")
        || part.contains(['/', '\\', '\0'])
        || part.chars().any(char::is_control)
    {
        return Err(ExportError::Serialization(format!(
            "invalid object path segment `{label}`"
        )));
    }
    Ok(())
}

pub fn write_ocsf13_parquet_object(records: &[Value]) -> Result<Vec<u8>, ExportError> {
    if records.is_empty() {
        return Err(ExportError::Serialization(
            "Parquet export requires at least one OCSF 1.3 record".to_owned(),
        ));
    }

    let first_class = records
        .first()
        .and_then(|r| r.get("class_uid"))
        .and_then(Value::as_i64)
        .ok_or_else(|| {
            ExportError::Serialization("OCSF 1.3 record missing integer class_uid".to_owned())
        })?;

    let mut plain_payload = Vec::new();
    for rec in records {
        let cls = rec
            .get("class_uid")
            .and_then(Value::as_i64)
            .ok_or_else(|| ExportError::Serialization("record missing class_uid".to_owned()))?;
        if cls != first_class {
            return Err(ExportError::Serialization(format!(
                "Security Lake Parquet requires one OCSF class per object (found {cls} != {first_class})"
            )));
        }
        let json_bytes =
            serde_json::to_vec(rec).map_err(|e| ExportError::Serialization(e.to_string()))?;
        if plain_payload
            .len()
            .saturating_add(4)
            .saturating_add(json_bytes.len())
            > MAX_EXPORT_CONTAINER_BYTES
        {
            return Err(ExportError::Serialization(format!(
                "Parquet payload exceeds {} MiB cap",
                MAX_EXPORT_CONTAINER_BYTES / (1024 * 1024)
            )));
        }
        let byte_len = i32::try_from(json_bytes.len())
            .map_err(|_| ExportError::Serialization("OCSF record exceeds i32 length".to_owned()))?;
        plain_payload.extend_from_slice(&byte_len.to_le_bytes());
        plain_payload.extend_from_slice(&json_bytes);
    }

    let num_rows = i64::try_from(records.len())
        .map_err(|_| ExportError::Serialization("row count exceeds i64".to_owned()))?;
    let num_values_i32 = i32::try_from(records.len())
        .map_err(|_| ExportError::Serialization("row count exceeds i32".to_owned()))?;
    let payload_len_i32 = i32::try_from(plain_payload.len())
        .map_err(|_| ExportError::Serialization("Parquet page exceeds i32 size".to_owned()))?;

    let mut out = Vec::new();
    out.extend_from_slice(PARQUET_MAGIC);

    let data_page_offset = i64::try_from(out.len()).unwrap_or(4);
    let page_header = encode_parquet_data_page_header(payload_len_i32, num_values_i32);
    out.extend_from_slice(&page_header);
    out.extend_from_slice(&plain_payload);

    let total_chunk_size =
        i64::try_from(page_header.len().saturating_add(plain_payload.len())).unwrap_or(0);
    let footer = encode_parquet_file_metadata(num_rows, data_page_offset, total_chunk_size);
    let footer_len = u32::try_from(footer.len())
        .map_err(|_| ExportError::Serialization("Parquet footer exceeds u32".to_owned()))?;
    out.extend_from_slice(&footer);
    out.extend_from_slice(&footer_len.to_le_bytes());
    out.extend_from_slice(PARQUET_MAGIC);
    Ok(out)
}

fn brand_token(name: &str, fallback: &str, sep: char, lowercase: bool) -> String {
    let mut out = String::with_capacity(name.len());
    let mut need_sep = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(if lowercase {
                ch.to_ascii_lowercase()
            } else {
                ch
            });
            need_sep = false;
        } else if !out.is_empty() && !need_sep {
            out.push(sep);
            need_sep = true;
        }
    }
    if out.ends_with(sep) {
        out.pop();
    }
    if out.is_empty() {
        fallback.to_owned()
    } else {
        out
    }
}

#[must_use]
pub fn generate_splunk_cim_knowledge_objects(identity: &BrandExportIdentity) -> SplunkAppPackage {
    let app_name = format!("TA-{}", identity.namespace);
    let sourcetype_prefix = brand_token(&identity.short_name, &identity.namespace, '_', true);
    let saved_search_prefix = brand_token(&identity.short_name, &identity.namespace, '_', false);
    let sourcetype = format!("{sourcetype_prefix}:ocsf:1.9");
    let props_conf = format!(
        "[{sourcetype}]\nKV_MODE = json\nTIME_PREFIX = \"time\":\nTIME_FORMAT = %s%3N\nFIELDALIAS-dest = resources{{}}.name AS dest\nFIELDALIAS-signature = resources{{}}.rule_id AS signature_id\nFIELDALIAS-dvc = device.uid AS dvc\nFIELDALIAS-vendor = metadata.product.vendor_name AS vendor\nFIELDALIAS-product = metadata.product.name AS vendor_product\n"
    );
    let transforms_conf = format!(
        "[{namespace}_dedup]\nREGEX = \"grdr_dedup_key\":\"([^\"]+)\"\nFORMAT = grdr_dedup_key::$1\n",
        namespace = identity.namespace
    );
    let saved_searches_conf = format!(
        "[{saved_search_prefix}_Finding_Summary]\nsearch = sourcetype=\"{sourcetype}\" | stats latest(activity_id) as latest_activity by metadata.correlation_uid\n"
    );

    SplunkAppPackage {
        app_name,
        props_conf,
        transforms_conf,
        saved_searches_conf,
    }
}

fn write_zstd_block_header(out: &mut Vec<u8>, is_last: bool, block_type: u32, block_size: u32) {
    let last_bit = if is_last { 1_u32 } else { 0_u32 };
    let val = last_bit | ((block_type & 0x3) << 1) | ((block_size & 0x1F_FFFF) << 3);
    let bytes = val.to_le_bytes();
    out.extend_from_slice(bytes.get(..3).unwrap_or(&[0, 0, 0]));
}

fn xxh64(input: &[u8]) -> u64 {
    let len = input.len();
    let mut acc = if len >= 32 {
        let mut v1 = XXH_PRIME1.wrapping_add(XXH_PRIME2);
        let mut v2 = XXH_PRIME2;
        let mut v3 = 0_u64;
        let mut v4 = 0_u64.wrapping_sub(XXH_PRIME1);
        let (chunks, _) = input.as_chunks::<32>();
        for chunk in chunks {
            v1 = xxh64_round(v1, read_u64_le(chunk.get(0..8).unwrap_or(&[])));
            v2 = xxh64_round(v2, read_u64_le(chunk.get(8..16).unwrap_or(&[])));
            v3 = xxh64_round(v3, read_u64_le(chunk.get(16..24).unwrap_or(&[])));
            v4 = xxh64_round(v4, read_u64_le(chunk.get(24..32).unwrap_or(&[])));
        }
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
    } else {
        XXH_PRIME5
    };
    acc = acc.wrapping_add(u64::try_from(len).unwrap_or(0));
    let mut offset = if len >= 32 {
        len.saturating_sub(len % 32)
    } else {
        0
    };
    while offset.saturating_add(8) <= len {
        let k = read_u64_le(input.get(offset..offset.saturating_add(8)).unwrap_or(&[]));
        acc ^= xxh64_round(0, k);
        acc = acc
            .rotate_left(27)
            .wrapping_mul(XXH_PRIME1)
            .wrapping_add(XXH_PRIME4);
        offset = offset.saturating_add(8);
    }
    while offset < len {
        let b = u64::from(*input.get(offset).unwrap_or(&0));
        acc ^= b.wrapping_mul(XXH_PRIME5);
        acc = acc.rotate_left(11).wrapping_mul(XXH_PRIME1);
        offset = offset.saturating_add(1);
    }
    acc ^= acc >> 33;
    acc = acc.wrapping_mul(XXH_PRIME2);
    acc ^= acc >> 29;
    acc = acc.wrapping_mul(XXH_PRIME3);
    acc ^= acc >> 32;
    acc
}

fn xxh64_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(XXH_PRIME2))
        .rotate_left(31)
        .wrapping_mul(XXH_PRIME1)
}

fn read_u64_le(slice: &[u8]) -> u64 {
    let mut arr = [0_u8; 8];
    for (idx, dst) in arr.iter_mut().enumerate() {
        *dst = *slice.get(idx).unwrap_or(&0);
    }
    u64::from_le_bytes(arr)
}

fn encode_parquet_data_page_header(page_bytes: i32, num_values: i32) -> Vec<u8> {
    let mut out = Vec::new();
    // PageHeader field 1 (type=DATA_PAGE=0), field 2 (uncompressed), field 3 (compressed).
    compact_i32_field(&mut out, 1, 0, 0);
    compact_i32_field(&mut out, 2, 1, page_bytes);
    compact_i32_field(&mut out, 3, 2, page_bytes);
    // Field 5: DataPageHeader (delta from field 3 is 2).
    compact_tag(&mut out, 5, 3, 12);
    compact_i32_field(&mut out, 1, 0, num_values);
    compact_i32_field(&mut out, 2, 1, 0);
    compact_i32_field(&mut out, 3, 2, 3);
    compact_i32_field(&mut out, 4, 3, 3);
    out.push(0);
    out.push(0);
    out
}

fn encode_parquet_file_metadata(
    num_rows: i64,
    data_page_offset: i64,
    total_chunk_size: i64,
) -> Vec<u8> {
    let mut out = Vec::new();
    // FileMetaData.version = 1
    compact_i32_field(&mut out, 1, 0, 1);
    // FileMetaData.schema (list<SchemaElement> size 2): root + ocsf_json BYTE_ARRAY
    compact_tag(&mut out, 2, 1, 9);
    compact_list_header(&mut out, 2, 12);
    // Root SchemaElement
    compact_str_field(&mut out, 4, 0, "ocsf13_schema");
    compact_i32_field(&mut out, 5, 4, 1);
    out.push(0);
    // Leaf SchemaElement: type = BYTE_ARRAY (6), repetition = REQUIRED (0), name = "ocsf_json"
    compact_i32_field(&mut out, 1, 0, 6);
    compact_i32_field(&mut out, 3, 1, 0);
    compact_str_field(&mut out, 4, 3, "ocsf_json");
    out.push(0);

    // FileMetaData.num_rows
    compact_i64_field(&mut out, 3, 2, num_rows);
    // FileMetaData.row_groups (list<RowGroup> size 1)
    compact_tag(&mut out, 4, 3, 9);
    compact_list_header(&mut out, 1, 12);
    // RowGroup.columns (list<ColumnChunk> size 1)
    compact_tag(&mut out, 1, 0, 9);
    compact_list_header(&mut out, 1, 12);
    // ColumnChunk.file_offset (field 2) & meta_data (field 3)
    compact_i64_field(&mut out, 2, 0, data_page_offset);
    compact_tag(&mut out, 3, 2, 12);
    compact_i32_field(&mut out, 1, 0, 6);
    compact_tag(&mut out, 2, 1, 9);
    compact_list_header(&mut out, 1, 5);
    compact_varint(0, &mut out);
    compact_tag(&mut out, 3, 2, 9);
    compact_list_header(&mut out, 1, 8);
    compact_str_bytes(b"ocsf_json", &mut out);
    compact_i32_field(&mut out, 4, 3, 0);
    compact_i64_field(&mut out, 5, 4, num_rows);
    compact_i64_field(&mut out, 6, 5, total_chunk_size);
    compact_i64_field(&mut out, 7, 6, total_chunk_size);
    compact_i64_field(&mut out, 9, 7, data_page_offset);
    out.push(0);
    out.push(0);
    compact_i64_field(&mut out, 2, 1, total_chunk_size);
    compact_i64_field(&mut out, 3, 2, num_rows);
    out.push(0);

    compact_str_field(&mut out, 6, 4, "grdr-export");
    out.push(0);
    out
}

fn compact_tag(out: &mut Vec<u8>, field_id: u8, prev_field_id: u8, wire_type: u8) {
    let delta = field_id.saturating_sub(prev_field_id);
    if delta > 0 && delta <= 15 {
        out.push((delta << 4) | (wire_type & 0x0F));
    } else {
        out.push(wire_type & 0x0F);
        compact_varint(zigzag_i64(i64::from(field_id)), out);
    }
}

fn compact_list_header(out: &mut Vec<u8>, len: u8, elem_type: u8) {
    if len < 15 {
        out.push((len << 4) | (elem_type & 0x0F));
    } else {
        out.push(0xF0 | (elem_type & 0x0F));
        compact_varint(u64::from(len), out);
    }
}

fn compact_i32_field(out: &mut Vec<u8>, field_id: u8, prev_id: u8, val: i32) {
    compact_tag(out, field_id, prev_id, 5);
    compact_varint(zigzag_i64(i64::from(val)), out);
}

fn compact_i64_field(out: &mut Vec<u8>, field_id: u8, prev_id: u8, val: i64) {
    compact_tag(out, field_id, prev_id, 6);
    compact_varint(zigzag_i64(val), out);
}

fn compact_str_field(out: &mut Vec<u8>, field_id: u8, prev_id: u8, val: &str) {
    compact_tag(out, field_id, prev_id, 8);
    compact_str_bytes(val.as_bytes(), out);
}

fn compact_str_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    compact_varint(u64::try_from(bytes.len()).unwrap_or(0), out);
    out.extend_from_slice(bytes);
}

fn zigzag_i64(n: i64) -> u64 {
    ((n << 1) ^ (n >> 63)) as u64
}

fn compact_varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let byte = u8::try_from(n & 0x7F).unwrap_or(0);
        n >>= 7;
        if n == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}
