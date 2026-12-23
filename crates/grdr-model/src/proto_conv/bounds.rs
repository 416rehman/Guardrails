// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded collection helpers driven by `contracts/limits.toml` for API message converters.

use std::sync::OnceLock;

use grdr_schema::limits::{LimitsConfig, ModelRepeatedItemLimits, load_embedded_limits};

use crate::error::CODE_INVALID_INPUT;

static EMBEDDED_LIMITS: OnceLock<Result<LimitsConfig, String>> = OnceLock::new();

pub(super) fn embedded_limits() -> Result<&'static LimitsConfig, String> {
    let loaded = EMBEDDED_LIMITS.get_or_init(|| {
        load_embedded_limits()
            .map_err(|e| format!("{CODE_INVALID_INPUT}: invalid embedded limits: {e}"))
    });
    match loaded {
        Ok(cfg) => Ok(cfg),
        Err(err) => Err(err.clone()),
    }
}

pub(super) fn model_repeated_item_limits() -> Result<&'static ModelRepeatedItemLimits, String> {
    Ok(&embedded_limits()?.model.max_repeated_items)
}

pub(super) fn check_list_len(len: usize, max_items: u64, field: &str) -> Result<usize, String> {
    let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
    if len_u64 > max_items {
        return Err(format!(
            "{CODE_INVALID_INPUT}: `{field}` list length {len} exceeds limit {max_items}"
        ));
    }
    Ok(len)
}

/// Validate the incoming iterator length against `max_items` before allocating the output vector.
pub fn capped_collect<I, T, U, F>(
    items: I,
    max_items: u64,
    field: &str,
    mut convert: F,
) -> Result<Vec<U>, String>
where
    I: IntoIterator<Item = T>,
    I::IntoIter: ExactSizeIterator,
    F: FnMut(T) -> Result<U, String>,
{
    let iter = items.into_iter();
    let len = check_list_len(iter.len(), max_items, field)?;
    let mut out = Vec::with_capacity(len);
    for item in iter {
        out.push(convert(item)?);
    }
    Ok(out)
}

pub(super) fn check_embedded_list_len(
    len: usize,
    select: impl FnOnce(&ModelRepeatedItemLimits) -> u64,
    field: &str,
) -> Result<usize, String> {
    let limits = model_repeated_item_limits()?;
    check_list_len(len, select(limits), field)
}

pub(super) fn capped_collect_from_embedded<I, T, U, F>(
    items: I,
    select: impl FnOnce(&ModelRepeatedItemLimits) -> u64,
    field: &str,
    convert: F,
) -> Result<Vec<U>, String>
where
    I: IntoIterator<Item = T>,
    I::IntoIter: ExactSizeIterator,
    F: FnMut(T) -> Result<U, String>,
{
    let limits = model_repeated_item_limits()?;
    capped_collect(items, select(limits), field, convert)
}

pub(super) fn detect_id_max_bytes() -> Result<usize, String> {
    let loaded = EMBEDDED_LIMITS.get_or_init(|| {
        load_embedded_limits()
            .map_err(|e| format!("{CODE_INVALID_INPUT}: invalid embedded limits: {e}"))
    });
    match loaded {
        Ok(cfg) => Ok(cfg.server.detect.max_id_bytes),
        Err(err) => Err(err.clone()),
    }
}

/// True when `id` is non-empty, within `max_bytes`, and uses only safe identifier characters.
#[must_use]
pub fn is_valid_event_id(id: &str, max_bytes: usize) -> bool {
    !id.is_empty()
        && id.len() <= max_bytes
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

pub(super) fn validate_optional_event_id(id: &str, field: &str) -> Result<(), String> {
    if id.is_empty() {
        return Ok(());
    }
    let max_bytes = detect_id_max_bytes()?;
    if !is_valid_event_id(id, max_bytes) {
        return Err(format!(
            "{CODE_INVALID_INPUT}: `{field}` exceeds {max_bytes} bytes or contains disallowed characters"
        ));
    }
    Ok(())
}

/// Server certificate pins from a message: bounded by `server_tls_pins`, each a valid SHA-256 hex
/// hash, returned in lowercase without duplicates and in the order given.
pub fn proto_to_spki_pins(pins: Vec<String>) -> Result<Vec<String>, String> {
    check_embedded_list_len(pins.len(), |l| l.server_tls_pins, "tls_pins")?;
    let mut out: Vec<String> = Vec::with_capacity(pins.len());
    for raw in &pins {
        let pin = crate::enrolment::canonical_spki_pin(raw).ok_or_else(|| {
            format!("{CODE_INVALID_INPUT}: `tls_pins` entries must be 64 hex characters")
        })?;
        if !out.contains(&pin) {
            out.push(pin);
        }
    }
    Ok(out)
}

/// Containment bounds from `[model.max_repeated_items]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainmentLimits {
    pub max_records: usize,
    pub max_request_acks: usize,
    pub max_record_acks: usize,
    pub max_id_bytes: usize,
}

/// Loads containment bounds from `[model.max_repeated_items]`.
pub fn containment_limits() -> Result<ContainmentLimits, String> {
    let limits = model_repeated_item_limits()?;
    Ok(ContainmentLimits {
        max_records: usize::try_from(limits.containment_records).unwrap_or(usize::MAX),
        max_request_acks: usize::try_from(limits.containment_acks).unwrap_or(usize::MAX),
        max_record_acks: usize::try_from(limits.containment_record_acks).unwrap_or(usize::MAX),
        max_id_bytes: usize::try_from(limits.containment_id_bytes).unwrap_or(usize::MAX),
    })
}
