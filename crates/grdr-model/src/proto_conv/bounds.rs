// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded collection helpers driven by `contracts/limits.toml` for API message converters.

use std::sync::OnceLock;

use grdr_schema::limits::{LimitsConfig, ModelRepeatedItemLimits, load_embedded_limits};

use crate::error::CODE_INVALID_INPUT;

static EMBEDDED_LIMITS: OnceLock<Result<LimitsConfig, String>> = OnceLock::new();

pub(super) fn model_repeated_item_limits() -> Result<&'static ModelRepeatedItemLimits, String> {
    let loaded = EMBEDDED_LIMITS.get_or_init(|| {
        load_embedded_limits()
            .map_err(|e| format!("{CODE_INVALID_INPUT}: invalid embedded limits: {e}"))
    });
    match loaded {
        Ok(cfg) => Ok(&cfg.model.max_repeated_items),
        Err(err) => Err(err.clone()),
    }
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
