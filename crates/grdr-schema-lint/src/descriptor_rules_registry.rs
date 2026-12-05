// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Field registry options (`SL14`): no person field is grouped, ranked or sorted in an
//! analytics message, and no content field is filtered, sorted, grouped or faceted.

use grdr_proto::descriptor::{
    FieldDescriptor, MessageDescriptor, ResolvedOptionsExtension, read_varint_option,
};

use crate::LintError;
use crate::LintFinding;
use crate::descriptor_env::lint_err;

struct RegistryOptions {
    filterable: bool,
    sortable: bool,
    groupable: bool,
    facet: bool,
    bubbleup: bool,
    rollup: bool,
}

fn option_set(field: &FieldDescriptor, tag: i32, file: &str) -> Result<bool, LintError> {
    read_varint_option(&field.raw_options, tag)
        .map(|value| value.is_some_and(|v| v != 0))
        .map_err(|e| LintError::ProtoViolation {
            file: file.to_owned(),
            detail: e.to_string(),
        })
}

fn registry_options(
    field: &FieldDescriptor,
    ext: &ResolvedOptionsExtension,
    file: &str,
) -> Result<RegistryOptions, LintError> {
    Ok(RegistryOptions {
        filterable: option_set(field, ext.field_filterable_tag, file)?,
        sortable: option_set(field, ext.field_sortable_tag, file)?,
        groupable: option_set(field, ext.field_groupable_tag, file)?,
        facet: option_set(field, ext.field_facet_tag, file)?,
        bubbleup: option_set(field, ext.field_bubbleup_tag, file)?,
        rollup: option_set(field, ext.field_rollup_tag, file)?,
    })
}

/// An analytics message is one whose fields can be grouped: its rows are counted, so a
/// person field in it must never become a key or an order.
fn is_analytics_message(
    msg: &MessageDescriptor,
    ext: &ResolvedOptionsExtension,
    file: &str,
) -> Result<bool, LintError> {
    for field in &msg.fields {
        if option_set(field, ext.field_groupable_tag, file)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn check_registry_options(
    file: &str,
    msg: &MessageDescriptor,
    field: &FieldDescriptor,
    field_path: &str,
    data_class: &str,
    ext: &ResolvedOptionsExtension,
    findings: &mut Vec<LintFinding>,
) -> Result<(), LintError> {
    let opts = registry_options(field, ext, file)?;
    match data_class {
        "identifier" => {
            if opts.groupable || opts.bubbleup || opts.facet || opts.rollup {
                findings.push(lint_err(
                    "GRDR-LINT-0002",
                    field_path,
                    "SL14: person (identifier) fields cannot be groupable, bubbleup, facet or rollup keys",
                ));
            }
            if opts.sortable && is_analytics_message(msg, ext, file)? {
                findings.push(lint_err(
                    "GRDR-LINT-0002",
                    field_path,
                    "SL14: person (identifier) fields cannot be sortable in a message with groupable fields",
                ));
            }
        }
        "content"
            if opts.filterable
                || opts.sortable
                || opts.groupable
                || opts.facet
                || opts.bubbleup
                || opts.rollup =>
        {
            findings.push(lint_err(
                "GRDR-LINT-0002",
                field_path,
                "SL14: content fields cannot be filterable, sortable, groupable, facet, bubbleup or rollup",
            ));
        }
        _ => {}
    }
    Ok(())
}
