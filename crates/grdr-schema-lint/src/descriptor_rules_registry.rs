// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Field registry options (`SL14`): no person field is grouped, ranked or sorted in an
//! analytics message, and no content field is filtered, sorted, grouped or faceted.

use std::collections::BTreeSet;

use grdr_proto::descriptor::{
    FieldDescriptor, MessageDescriptor, ResolvedOptionsExtension, read_varint_option,
};

use crate::LintError;
use crate::LintFinding;
use crate::descriptor_env::lint_err;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RegistryOption {
    Filterable,
    Sortable,
    Groupable,
    Facet,
    Bubbleup,
    Rollup,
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
) -> Result<BTreeSet<RegistryOption>, LintError> {
    let pairs = [
        (RegistryOption::Filterable, ext.field_filterable_tag),
        (RegistryOption::Sortable, ext.field_sortable_tag),
        (RegistryOption::Groupable, ext.field_groupable_tag),
        (RegistryOption::Facet, ext.field_facet_tag),
        (RegistryOption::Bubbleup, ext.field_bubbleup_tag),
        (RegistryOption::Rollup, ext.field_rollup_tag),
    ];
    let mut set = BTreeSet::new();
    for (opt, tag) in pairs {
        if option_set(field, tag, file)? {
            set.insert(opt);
        }
    }
    Ok(set)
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
            if [
                RegistryOption::Groupable,
                RegistryOption::Bubbleup,
                RegistryOption::Facet,
                RegistryOption::Rollup,
            ]
            .iter()
            .any(|opt| opts.contains(opt))
            {
                findings.push(lint_err(
                    "GRDR-LINT-0002",
                    field_path,
                    "SL14: person (identifier) fields cannot be groupable, bubbleup, facet or rollup keys",
                ));
            }
            if opts.contains(&RegistryOption::Sortable) && is_analytics_message(msg, ext, file)? {
                findings.push(lint_err(
                    "GRDR-LINT-0002",
                    field_path,
                    "SL14: person (identifier) fields cannot be sortable in a message with groupable fields",
                ));
            }
        }
        "content" if !opts.is_empty() => {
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
