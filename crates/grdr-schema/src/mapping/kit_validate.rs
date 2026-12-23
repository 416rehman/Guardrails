// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Load-time rules for the `kit` section. A manifest that breaks one does not load, so a kit
//! binding can neither write a verdict nor read a field outside the class it belongs to.

use super::error::{MappingError, invalid};
use super::kit_source::KitSource;
use super::kit_types::{KitBindings, KitEventMapping, KitMapping};
use crate::registry::REGISTERED_FIELDS;

const KIT_EVENT_PREFIX: &str = "grdr.kit.v1alpha1.KitEvent.";
const ENVELOPE_ARM: &str = "envelope";
const IDENTITY_ARM: &str = "identity";
const UNMAPPED_ROOT: &str = "unmapped";
const LIST_MARKER: &str = "[]";

/// Attributes the kit never writes: the kit emits no verdicts, so no security-control outcome and
/// no decision object may appear, whether at the top of the event or under `unmapped`.
const VERDICT_ROOTS: [&[&str]; 7] = [
    &["security_control"],
    &["disposition"],
    &["disposition_id"],
    &["action"],
    &["action_id"],
    &["policy"],
    &["adr", "decision"],
];

/// Attributes the mapper writes from the entry's class, so a binding cannot disagree with them.
const MAPPER_OWNED: [&str; 11] = [
    "class_uid",
    "class_name",
    "category_uid",
    "category_name",
    "activity_id",
    "activity_name",
    "type_uid",
    "type_name",
    "metadata.version",
    "metadata.product.vendor_name",
    "metadata.profiles",
];

/// The wire names of the kit event payloads, from the field registry.
pub fn kit_payload_arms() -> Vec<&'static str> {
    REGISTERED_FIELDS
        .iter()
        .filter_map(|field| field.path.strip_prefix(KIT_EVENT_PREFIX))
        .filter(|name| *name != ENVELOPE_ARM && *name != IDENTITY_ARM)
        .collect()
}

pub(super) fn validate(kit: &KitMapping) -> Result<(), MappingError> {
    if kit.events.is_empty() {
        return Err(invalid("kit section has no events"));
    }
    for (group, bindings) in &kit.binding_groups {
        check_bindings(&format!("group `{group}`"), bindings, kit)?;
    }
    let arms = kit_payload_arms();
    for (arm, entry) in &kit.events {
        if !arms.contains(&arm.as_str()) {
            return Err(invalid(format!("kit event `{arm}` is not a kit payload")));
        }
        check_entry(arm, entry, kit)?;
    }
    Ok(())
}

fn check_entry(arm: &str, entry: &KitEventMapping, kit: &KitMapping) -> Result<(), MappingError> {
    let owner = format!("event `{arm}`");
    check_use(&owner, arm, &entry.groups, &entry.field_bindings, kit)?;
    for variant in &entry.variants {
        check_use(&owner, arm, &variant.groups, &variant.field_bindings, kit)?;
        check_arm(&owner, variant.when.field().payload_arm(), arm)?;
    }
    Ok(())
}

/// Checks the bindings an entry or variant applies: its own and those of its groups.
fn check_use(
    owner: &str,
    arm: &str,
    groups: &[String],
    own: &KitBindings,
    kit: &KitMapping,
) -> Result<(), MappingError> {
    check_bindings(owner, own, kit)?;
    for (destination, source) in own {
        check_sources(owner, destination, source, arm)?;
    }
    for name in groups {
        let bindings = kit
            .binding_groups
            .get(name)
            .ok_or_else(|| invalid(format!("{owner} uses unknown binding group `{name}`")))?;
        for (destination, source) in bindings {
            check_sources(&format!("{owner} group `{name}`"), destination, source, arm)?;
        }
    }
    Ok(())
}

fn check_bindings(
    owner: &str,
    bindings: &KitBindings,
    kit: &KitMapping,
) -> Result<(), MappingError> {
    for (destination, source) in bindings {
        check_destination(owner, destination)?;
        if let Some(table) = source.lookup_table()
            && !kit.value_tables.contains_key(table)
        {
            return Err(invalid(format!(
                "{owner} binding `{destination}` names unknown value table `{table}`"
            )));
        }
    }
    Ok(())
}

fn check_sources(
    owner: &str,
    destination: &str,
    source: &KitSource,
    arm: &str,
) -> Result<(), MappingError> {
    source.paths().iter().try_for_each(|path| {
        check_arm(
            &format!("{owner} binding `{destination}`"),
            path.payload_arm(),
            arm,
        )
    })
}

fn check_arm(owner: &str, read: Option<&str>, own: &str) -> Result<(), MappingError> {
    match read {
        Some(read) if read != own => Err(invalid(format!(
            "{owner} reads `{read}`, which is not a field of its own class `{own}`"
        ))),
        _ => Ok(()),
    }
}

fn check_destination(owner: &str, destination: &str) -> Result<(), MappingError> {
    let segments = destination_segments(destination);
    if segments.iter().any(|segment| segment.is_empty()) {
        return Err(invalid(format!(
            "kit `{owner}` has a malformed destination `{destination}`"
        )));
    }
    if MAPPER_OWNED.contains(&destination) {
        return Err(invalid(format!(
            "kit `{owner}` binds `{destination}`, which the mapper writes from the class"
        )));
    }
    let visible = match segments.split_first() {
        Some((first, rest)) if *first == UNMAPPED_ROOT => rest,
        _ => segments.as_slice(),
    };
    if VERDICT_ROOTS.iter().any(|root| visible.starts_with(root)) {
        return Err(invalid(format!(
            "kit `{owner}` binds `{destination}`, a verdict attribute; the kit emits no verdicts"
        )));
    }
    Ok(())
}

fn destination_segments(destination: &str) -> Vec<&str> {
    destination
        .split('.')
        .map(|segment| segment.strip_suffix(LIST_MARKER).unwrap_or(segment))
        .collect()
}
