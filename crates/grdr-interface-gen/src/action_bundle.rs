// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Loads the action and entity registries with everything their rows may name.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use grdr_schema::special_actions::special_actions_manifest;

use crate::action_loader::parse_action_sources;
use crate::action_methods::MethodCatalogue;
use crate::action_model::{ACTIONS_FILE, ActionRegistry};
use crate::action_tree::build_action_registry;
use crate::action_validate::{ActionRefs, fail};
use crate::loader_extra::{ensure_not_symlink, opt_str, opt_table_array, parse_toml_file};
use crate::model::{GenError, IconSpec, MessageSpec, PresentationSpec, ShortcutSpec};
use crate::route_model::RouteTree;

const PATTERNS_FILE: &str = "patterns.toml";

fn read_text(path: &Path) -> Result<String, GenError> {
    ensure_not_symlink(path, "contracts/interface")?;
    fs::read_to_string(path).map_err(|source| GenError::Io {
        path: path.to_path_buf(),
        source,
    })
}

pub fn load_action_registry(
    iface: &Path,
    icons: &[IconSpec],
    messages: &[MessageSpec],
    presentations: &[PresentationSpec],
    tree: &RouteTree,
    shortcuts: &[ShortcutSpec],
) -> Result<ActionRegistry, GenError> {
    let sources = parse_action_sources(
        &read_text(&iface.join("actions.toml"))?,
        &read_text(&iface.join("entities.toml"))?,
    )?;
    let icon_keys: BTreeSet<&str> = icons.iter().map(|i| i.key.as_str()).collect();
    let message_keys: BTreeSet<&str> = messages.iter().map(|m| m.id.as_str()).collect();
    let mut enums: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for p in presentations {
        enums
            .entry(p.enum_name.as_str())
            .or_default()
            .insert(p.value.as_str());
    }
    let patterns_doc = parse_toml_file(&iface.join(PATTERNS_FILE))?;
    let patterns: BTreeSet<String> = opt_table_array(&patterns_doc, "pattern")
        .into_iter()
        .filter_map(|t| opt_str(t, "id"))
        .collect();
    let pattern_ids: BTreeSet<&str> = patterns.iter().map(String::as_str).collect();
    let manifest = special_actions_manifest().map_err(|e| fail(ACTIONS_FILE, e.to_string()))?;
    let special: BTreeSet<&str> = manifest
        .actions
        .iter()
        .map(|a| a.rule_id.as_str())
        .collect();
    let methods = MethodCatalogue::embedded()?;
    build_action_registry(
        sources,
        shortcuts,
        &ActionRefs {
            icons: &icon_keys,
            messages: &message_keys,
            enums: &enums,
            patterns: &pattern_ids,
            special: &special,
            methods: &methods,
            tree,
        },
    )
}
