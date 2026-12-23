// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Hook-only dry-run preview formatter scoped to the manifest's `hook.root_key`.

use serde_json::{Map, Value, json};

use crate::catalogue::AgentManifest;
use crate::install_entries::{build_entry_for_manifest, hook_root_key};

pub(crate) fn format_dry_run_preview(
    manifest: &AgentManifest,
    hook_command: &str,
    added_events: &[String],
    include_version: bool,
) -> Result<String, String> {
    let mut root = Map::new();
    if include_version && let Some(ver) = manifest.hook.version_field {
        root.insert("version".into(), json!(ver));
    }
    let mut hooks = Map::new();
    for event in added_events {
        hooks.insert(
            event.clone(),
            Value::Array(vec![build_entry_for_manifest(
                manifest,
                hook_command,
                event,
            )]),
        );
    }
    root.insert(hook_root_key(manifest).into(), Value::Object(hooks));
    let serialized = serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|e| format!("failed serializing hook preview: {e}"))?;
    Ok(format!("{serialized}\n"))
}
