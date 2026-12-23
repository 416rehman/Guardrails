// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The inventory a check-in leaves on a device: the reported lists as they are, or the reported
//! changes merged onto what the server already holds.

use grdr_model::{Device, Inventory, InventoryDelta, is_valid_sha256_hex};
use grdr_schema::limits::LimitsConfig;

fn safe_digest_for_log(raw: &str) -> &str {
    if is_valid_sha256_hex(raw) {
        raw
    } else {
        "<invalid>"
    }
}

pub(super) fn stored_inventory(
    previous: Option<&Device>,
    reported: Inventory,
    delta: Option<&InventoryDelta>,
    limits: &LimitsConfig,
) -> Inventory {
    let Some(delta) = delta else {
        return reported;
    };
    let held = previous.map_or_else(Inventory::default, |device| Inventory {
        agents: device.agents.clone(),
        mcp_servers: device.mcp_servers.clone(),
        artifacts: device.artifacts.clone(),
    });
    match held.apply_delta(reported, delta) {
        Ok(Ok(merged)) if within_caps(&merged, limits) => merged,
        Ok(Ok(_)) => {
            tracing::warn!("inventory delta refused: merged inventory exceeds the device caps");
            held
        }
        Ok(Err(mismatch)) => {
            tracing::warn!(
                claimed = safe_digest_for_log(&mismatch.claimed),
                merged = safe_digest_for_log(&mismatch.merged),
                "inventory delta refused: merged inventory does not match the reported digest"
            );
            held
        }
        Err(err) => {
            tracing::warn!(code = %err.code, "inventory delta refused: {}", err.message);
            held
        }
    }
}

fn within_caps(inventory: &Inventory, limits: &LimitsConfig) -> bool {
    let caps = &limits.model.max_repeated_items;
    let fits = |len: usize, cap: u64| u64::try_from(len).is_ok_and(|len| len <= cap);
    fits(inventory.agents.len(), caps.device_agents)
        && fits(inventory.mcp_servers.len(), caps.device_mcp_servers)
        && fits(inventory.artifacts.len(), caps.device_artifacts)
}
