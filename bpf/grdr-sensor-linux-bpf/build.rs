// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Writes the map and ring capacities of the object from `contracts/limits.toml`, so a bound has
//! one home and the object cannot carry a stale number.

use std::{env, fs, path::PathBuf};

const LIMITS_FILE: &str = "../../contracts/limits.toml";
const SECTION: &str = "[endpoint.linux_sensor]";

const CAPACITIES: [(&str, &str); 9] = [
    ("dns_map_max_entries", "DNS_MAP_MAX_ENTRIES"),
    ("expectation_map_max_entries", "EXPECTATION_MAP_MAX_ENTRIES"),
    (
        "protected_inodes_max_entries",
        "PROTECTED_INODES_MAX_ENTRIES",
    ),
    ("proc_lineage_max_entries", "PROC_LINEAGE_MAX_ENTRIES"),
    (
        "net_scope_policy_max_entries",
        "NET_SCOPE_POLICY_MAX_ENTRIES",
    ),
    ("broker_sockets_max_entries", "BROKER_SOCKETS_MAX_ENTRIES"),
    ("self_protect_max_entries", "SELF_PROTECT_MAX_ENTRIES"),
    ("session_cgroups_max_entries", "SESSION_CGROUPS_MAX_ENTRIES"),
    ("ringbuf_size_per_cpu_bytes", "RINGBUF_SIZE_PER_CPU_BYTES"),
];

fn main() -> Result<(), String> {
    println!("cargo:rerun-if-changed={LIMITS_FILE}");
    println!("cargo:rerun-if-changed=build.rs");
    let source = fs::read_to_string(LIMITS_FILE).map_err(|err| format!("{LIMITS_FILE}: {err}"))?;
    let section: Vec<&str> = source
        .lines()
        .skip_while(|line| line.trim() != SECTION)
        .skip(1)
        .take_while(|line| !line.trim_start().starts_with('['))
        .collect();
    let mut generated = String::new();
    for (key, constant) in CAPACITIES {
        let value = section
            .iter()
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| name.trim() == key)
            .map(|(_, value)| value.trim().replace('_', ""))
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| format!("{LIMITS_FILE}: {SECTION} has no u32 `{key}`"))?;
        generated.push_str(&format!("pub const {constant}: u32 = {value};\n"));
    }
    let out = PathBuf::from(env::var("OUT_DIR").map_err(|err| err.to_string())?);
    fs::write(out.join("limits.rs"), generated).map_err(|err| err.to_string())
}
