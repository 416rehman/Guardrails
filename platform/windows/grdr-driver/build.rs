// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Generates the driver's brand, limit and seed-floor constants and renders the install file
//! from the repository's data: `contracts/interface/brand/brand.toml`, `contracts/limits.toml`
//! and `packs/lists/protected-paths.yaml`.

use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use grdr_windows_wire::driver_inf::{InfTemplateParams, render_driver_inf};
use grdr_windows_wire::driver_wire::{
    DRIVER_FLOOR_PATTERN_MAX_BYTES, DRIVER_FLOOR_PATTERNS_CAP, DRIVER_MAX_PAYLOAD_LEN,
    DRIVER_TRACKED_PIDS_CAP, validate_driver_altitude_str,
};
use toml::{Table, Value};

/// The protected-path lists whose entries seed the kernel floor before the daemon connects.
const SEED_LISTS: &[&str] = &["private_key_contains", "cred_store_contains"];
/// Seed slots kept for the product's own data and program directories.
const SELF_PROTECT_SEEDS: usize = 2;

type BuildResult<T> = Result<T, Box<dyn Error>>;

fn main() -> BuildResult<()> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let repo_root = manifest_dir
        .ancestors()
        .nth(3)
        .ok_or("cannot locate the repository root from CARGO_MANIFEST_DIR")?;
    let brand_path = repo_root.join("contracts/interface/brand/brand.toml");
    let limits_path = repo_root.join("contracts/limits.toml");
    let lists_path = repo_root.join("packs/lists/protected-paths.yaml");
    let inf_template_path = manifest_dir.join("grdr_driver.inf.in");
    for path in [&brand_path, &limits_path, &lists_path, &inf_template_path] {
        println!("cargo:rerun-if-changed={}", path.display());
    }

    let brand = read_table(&brand_path)?;
    let limits = read_table(&limits_path)?;
    let identity = section(&brand, &["identity"])?;
    let os_identity = section(&brand, &["os_identity"])?;
    let sensor = section(&limits, &["endpoint", "windows_sensor"])?;

    let namespace = string(identity, "namespace")?;
    let product_name = string(identity, "product_name")?;
    let publisher = string(identity, "publisher")?;
    let service_prefix = string(os_identity, "windows_service_prefix")?;
    let program_dir = string(os_identity, "windows_program_dir")?;
    let data_dir = string(os_identity, "windows_data_dir")?;
    let altitude_str = string(os_identity, "windows_driver_altitude")?;
    let altitude = validate_driver_altitude_str(altitude_str)
        .map_err(|err| format!("invalid windows_driver_altitude `{altitude_str}`: {err}"))?;

    let reply_deadline_ms: u32 = integer(sensor, "driver_reply_deadline_ms")?;
    let reply_deadline_max_ms: u32 = integer(sensor, "driver_reply_deadline_max_ms")?;
    let clean_uptime_reset_s: u64 = integer(sensor, "driver_clean_uptime_reset_s")?;
    let max_early_bugchecks: u32 = integer(sensor, "driver_max_early_bugchecks")?;
    if reply_deadline_ms == 0 || reply_deadline_ms > reply_deadline_max_ms {
        return Err("driver_reply_deadline_ms must be in 1..=driver_reply_deadline_max_ms".into());
    }
    expect_wire_cap(sensor, "driver_tracked_pids_max", DRIVER_TRACKED_PIDS_CAP)?;
    expect_wire_cap(
        sensor,
        "driver_floor_patterns_max",
        DRIVER_FLOOR_PATTERNS_CAP,
    )?;
    expect_wire_cap(
        sensor,
        "driver_floor_pattern_max_chars",
        DRIVER_FLOOR_PATTERN_MAX_BYTES,
    )?;
    expect_wire_cap(
        sensor,
        "driver_max_payload_bytes",
        usize::try_from(DRIVER_MAX_PAYLOAD_LEN)?,
    )?;

    let seeds = seed_patterns(&fs::read_to_string(&lists_path)?)?;

    let ns_cap = capitalize_ascii(namespace);
    let port_name = format!(r"\{ns_cap}DriverPort");
    let service_name = format!("{service_prefix}-driver");
    let rendered_inf = render_driver_inf(
        &fs::read_to_string(&inf_template_path)?,
        &InfTemplateParams {
            manufacturer_name: publisher,
            service_name: &service_name,
            service_description: &format!("{product_name} Optional Kernel Filter Driver"),
            default_instance: &format!("{ns_cap}Instance"),
            instance_altitude: altitude_str,
            disk_name: &format!("{product_name} Driver Installation Disk"),
            driver_binary: &format!("{service_prefix}_driver.sys"),
            catalog_file: &format!("{service_prefix}_driver.cat"),
        },
    )
    .map_err(|err| format!("cannot render grdr_driver.inf.in: {err}"))?;

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(out_dir.join("grdr_driver.inf"), rendered_inf.as_bytes())?;

    let port_utf16: Vec<u16> = port_name.encode_utf16().chain([0]).collect();
    let mut generated = String::new();
    writeln!(
        generated,
        "pub const BRAND_NAMESPACE: &str = {namespace:?};"
    )?;
    writeln!(generated, "pub const BRAND_DATA_DIR: &str = {data_dir:?};")?;
    writeln!(
        generated,
        "pub const BRAND_PROGRAM_DIR: &str = {program_dir:?};"
    )?;
    writeln!(
        generated,
        "pub const SERVICE_NAME: &str = {service_name:?};"
    )?;
    writeln!(generated, "pub const PORT_NAME: &str = {port_name:?};")?;
    writeln!(
        generated,
        "pub const PORT_NAME_UTF16: &[u16] = &{port_utf16:?};"
    )?;
    writeln!(generated, "pub const DRIVER_ALTITUDE: u32 = {altitude};")?;
    writeln!(
        generated,
        "pub const DRIVER_ALTITUDE_STR: &str = {altitude_str:?};"
    )?;
    writeln!(
        generated,
        "pub const REPLY_DEADLINE_MS: u32 = {reply_deadline_ms};"
    )?;
    writeln!(
        generated,
        "pub const REPLY_DEADLINE_MAX_MS: u32 = {reply_deadline_max_ms};"
    )?;
    writeln!(
        generated,
        "pub const CLEAN_UPTIME_RESET_S: u64 = {clean_uptime_reset_s};"
    )?;
    writeln!(
        generated,
        "pub const MAX_EARLY_BUGCHECKS: u32 = {max_early_bugchecks};"
    )?;
    writeln!(
        generated,
        "pub const FLOOR_SEED_PATTERNS: &[&str] = &{seeds:?};"
    )?;
    writeln!(
        generated,
        "pub const RENDERED_INF: &str = {rendered_inf:?};"
    )?;
    fs::write(out_dir.join("brand_limits.rs"), generated.as_bytes())?;

    #[cfg(feature = "wdk")]
    {
        wdk_build::configure_wdk_binary_build()?;
        println!("cargo:rustc-link-lib=FltMgr");
        println!("cargo:rustc-link-lib=fwpkclnt");
        println!("cargo:rustc-link-arg=/INTEGRITYCHECK");
    }

    Ok(())
}

fn read_table(path: &Path) -> BuildResult<Table> {
    let src = fs::read_to_string(path)?;
    src.parse::<Table>()
        .map_err(|err| format!("cannot parse {}: {err}", path.display()).into())
}

fn section<'a>(table: &'a Table, keys: &[&str]) -> BuildResult<&'a Table> {
    keys.iter().try_fold(table, |current, key| {
        current
            .get(*key)
            .and_then(Value::as_table)
            .ok_or_else(|| format!("missing table `{}`", keys.join(".")).into())
    })
}

fn string<'a>(table: &'a Table, key: &str) -> BuildResult<&'a str> {
    table
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string key `{key}`").into())
}

fn integer<T: TryFrom<i64>>(table: &Table, key: &str) -> BuildResult<T> {
    let raw = table
        .get(key)
        .and_then(Value::as_integer)
        .ok_or_else(|| format!("missing integer key `{key}`"))?;
    T::try_from(raw).map_err(|_| format!("`{key}` = {raw} is out of range").into())
}

/// The limit must equal the fixed capacity compiled into the wire protocol.
fn expect_wire_cap(table: &Table, key: &str, wire_cap: usize) -> BuildResult<()> {
    let limit: usize = integer(table, key)?;
    if limit == wire_cap {
        Ok(())
    } else {
        Err(format!("`{key}` ({limit}) disagrees with the wire capacity ({wire_cap})").into())
    }
}

/// Reads the `SEED_LISTS` entries from the `grdr.policy-lists.v1` file, whose lists are flat
/// sequences of quoted strings under `lists:`.
fn seed_patterns(yaml: &str) -> BuildResult<Vec<String>> {
    let mut seeds = Vec::new();
    let mut in_seed_list = false;
    for line in yaml.lines() {
        let trimmed = line.trim();
        if let Some(item) = trimmed.strip_prefix("- ") {
            if in_seed_list {
                let value = item
                    .strip_prefix('"')
                    .and_then(|rest| rest.strip_suffix('"'))
                    .ok_or_else(|| format!("seed entry `{item}` must be a quoted string"))?;
                seeds.push(value.to_owned());
            }
        } else if let Some(name) = trimmed.strip_suffix(':') {
            in_seed_list = SEED_LISTS.contains(&name);
        }
    }
    let fits = seeds.len().checked_add(SELF_PROTECT_SEEDS) <= Some(DRIVER_FLOOR_PATTERNS_CAP);
    if seeds.is_empty() || !fits {
        return Err(format!(
            "{} seed patterns from {SEED_LISTS:?} must be 1..={}",
            seeds.len(),
            DRIVER_FLOOR_PATTERNS_CAP.saturating_sub(SELF_PROTECT_SEEDS)
        )
        .into());
    }
    if let Some(long) = seeds
        .iter()
        .find(|s| s.len() > DRIVER_FLOOR_PATTERN_MAX_BYTES)
    {
        return Err(format!("seed pattern `{long}` exceeds the floor pattern size").into());
    }
    Ok(seeds)
}

fn capitalize_ascii(raw: &str) -> String {
    let mut chars = raw.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_ascii_uppercase().to_string() + chars.as_str()
    })
}
