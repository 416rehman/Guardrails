// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Strict P7 `pack.toml` loading and sorted pack file collection for detection packs.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use grdr_schema::DataClass;

use crate::analyze::pack_io::{
    collect_pack_yaml_files, detections_max_bytes, read_bounded_regular_text, safe_pack_child_path,
};
use crate::detect::types::{DeploymentScope, DetectError};

const MAX_PACK_TOML_BYTES: u64 = 65_536;
const DETECTION_PACK_KIND: &str = "detection";
pub(crate) const MAPPING_PACK_KINDS: &[&str] = &["mapping", "intel"];
pub(crate) const SIGNABLE_PACK_KINDS: &[&str] = &["detection", "mapping", "intel"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionPackManifest {
    pub id: String,
    pub version: String,
    pub kind: String,
    pub declared_reads: BTreeSet<String>,
}

/// One `[[reads]]` entry; `data_class` and `placement` are validated by their enums.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRead {
    path: String,
    #[serde(rename = "data_class")]
    _data_class: DataClass,
    #[serde(rename = "placement")]
    _placement: Option<DeploymentScope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    id: String,
    version: String,
    kind: String,
    per_person_scoring: bool,
    #[serde(default)]
    commands: Vec<toml::Value>,
    #[serde(default)]
    executables: Vec<toml::Value>,
    #[serde(default)]
    urls: Vec<toml::Value>,
    #[serde(default)]
    env_vars_to_set: Vec<toml::Value>,
    #[serde(default)]
    mcp_servers_to_start: Vec<toml::Value>,
    #[serde(default)]
    evidence_queries: Vec<toml::Value>,
    #[serde(default)]
    rule_snippets: Vec<toml::Value>,
    #[serde(default)]
    reads: Vec<RawRead>,
}

/// Parses and validates a detection pack's `pack.toml` strictly under P7 rules.
pub fn parse_detection_pack_toml(raw: &str) -> Result<DetectionPackManifest, DetectError> {
    parse_pack_toml_with_kinds(raw, &[DETECTION_PACK_KIND])
}

/// Parses and validates a signed mapping pack's `pack.toml` strictly under P7 rules.
pub(crate) fn parse_mapping_pack_toml(raw: &str) -> Result<DetectionPackManifest, DetectError> {
    parse_pack_toml_with_kinds(raw, MAPPING_PACK_KINDS)
}

/// Parses and validates a `pack.toml` against an explicit list of permitted pack kinds.
pub(crate) fn parse_pack_toml_with_kinds(
    raw: &str,
    allowed_kinds: &[&str],
) -> Result<DetectionPackManifest, DetectError> {
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_PACK_TOML_BYTES {
        return Err(invalid("pack.toml exceeds byte limit"));
    }
    let parsed: RawManifest =
        toml::from_str(raw).map_err(|e| invalid(&format!("invalid pack.toml: {e}")))?;
    if parsed.per_person_scoring {
        return Err(invalid("pack.toml must set `per_person_scoring = false`"));
    }
    // A pack declares data, never anything to run or fetch (P7).
    let must_be_empty = [
        ("commands", parsed.commands.len()),
        ("executables", parsed.executables.len()),
        ("urls", parsed.urls.len()),
        ("env_vars_to_set", parsed.env_vars_to_set.len()),
        ("mcp_servers_to_start", parsed.mcp_servers_to_start.len()),
        ("evidence_queries", parsed.evidence_queries.len()),
        ("rule_snippets", parsed.rule_snippets.len()),
    ];
    if let Some((key, _)) = must_be_empty.into_iter().find(|(_, len)| *len > 0) {
        return Err(invalid(&format!(
            "P7 violation: `{key}` in pack.toml must be empty `[]`"
        )));
    }
    require_plain_text("id", &parsed.id)?;
    require_plain_text("version", &parsed.version)?;
    if !allowed_kinds.contains(&parsed.kind.as_str()) {
        return Err(invalid(&format!(
            "pack.toml `kind = \"{}\"` is not allowed (expected one of {})",
            parsed.kind,
            allowed_kinds.join(", ")
        )));
    }
    let mut declared_reads = BTreeSet::new();
    for read in parsed.reads {
        require_plain_text("reads.path", &read.path)?;
        if !declared_reads.insert(read.path.clone()) {
            return Err(invalid(&format!(
                "duplicate [[reads]] path `{}` in pack.toml",
                read.path
            )));
        }
    }
    Ok(DetectionPackManifest {
        id: parsed.id,
        version: parsed.version,
        kind: parsed.kind,
        declared_reads,
    })
}

fn invalid(message: &str) -> DetectError {
    DetectError::InvalidRule(message.to_owned())
}

fn require_plain_text(key: &str, value: &str) -> Result<(), DetectError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(invalid(&format!(
            "`{key}` in pack.toml must be non-empty text without control characters"
        )));
    }
    Ok(())
}

/// Reads and parses `pack.toml` from a detection pack directory safely without following symlinks.
pub fn load_detection_pack_manifest(pack_dir: &Path) -> Result<DetectionPackManifest, DetectError> {
    let path = safe_pack_child_path(pack_dir, "pack.toml").map_err(DetectError::ResponseBreaker)?;
    let raw = read_bounded_regular_text(&path, MAX_PACK_TOML_BYTES)
        .map_err(DetectError::ResponseBreaker)?;
    parse_detection_pack_toml(&raw)
}

/// Recursively collects sorted regular `.yaml` files inside a pack subdirectory (`rules` or `tests`).
pub fn collect_sorted_pack_yaml_files(
    pack_dir: &Path,
    subdir: &str,
    per_file_cap: u64,
) -> Result<Vec<(String, PathBuf, String)>, DetectError> {
    let max_total_bytes = detections_max_bytes().map_err(DetectError::ResponseBreaker)?;
    collect_pack_yaml_files(pack_dir, subdir, per_file_cap, max_total_bytes)
        .map_err(DetectError::ResponseBreaker)
}

#[cfg(test)]
mod tests {
    use super::parse_detection_pack_toml;

    const VALID: &str = "id = \"org.det\"\nversion = \"1.0.0\"\nkind = \"detection\"\nper_person_scoring = false\ncommands = []\n\n[[reads]]\npath = \"action_class\"\ndata_class = \"structural\"\nplacement = \"device\"\n";

    #[test]
    fn accepts_a_declared_manifest_and_lists_reads() {
        let manifest = parse_detection_pack_toml(VALID);
        assert!(
            matches!(&manifest, Ok(m) if m.id == "org.det" && m.declared_reads.contains("action_class")),
            "{manifest:?}"
        );
    }

    #[test]
    fn rejects_control_characters_unknown_keys_and_hostile_lists() {
        let cases = [
            (
                VALID.replace("org.det", "org.\\u001b[31mdet"),
                "control characters",
            ),
            (format!("{VALID}extra = 1\n"), "invalid pack.toml"),
            (
                VALID.replace("commands = []", "commands = [\"rm -rf\"]"),
                "P7 violation",
            ),
            (
                VALID.replace("structural", "secret-sauce"),
                "invalid pack.toml",
            ),
            (VALID.replace("device", "cloud"), "invalid pack.toml"),
            (VALID.replace("false", "true"), "per_person_scoring"),
            (VALID.replace("\"detection\"", "\"policy\""), "kind"),
        ];
        for (raw, needle) in cases {
            let err = parse_detection_pack_toml(&raw).map_err(|e| e.to_string());
            assert!(
                matches!(&err, Err(msg) if msg.contains(needle)),
                "expected `{needle}` in {err:?}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_read_paths() {
        let raw =
            format!("{VALID}\n[[reads]]\npath = \"action_class\"\ndata_class = \"derived\"\n");
        assert!(parse_detection_pack_toml(&raw).is_err());
    }
}
