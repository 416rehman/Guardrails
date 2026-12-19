// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Strict P7 `pack.toml` loading and sorted pack file collection for detection packs.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use grdr_schema::DataClass;

use crate::analyze::pack_io::{
    ensure_real_dir, is_symlink_or_reparse, read_bounded_regular_text, safe_pack_child_path,
};
use crate::detect::types::{DeploymentScope, DetectError};

const MAX_PACK_TOML_BYTES: u64 = 65_536;
const DETECTION_PACK_KIND: &str = "detection";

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
    if parsed.kind != DETECTION_PACK_KIND {
        return Err(invalid(&format!(
            "pack.toml must set `kind = \"{DETECTION_PACK_KIND}\"`"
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

/// Reads only the `id` of a pack directory's `pack.toml`, for packs of any kind (mapping packs).
pub(crate) fn load_pack_id(pack_dir: &Path) -> Result<String, DetectError> {
    #[derive(Deserialize)]
    struct IdOnly {
        id: String,
    }
    let path = safe_pack_child_path(pack_dir, "pack.toml").map_err(DetectError::ResponseBreaker)?;
    let raw = read_bounded_regular_text(&path, MAX_PACK_TOML_BYTES)
        .map_err(DetectError::ResponseBreaker)?;
    let parsed: IdOnly =
        toml::from_str(&raw).map_err(|e| invalid(&format!("invalid pack.toml: {e}")))?;
    require_plain_text("id", &parsed.id)?;
    Ok(parsed.id)
}

/// Reads and parses `pack.toml` from a detection pack directory safely without following symlinks.
pub fn load_detection_pack_manifest(pack_dir: &Path) -> Result<DetectionPackManifest, DetectError> {
    let path = safe_pack_child_path(pack_dir, "pack.toml").map_err(DetectError::ResponseBreaker)?;
    let raw = read_bounded_regular_text(&path, MAX_PACK_TOML_BYTES)
        .map_err(DetectError::ResponseBreaker)?;
    parse_detection_pack_toml(&raw)
}

/// Collects sorted regular `.yaml` files inside a pack subdirectory (`rules` or `tests`).
pub fn collect_sorted_pack_yaml_files(
    pack_dir: &Path,
    subdir: &str,
    per_file_cap: u64,
) -> Result<Vec<(String, PathBuf, String)>, DetectError> {
    let sub_path = safe_pack_child_path(pack_dir, subdir).map_err(DetectError::ResponseBreaker)?;
    ensure_real_dir(&sub_path, subdir).map_err(DetectError::ResponseBreaker)?;
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&sub_path)
        .map_err(|e| DetectError::ResponseBreaker(format!("failed reading `{subdir}`: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| DetectError::ResponseBreaker(format!("failed scanning `{subdir}`: {e}")))?
        .into_iter()
        .map(|ent| ent.path())
        .collect();
    paths.sort();

    let mut out = Vec::new();
    for p in paths {
        let meta = std::fs::symlink_metadata(&p)
            .map_err(|e| DetectError::ResponseBreaker(format!("{}: {e}", p.display())))?;
        if is_symlink_or_reparse(&meta) {
            return Err(DetectError::ResponseBreaker(format!(
                "symlink forbidden at `{}`",
                p.display()
            )));
        }
        if p.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        if !meta.is_file() {
            return Err(DetectError::ResponseBreaker(format!(
                "non-regular YAML entry `{}`",
                p.display()
            )));
        }
        let rel = p
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| format!("{subdir}/{n}"))
            .unwrap_or_else(|| subdir.to_owned());
        let raw =
            read_bounded_regular_text(&p, per_file_cap).map_err(DetectError::ResponseBreaker)?;
        out.push((rel, p, raw));
    }
    Ok(out)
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
