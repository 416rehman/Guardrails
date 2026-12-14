// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Strict P7 `pack.toml`, `response-actions.yaml`, and benign corpus helpers for detection packs.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::analyze::pack_io::{
    ensure_real_dir, is_symlink_or_reparse, read_bounded_regular_text, safe_pack_child_path,
};
use crate::detect::types::DetectError;

const MAX_PACK_TOML_BYTES: u64 = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionPackManifest {
    pub id: String,
    pub version: String,
    pub kind: String,
    pub declared_reads: BTreeSet<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ManifestSection {
    Root,
    Reads,
}

#[derive(Default)]
struct PendingRead {
    seen_keys: BTreeSet<String>,
    path: Option<String>,
    data_class: Option<String>,
}

/// Parses and validates a detection pack's `pack.toml` strictly under P7 rules.
pub fn parse_detection_pack_toml(raw: &str) -> Result<DetectionPackManifest, DetectError> {
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_PACK_TOML_BYTES {
        return Err(DetectError::InvalidRule(
            "pack.toml exceeds byte limit".into(),
        ));
    }
    let mut section = ManifestSection::Root;
    let mut root_keys = BTreeSet::new();
    let mut id = None;
    let mut version = None;
    let mut kind = None;
    let mut per_person = None;
    let mut declared_reads = BTreeSet::new();
    let mut pending: Option<PendingRead> = None;

    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[reads]]" {
            flush_read(&mut pending, &mut declared_reads)?;
            section = ManifestSection::Reads;
            pending = Some(PendingRead::default());
            continue;
        }
        if line.starts_with('[') {
            return Err(DetectError::InvalidRule(format!(
                "unexpected TOML section `{line}` in pack.toml"
            )));
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(DetectError::InvalidRule(format!(
                "malformed TOML line `{line}` in pack.toml"
            )));
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || key.contains('.') || key.starts_with('"') || key.starts_with('\'') {
            return Err(DetectError::InvalidRule(format!(
                "invalid key `{key}` in pack.toml"
            )));
        }
        match section {
            ManifestSection::Root => {
                if !root_keys.insert(key.to_owned()) {
                    return Err(DetectError::InvalidRule(format!(
                        "duplicate key `{key}` in pack.toml"
                    )));
                }
                match key {
                    "id" => id = Some(parse_quoted(val, "id")?),
                    "version" => version = Some(parse_quoted(val, "version")?),
                    "kind" => kind = Some(parse_quoted(val, "kind")?),
                    "per_person_scoring" => match val {
                        "false" => per_person = Some(false),
                        "true" => {
                            return Err(DetectError::InvalidRule(
                                "pack.toml must set `per_person_scoring = false`".into(),
                            ));
                        }
                        _ => {
                            return Err(DetectError::InvalidRule(
                                "`per_person_scoring` in pack.toml must be false".into(),
                            ));
                        }
                    },
                    "commands"
                    | "executables"
                    | "urls"
                    | "env_vars_to_set"
                    | "mcp_servers_to_start"
                    | "evidence_queries"
                    | "rule_snippets" => {
                        if val != "[]" {
                            return Err(DetectError::InvalidRule(format!(
                                "P7 violation: `{key}` in pack.toml must be empty `[]`"
                            )));
                        }
                    }
                    other => {
                        return Err(DetectError::InvalidRule(format!(
                            "disallowed pack.toml key `{other}`"
                        )));
                    }
                }
            }
            ManifestSection::Reads => {
                let entry = pending.as_mut().ok_or_else(|| {
                    DetectError::InvalidRule("missing [[reads]] state in pack.toml".into())
                })?;
                if !entry.seen_keys.insert(key.to_owned()) {
                    return Err(DetectError::InvalidRule(format!(
                        "duplicate [[reads]] key `{key}` in pack.toml"
                    )));
                }
                match key {
                    "path" => entry.path = Some(parse_quoted(val, "reads.path")?),
                    "data_class" => {
                        let dc = parse_quoted(val, "reads.data_class")?;
                        if !matches!(
                            dc.as_str(),
                            "structural" | "derived" | "identifier" | "content" | "sensitive"
                        ) {
                            return Err(DetectError::InvalidRule(format!(
                                "invalid reads.data_class `{dc}` in pack.toml"
                            )));
                        }
                        entry.data_class = Some(dc);
                    }
                    "placement" => {
                        let pl = parse_quoted(val, "reads.placement")?;
                        if !matches!(pl.as_str(), "device" | "server" | "any") {
                            return Err(DetectError::InvalidRule(format!(
                                "invalid reads.placement `{pl}` in pack.toml"
                            )));
                        }
                    }
                    other => {
                        return Err(DetectError::InvalidRule(format!(
                            "unknown key `{other}` in [[reads]]"
                        )));
                    }
                }
            }
        }
    }

    flush_read(&mut pending, &mut declared_reads)?;

    if per_person != Some(false) {
        return Err(DetectError::InvalidRule(
            "pack.toml must set `per_person_scoring = false`".into(),
        ));
    }
    let id = id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| DetectError::InvalidRule("pack.toml missing required `id`".into()))?;
    let version = version
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| DetectError::InvalidRule("pack.toml missing required `version`".into()))?;
    let kind = kind.filter(|s| s == "detection").ok_or_else(|| {
        DetectError::InvalidRule("pack.toml must set `kind = \"detection\"`".into())
    })?;

    Ok(DetectionPackManifest {
        id,
        version,
        kind,
        declared_reads,
    })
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

fn flush_read(
    pending: &mut Option<PendingRead>,
    declared: &mut BTreeSet<String>,
) -> Result<(), DetectError> {
    let Some(entry) = pending.take() else {
        return Ok(());
    };
    let path = entry
        .path
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| DetectError::InvalidRule("[[reads]] missing `path`".into()))?;
    if entry.data_class.is_none() {
        return Err(DetectError::InvalidRule(format!(
            "[[reads]] for `{path}` missing `data_class`"
        )));
    }
    if !declared.insert(path.clone()) {
        return Err(DetectError::InvalidRule(format!(
            "duplicate [[reads]] path `{path}` in pack.toml"
        )));
    }
    Ok(())
}

fn parse_quoted(val: &str, key: &str) -> Result<String, DetectError> {
    let trimmed = val.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
        && !inner.contains('"')
        && !inner.contains('\\')
    {
        return Ok(inner.to_owned());
    }
    Err(DetectError::InvalidRule(format!(
        "`{key}` in pack.toml must be a plain double-quoted string"
    )))
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_dq = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_dq = !in_dq,
            '#' if !in_dq => return line.get(..idx).unwrap_or(line),
            _ => {}
        }
    }
    line
}
