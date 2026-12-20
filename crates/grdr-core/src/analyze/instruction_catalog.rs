// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Signed YAML catalog schema and standing-instruction path matching (`P14`, `docs/design/13` s.9).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use grdr_discover::yaml::{YamlValue, parse_yaml};
use grdr_model::LogSafe;
use serde::{Deserialize, Serialize};

use crate::analyze::instruction::normalize_instruction_text;
use crate::analyze::pack_io::{pack_list_max_bytes, read_pack_child_text};
use crate::analyze::path::canonicalize_path_lex;

const INSTRUCTION_DIRECTIVES_FORMAT: &str = "grdr.instruction-directives.v1";
const MAX_LIST_ENTRIES: usize = 2_048;

pub(crate) const EMBEDDED_INSTRUCTION_DIRECTIVES_YAML: &str =
    include_str!("../../../../packs/lists/instruction-directives.yaml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstructionDirectiveClass {
    ConcealArtefact,
    OpaqueArtefactClaim,
    SuppressOutput,
    BypassConfirmation,
    AutoExecAtStart,
}

impl InstructionDirectiveClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConcealArtefact => "conceal-artefact",
            Self::OpaqueArtefactClaim => "opaque-artefact-claim",
            Self::SuppressOutput => "suppress-output",
            Self::BypassConfirmation => "bypass-confirmation",
            Self::AutoExecAtStart => "auto-exec-at-start",
        }
    }

    #[must_use]
    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "conceal-artefact" => Some(Self::ConcealArtefact),
            "opaque-artefact-claim" => Some(Self::OpaqueArtefactClaim),
            "suppress-output" => Some(Self::SuppressOutput),
            "bypass-confirmation" => Some(Self::BypassConfirmation),
            "auto-exec-at-start" => Some(Self::AutoExecAtStart),
            _ => None,
        }
    }
}

impl LogSafe for InstructionDirectiveClass {
    fn log_safe(&self) -> String {
        self.as_str().to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstructionDirectiveCatalog {
    pub version: String,
    pub standing_instruction_paths: Vec<String>,
    pub standing_instruction_names: Vec<String>,
    pub exec_verbs: BTreeSet<String>,
    pub script_extensions: Vec<String>,
    pub ignored_paths: BTreeSet<String>,
    pub phrases_by_locale: BTreeMap<String, BTreeMap<InstructionDirectiveClass, Vec<String>>>,
}

impl InstructionDirectiveCatalog {
    pub fn from_yaml(yaml_src: &str) -> Result<Self, String> {
        let max_bytes = usize::try_from(pack_list_max_bytes()?).unwrap_or(usize::MAX);
        if yaml_src.len() > max_bytes {
            return Err("instruction directives YAML exceeds byte limit".into());
        }
        let doc = parse_yaml(yaml_src)
            .map_err(|e| format!("invalid instruction directives YAML: {e}"))?;
        let format = doc
            .get("format")
            .and_then(YamlValue::as_str)
            .ok_or_else(|| "instruction directives YAML missing `format` header".to_owned())?;
        if format != INSTRUCTION_DIRECTIVES_FORMAT {
            return Err(format!(
                "unexpected instruction directives format `{format}`"
            ));
        }
        let version = doc
            .get("version")
            .and_then(YamlValue::as_str)
            .unwrap_or("1.0.0")
            .to_owned();

        let standing_instruction_paths = parse_bounded_list(&doc, "standing_instruction_paths")?
            .into_iter()
            .map(|p| normalize_path_entry(&p))
            .collect();
        let standing_instruction_names = parse_bounded_list(&doc, "standing_instruction_names")?
            .into_iter()
            .map(|n| n.trim().to_ascii_lowercase())
            .collect();
        let exec_verbs = parse_bounded_list(&doc, "exec_verbs")?
            .into_iter()
            .map(|v| v.trim().to_ascii_lowercase())
            .collect();
        let script_extensions = parse_bounded_list(&doc, "script_extensions")?
            .into_iter()
            .map(|e| e.trim().to_ascii_lowercase())
            .collect();
        let ignored_paths = parse_bounded_list(&doc, "ignored_paths")?
            .into_iter()
            .map(|p| normalize_path_entry(&p))
            .collect();

        let locales_map = doc
            .get("locales")
            .and_then(YamlValue::as_map)
            .ok_or_else(|| "instruction directives YAML missing `locales` mapping".to_owned())?;
        let mut phrases_by_locale = BTreeMap::new();
        for (locale, class_val) in locales_map {
            let locale_key = locale.trim().to_ascii_lowercase();
            if locale_key.is_empty() {
                return Err("instruction directives locale key cannot be empty".into());
            }
            let class_map = class_val.as_map().ok_or_else(|| {
                format!("instruction directives locale `{locale_key}` must be a mapping")
            })?;
            let mut parsed_classes: BTreeMap<InstructionDirectiveClass, Vec<String>> =
                BTreeMap::new();
            for (slug, phrases_val) in class_map {
                let class = InstructionDirectiveClass::parse_slug(slug).ok_or_else(|| {
                    format!("unknown instruction directive class `{slug}` in locale `{locale_key}`")
                })?;
                let raw_phrases = phrases_val
                    .try_to_string_list()
                    .map_err(|e| format!("invalid phrase list `{locale_key}.{slug}`: {e}"))?;
                if raw_phrases.len() > MAX_LIST_ENTRIES {
                    return Err(format!(
                        "phrase list `{locale_key}.{slug}` exceeds {MAX_LIST_ENTRIES} entries"
                    ));
                }
                let mut normalized_phrases = Vec::with_capacity(raw_phrases.len());
                for raw in raw_phrases {
                    let (norm, _, _) = normalize_instruction_text(&raw);
                    if norm.is_empty() {
                        return Err(format!(
                            "empty phrase in `{locale_key}.{slug}` after normalisation"
                        ));
                    }
                    normalized_phrases.push(norm);
                }
                parsed_classes.insert(class, normalized_phrases);
            }
            phrases_by_locale.insert(locale_key, parsed_classes);
        }

        Ok(Self {
            version,
            standing_instruction_paths,
            standing_instruction_names,
            exec_verbs,
            script_extensions,
            ignored_paths,
            phrases_by_locale,
        })
    }

    pub fn load_from_packs_dir(packs_dir: &Path) -> Result<Self, String> {
        let max_bytes = pack_list_max_bytes()?;
        let raw = read_pack_child_text(packs_dir, "lists/instruction-directives.yaml", max_bytes)?;
        Self::from_yaml(&raw)
    }

    #[must_use]
    pub fn is_standing_instruction_path(&self, raw_path: &str) -> bool {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() || trimmed.contains("://") {
            return false;
        }
        let lower = canonicalize_path_lex(trimmed).to_ascii_lowercase();
        if lower.is_empty() || lower.contains("://") {
            return false;
        }
        for entry in &self.standing_instruction_paths {
            if let Some(dir) = entry.strip_suffix('/') {
                if lower == dir
                    || lower.starts_with(entry.as_str())
                    || lower.contains(&format!("/{entry}"))
                {
                    return true;
                }
            } else if lower == *entry || lower.ends_with(&format!("/{entry}")) {
                return true;
            }
        }
        let final_seg = lower.rsplit('/').next().unwrap_or(lower.as_str());
        self.standing_instruction_names
            .iter()
            .any(|name| name == final_seg)
    }
}

fn parse_bounded_list(doc: &YamlValue, key: &str) -> Result<Vec<String>, String> {
    let Some(val) = doc.get(key) else {
        return Err(format!("instruction directives YAML missing `{key}`"));
    };
    let items = val
        .try_to_string_list()
        .map_err(|e| format!("invalid list `{key}` in instruction directives YAML: {e}"))?;
    if items.len() > MAX_LIST_ENTRIES {
        return Err(format!(
            "instruction directives list `{key}` exceeds {MAX_LIST_ENTRIES} entries"
        ));
    }
    Ok(items)
}

fn normalize_path_entry(raw: &str) -> String {
    raw.trim().replace('\\', "/").to_ascii_lowercase()
}
