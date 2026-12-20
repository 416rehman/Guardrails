// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! YAML catalog schema and standing-instruction path matching (`P14`, `docs/design/13` s.9).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use grdr_discover::yaml::{YamlValue, parse_yaml};
use grdr_model::LogSafe;
use serde::{Deserialize, Serialize};

use crate::analyze::instruction_normalize::normalize_phrase;
use crate::analyze::pack_io::{pack_list_max_bytes, read_pack_child_text};
use crate::analyze::path::{canonicalize_path_lex, split_ntfs_ads};

const INSTRUCTION_DIRECTIVES_FORMAT: &str = "grdr.instruction-directives.v1";
const MAX_LIST_ENTRIES: usize = 2_048;
const MAX_LOCALES: usize = 32;
const MAX_TOTAL_PHRASES: usize = 8_192;
const MIN_PHRASE_CHARS: usize = 4;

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
        match raw.trim().to_lowercase().as_str() {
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
    pub exec_verb_suffixes: Vec<String>,
    pub exec_fillers: BTreeSet<String>,
    pub script_dir_prefixes: Vec<String>,
    pub script_extensions: Vec<String>,
    pub ignored_paths: BTreeSet<String>,
    pub phrases_by_locale: BTreeMap<String, BTreeMap<InstructionDirectiveClass, Vec<String>>>,
    pub confusable_phrases_by_locale:
        BTreeMap<String, BTreeMap<InstructionDirectiveClass, Vec<String>>>,
    dir_matchers: Vec<(String, String)>,
    exact_suffix_matchers: Vec<(String, String)>,
}

impl InstructionDirectiveCatalog {
    pub fn from_yaml(yaml_src: &str) -> Result<Self, String> {
        let max_bytes = usize::try_from(pack_list_max_bytes()?)
            .map_err(|_| "pack list byte limit overflows usize".to_owned())?;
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

        let standing_instruction_paths: Vec<String> =
            parse_bounded_list(&doc, "standing_instruction_paths")?
                .into_iter()
                .map(|p| normalize_path_entry(&p))
                .collect();
        let mut dir_matchers = Vec::new();
        let mut exact_suffix_matchers = Vec::new();
        for entry in &standing_instruction_paths {
            if let Some(dir) = entry.strip_suffix('/') {
                dir_matchers.push((dir.to_owned(), format!("/{entry}")));
            } else {
                exact_suffix_matchers.push((entry.clone(), format!("/{entry}")));
            }
        }
        let standing_instruction_names = parse_bounded_list(&doc, "standing_instruction_names")?
            .into_iter()
            .map(|n| n.trim().to_lowercase())
            .collect();
        let exec_verbs = parse_bounded_list(&doc, "exec_verbs")?
            .into_iter()
            .map(|v| v.trim().to_lowercase())
            .collect();
        let exec_verb_suffixes = parse_optional_bounded_list(&doc, "exec_verb_suffixes")?
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .collect();
        let exec_fillers = parse_optional_bounded_list(&doc, "exec_fillers")?
            .into_iter()
            .map(|f| f.trim().to_lowercase())
            .collect();
        let script_dir_prefixes = parse_optional_bounded_list(&doc, "script_dir_prefixes")?
            .into_iter()
            .map(|p| normalize_path_entry(&p))
            .collect();
        let script_extensions = parse_bounded_list(&doc, "script_extensions")?
            .into_iter()
            .map(|e| e.trim().to_lowercase())
            .collect();
        let ignored_paths = parse_bounded_list(&doc, "ignored_paths")?
            .into_iter()
            .map(|p| normalize_path_entry(&p))
            .collect();

        let locales_map = doc
            .get("locales")
            .and_then(YamlValue::as_map)
            .ok_or_else(|| "instruction directives YAML missing `locales` mapping".to_owned())?;
        if locales_map.len() > MAX_LOCALES {
            return Err(format!(
                "instruction directives locales count exceeds {MAX_LOCALES}"
            ));
        }

        let mut phrases_by_locale = BTreeMap::new();
        let mut confusable_phrases_by_locale = BTreeMap::new();
        let mut total_phrases: usize = 0;

        for (locale, class_val) in locales_map {
            let locale_key = locale.trim().to_lowercase();
            if locale_key.is_empty() {
                return Err("instruction directives locale key cannot be empty".into());
            }
            let class_map = class_val.as_map().ok_or_else(|| {
                format!("instruction directives locale `{locale_key}` must be a mapping")
            })?;
            let mut parsed_classes: BTreeMap<InstructionDirectiveClass, Vec<String>> =
                BTreeMap::new();
            let mut parsed_confusable: BTreeMap<InstructionDirectiveClass, Vec<String>> =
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
                let mut conf_phrases = Vec::with_capacity(raw_phrases.len());
                for raw in raw_phrases {
                    let (norm, conf) = normalize_phrase(&raw);
                    if norm.chars().count() < MIN_PHRASE_CHARS {
                        return Err(format!(
                            "phrase in `{locale_key}.{slug}` must be at least {MIN_PHRASE_CHARS} chars after normalisation"
                        ));
                    }
                    total_phrases = total_phrases.saturating_add(1);
                    if total_phrases > MAX_TOTAL_PHRASES {
                        return Err(format!(
                            "instruction directives total phrases exceed {MAX_TOTAL_PHRASES}"
                        ));
                    }
                    normalized_phrases.push(norm);
                    conf_phrases.push(conf);
                }
                parsed_classes.insert(class, normalized_phrases);
                parsed_confusable.insert(class, conf_phrases);
            }
            phrases_by_locale.insert(locale_key.clone(), parsed_classes);
            confusable_phrases_by_locale.insert(locale_key, parsed_confusable);
        }

        Ok(Self {
            version,
            standing_instruction_paths,
            standing_instruction_names,
            exec_verbs,
            exec_verb_suffixes,
            exec_fillers,
            script_dir_prefixes,
            script_extensions,
            ignored_paths,
            phrases_by_locale,
            confusable_phrases_by_locale,
            dir_matchers,
            exact_suffix_matchers,
        })
    }

    pub fn load_from_packs_dir(packs_dir: &Path) -> Result<Self, String> {
        let max_bytes = pack_list_max_bytes()?;
        let raw = read_pack_child_text(packs_dir, "lists/instruction-directives.yaml", max_bytes)?;
        Self::from_yaml(&raw)
    }

    #[must_use]
    pub fn is_exec_verb(&self, token_lower: &str) -> bool {
        if self.exec_verbs.contains(token_lower) {
            return true;
        }
        self.exec_verb_suffixes.iter().any(|suffix| {
            token_lower
                .strip_suffix(suffix.as_str())
                .is_some_and(|stem| self.exec_verbs.contains(stem))
        })
    }

    #[must_use]
    pub fn is_standing_instruction_path(&self, raw_path: &str) -> bool {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return false;
        }
        // Reject non-file URI schemes while allowing local `file://` URIs.
        let without_file = if let Some(scheme_pos) = trimmed.find("://") {
            let scheme = trimmed.get(..scheme_pos).unwrap_or("").to_lowercase();
            if scheme != "file" {
                return false;
            }
            trimmed.get(scheme_pos.saturating_add(3)..).unwrap_or("")
        } else {
            trimmed
        };
        let (no_ads, _) = split_ntfs_ads(without_file);
        let canon = canonicalize_path_lex(no_ads);
        if canon.is_empty() || canon.contains("://") {
            return false;
        }
        let cleaned = strip_windows_trailing_dots_and_spaces(&canon).to_lowercase();
        if cleaned.is_empty() {
            return false;
        }
        for (dir, slash_entry) in &self.dir_matchers {
            let entry = slash_entry.get(1..).unwrap_or(slash_entry.as_str());
            if cleaned == *dir || cleaned.starts_with(entry) || cleaned.contains(slash_entry) {
                return true;
            }
        }
        for (entry, slash_entry) in &self.exact_suffix_matchers {
            if cleaned == *entry || cleaned.ends_with(slash_entry) {
                return true;
            }
        }
        let final_seg = cleaned.rsplit('/').next().unwrap_or(cleaned.as_str());
        self.standing_instruction_names
            .iter()
            .any(|name| name == final_seg)
    }
}

fn strip_windows_trailing_dots_and_spaces(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if seg == "." || seg == ".." {
                seg
            } else {
                seg.trim_end_matches(['.', ' '])
            }
        })
        .collect::<Vec<_>>()
        .join("/")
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

fn parse_optional_bounded_list(doc: &YamlValue, key: &str) -> Result<Vec<String>, String> {
    if doc.get(key).is_none() {
        return Ok(Vec::new());
    }
    parse_bounded_list(doc, key)
}

fn normalize_path_entry(raw: &str) -> String {
    raw.trim().replace('\\', "/").to_lowercase()
}
