// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runs the artifact-inspection pack over the files of one artifact. Every rule, pattern and
//! file type it recognises comes from the pack; this module only knows how each kind of matcher
//! reads a file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use grdr_discover::yaml::{YamlValue, parse_yaml};
use grdr_model::ArtifactRiskSignal;

use crate::inspection_pack::{InspectionPack, Matcher};

const FRONT_MATTER_FENCE: &str = "---";
const CODE_FENCES: [&str; 2] = ["```", "~~~"];
const BYTE_ORDER_MARK: char = '\u{FEFF}';
const QUOTES: [char; 2] = ['"', '\''];

/// The rules that matched so far across the files of one artifact.
#[derive(Debug, Default)]
pub(crate) struct Inspection {
    matched: BTreeSet<usize>,
    unreadable_front_matter: bool,
}

enum FrontMatter {
    Absent,
    Readable(BTreeMap<String, YamlValue>),
    Unreadable,
}

struct TextView<'a> {
    text: &'a str,
    lower: String,
    front_matter: FrontMatter,
}

struct FileView<'a> {
    extension: Option<String>,
    bytes: &'a [u8],
    text: Option<TextView<'a>>,
}

impl Inspection {
    pub(crate) fn unreadable_front_matter(&self) -> bool {
        self.unreadable_front_matter
    }
}

impl InspectionPack {
    pub(crate) fn inspect_file(&self, file: &Path, bytes: &[u8], run: &mut Inspection) {
        let view = FileView::new(file, bytes, &self.front_matter_keys);
        if view
            .text
            .as_ref()
            .is_some_and(|t| matches!(t.front_matter, FrontMatter::Unreadable))
        {
            run.unreadable_front_matter = true;
        }
        for (index, rule) in self.rules.iter().enumerate() {
            if !run.matched.contains(&index) && rule.matchers.iter().any(|m| view.matches(m)) {
                run.matched.insert(index);
            }
        }
    }

    pub(crate) fn signals(&self, run: &Inspection) -> Vec<ArtifactRiskSignal> {
        run.matched
            .iter()
            .filter_map(|index| self.rules.get(*index))
            .map(|rule| ArtifactRiskSignal {
                rule_id: rule.id.clone(),
                severity: rule.severity,
                message: rule.message.clone(),
            })
            .collect()
    }
}

impl<'a> FileView<'a> {
    fn new(file: &Path, bytes: &'a [u8], front_matter_keys: &BTreeSet<String>) -> Self {
        let extension = file
            .extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_lowercase);
        let text = std::str::from_utf8(bytes).ok().map(|text| {
            TextView::new(
                text.strip_prefix(BYTE_ORDER_MARK).unwrap_or(text),
                front_matter_keys,
            )
        });
        Self {
            extension,
            bytes,
            text,
        }
    }

    fn matches(&self, matcher: &Matcher) -> bool {
        match matcher {
            Matcher::Extensions(list) => self
                .extension
                .as_ref()
                .is_some_and(|ext| list.contains(ext)),
            Matcher::Prefix {
                extensionless_only,
                prefixes,
            } => {
                (!extensionless_only || self.extension.is_none())
                    && prefixes.iter().any(|p| self.bytes.starts_with(p))
            }
            Matcher::TextContains(needles) => self
                .text
                .as_ref()
                .is_some_and(|t| needles.iter().any(|n| t.lower.contains(n.as_str()))),
            Matcher::FenceLabels(labels) => self
                .text
                .as_ref()
                .is_some_and(|t| t.fence_labels().any(|label| labels.contains(&label))),
            Matcher::FrontMatter { keys, values } => self
                .text
                .as_ref()
                .is_some_and(|t| t.front_matter_has(keys, values)),
            Matcher::CodePoints(ranges) => self.text.as_ref().is_some_and(|t| {
                t.text
                    .chars()
                    .any(|c| ranges.iter().any(|r| r.contains(&c)))
            }),
        }
    }
}

impl<'a> TextView<'a> {
    fn new(text: &'a str, front_matter_keys: &BTreeSet<String>) -> Self {
        Self {
            text,
            lower: text.to_lowercase(),
            front_matter: read_front_matter(text, front_matter_keys),
        }
    }

    fn fence_labels(&self) -> impl Iterator<Item = String> + '_ {
        self.text.lines().filter_map(|line| {
            let line = line.trim_start();
            let rest = CODE_FENCES
                .iter()
                .find_map(|fence| line.strip_prefix(fence))?;
            let label = rest.trim_start().split([' ', '\t', '{', ',']).next()?;
            (!label.is_empty()).then(|| label.to_lowercase())
        })
    }

    fn front_matter_has(&self, keys: &[String], values: &[String]) -> bool {
        let FrontMatter::Readable(map) = &self.front_matter else {
            return false;
        };
        map.iter()
            .filter(|(key, _)| keys.contains(&key.to_lowercase()))
            .flat_map(|(_, value)| value.to_string_list())
            .flat_map(|text| text.split(',').map(str::to_owned).collect::<Vec<_>>())
            .map(|item| item.trim().trim_matches(QUOTES).trim().to_lowercase())
            .any(|item| values.contains(&item))
    }
}

fn read_front_matter(text: &str, wanted_keys: &BTreeSet<String>) -> FrontMatter {
    let Some(block) = front_matter_block(text) else {
        return FrontMatter::Absent;
    };
    match parse_yaml(&wanted_entries(block, wanted_keys)) {
        Ok(YamlValue::Map(map)) => FrontMatter::Readable(map),
        _ => FrontMatter::Unreadable,
    }
}

/// Keeps only the top-level entries a rule reads. Skills often write a long `description` as a
/// block scalar, which the YAML subset parser does not read, and that must not hide the entries
/// that matter.
fn wanted_entries(block: &str, wanted_keys: &BTreeSet<String>) -> String {
    let mut kept = String::new();
    let mut keeping = false;
    for line in block.lines() {
        let continues_entry = line.starts_with([' ', '\t', '-']) || line.trim().is_empty();
        if !continues_entry {
            keeping = line.split_once(':').is_some_and(|(key, _)| {
                wanted_keys.contains(&key.trim().trim_matches(QUOTES).to_lowercase())
            });
        }
        if keeping {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept
}

fn front_matter_block(text: &str) -> Option<&str> {
    let (first, rest) = text.split_once('\n')?;
    if first.trim_end() != FRONT_MATTER_FENCE {
        return None;
    }
    let mut end = 0_usize;
    for line in rest.split_inclusive('\n') {
        if line.trim_end() == FRONT_MATTER_FENCE {
            return rest.get(..end);
        }
        end = end.saturating_add(line.len());
    }
    None
}
