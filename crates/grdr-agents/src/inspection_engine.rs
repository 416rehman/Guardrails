// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Runs the artifact-inspection pack over the files of one artifact. Every rule, pattern and
//! file type it recognises comes from the pack; this module only knows how each kind of matcher
//! reads a file.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::Path;

use grdr_discover::yaml::{
    YamlValue, parse_yaml, split_map_key, strip_unquoted_comment, unescape_double_quoted_scalar,
    unescape_single_quoted_scalar,
};
use grdr_model::ArtifactRiskSignal;

use crate::inspection_pack::{InspectionPack, Matcher};

const FRONT_MATTER_FENCE: &str = "---";
const FRONT_MATTER_END: &str = "...";
const CODE_FENCE_BYTES: [u8; 2] = *b"`~";
const MIN_CODE_FENCE_LEN: usize = 3;
const BYTE_ORDER_MARK: char = '\u{FEFF}';
const UTF8_BOM_BYTES: &[u8] = b"\xEF\xBB\xBF";
const QUOTES: [char; 2] = ['"', '\''];
const RAW_VALUE_TRIM: [char; 4] = ['"', '\'', '[', ']'];

/// The rules that matched so far across the files of one artifact.
#[derive(Debug, Default)]
pub(crate) struct Inspection {
    matched: BTreeSet<usize>,
    unreadable_front_matter: bool,
}

enum FrontMatter {
    Absent,
    Readable(BTreeMap<String, YamlValue>),
    Unreadable(Range<usize>),
}

enum RawEntryState {
    None,
    WantedList,
    WantedBlockScalar,
    UnwantedBlockScalar,
}

struct TextView<'a> {
    text: Cow<'a, str>,
    lower: OnceCell<String>,
    front_matter: FrontMatter,
}

struct FileView<'a> {
    extension: Option<String>,
    bytes: &'a [u8],
    text: TextView<'a>,
}

impl Inspection {
    pub(crate) fn unreadable_front_matter(&self) -> bool {
        self.unreadable_front_matter
    }
}

impl InspectionPack {
    pub(crate) fn inspect_file(&self, file: &Path, bytes: &[u8], run: &mut Inspection) {
        let view = FileView::new(file, bytes, &self.front_matter_keys);
        if matches!(view.text.front_matter, FrontMatter::Unreadable(_)) {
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
        let text = TextView::new(
            strip_leading_bom(String::from_utf8_lossy(bytes)),
            front_matter_keys,
        );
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
                let bytes = if *extensionless_only {
                    self.bytes
                        .strip_prefix(UTF8_BOM_BYTES)
                        .unwrap_or(self.bytes)
                } else {
                    self.bytes
                };
                (!extensionless_only || self.extension.is_none())
                    && prefixes.iter().any(|p| bytes.starts_with(p))
            }
            Matcher::TextPrefixes(prefixes) => prefixes
                .iter()
                .any(|p| self.text.text.starts_with(p.as_str())),
            Matcher::TextContains(needles) => {
                let lower = self.text.lower();
                needles.iter().any(|n| lower.contains(n.as_str()))
            }
            Matcher::FenceLabels(labels) => self
                .text
                .fence_labels()
                .any(|label| labels.contains(&label)),
            Matcher::FrontMatter { keys, values } => self.text.front_matter_has(keys, values),
            Matcher::CodePoints(ranges) => self
                .text
                .text
                .chars()
                .any(|c| ranges.iter().any(|r| r.contains(&c))),
        }
    }
}

impl<'a> TextView<'a> {
    fn new(text: Cow<'a, str>, front_matter_keys: &BTreeSet<String>) -> Self {
        let front_matter = read_front_matter(&text, front_matter_keys);
        Self {
            text,
            lower: OnceCell::new(),
            front_matter,
        }
    }

    fn lower(&self) -> &str {
        self.lower.get_or_init(|| self.text.to_lowercase())
    }

    fn fence_labels(&self) -> impl Iterator<Item = String> + '_ {
        self.text.lines().filter_map(|line| {
            let rest = strip_code_fence(line)?;
            let label = rest.trim_start().split([' ', '\t', '{', ',', ':']).next()?;
            (!label.is_empty()).then(|| label.to_lowercase())
        })
    }

    fn front_matter_has(&self, keys: &[String], values: &[String]) -> bool {
        match &self.front_matter {
            FrontMatter::Absent => false,
            FrontMatter::Readable(map) => map
                .iter()
                .filter(|(key, _)| keys.contains(&key.to_lowercase()))
                .flat_map(|(_, value)| value.to_string_list())
                .flat_map(|text| text.split(',').map(str::to_owned).collect::<Vec<_>>())
                .map(|item| item.trim().trim_matches(QUOTES).trim().to_lowercase())
                .any(|item| values.contains(&item)),
            FrontMatter::Unreadable(range) => self
                .text
                .get(range.clone())
                .is_some_and(|block| raw_front_matter_has(block, keys, values)),
        }
    }
}

fn strip_leading_bom(text: Cow<'_, str>) -> Cow<'_, str> {
    match text {
        Cow::Borrowed(s) => Cow::Borrowed(s.strip_prefix(BYTE_ORDER_MARK).unwrap_or(s)),
        Cow::Owned(mut s) => {
            if s.starts_with(BYTE_ORDER_MARK) {
                s.drain(..BYTE_ORDER_MARK.len_utf8());
            }
            Cow::Owned(s)
        }
    }
}

fn strip_code_fence(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let first = *line.as_bytes().first()?;
    if !CODE_FENCE_BYTES.contains(&first) {
        return None;
    }
    let count = line.bytes().take_while(|&b| b == first).count();
    (count >= MIN_CODE_FENCE_LEN)
        .then(|| line.get(count..))
        .flatten()
}

fn read_front_matter(text: &str, wanted_keys: &BTreeSet<String>) -> FrontMatter {
    let Some(range) = front_matter_block(text) else {
        return FrontMatter::Absent;
    };
    let Some(block) = text.get(range.clone()) else {
        return FrontMatter::Absent;
    };
    let Ok(kept) = wanted_entries(block, wanted_keys) else {
        return FrontMatter::Unreadable(range);
    };
    match parse_yaml(&kept) {
        Ok(YamlValue::Map(map)) => FrontMatter::Readable(map),
        _ => FrontMatter::Unreadable(range),
    }
}

/// Keeps only the top-level entries a rule reads. Skills often write a long `description` as a
/// block scalar, which the YAML subset parser does not read, and that must not hide the entries
/// that matter.
fn wanted_entries(block: &str, wanted_keys: &BTreeSet<String>) -> Result<String, ()> {
    let mut kept = String::new();
    let mut keeping = false;
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if keeping {
                kept.push('\n');
            }
            continue;
        }
        let continues_entry = line.starts_with([' ', '-']);
        if (keeping || !continues_entry) && has_tab_indent(line) {
            return Err(());
        }
        if !continues_entry {
            if trimmed.starts_with('#') {
                continue;
            }
            let Some((key, rest)) = split_map_key(line).map_err(|_| ())? else {
                return Err(());
            };
            keeping = wanted_keys.contains(&key.to_lowercase());
            if keeping && is_block_scalar_indicator(rest) {
                return Err(());
            }
        }
        if keeping {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    Ok(kept)
}

fn raw_front_matter_has(block: &str, keys: &[String], values: &[String]) -> bool {
    let mut state = RawEntryState::None;
    for line in block.lines() {
        let cleaned = strip_unquoted_comment(line);
        let trimmed = cleaned.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let tab_indented = has_tab_indent(&cleaned);
        let indented = cleaned.starts_with([' ', '\t']);
        if indented {
            match state {
                RawEntryState::WantedBlockScalar => {
                    if raw_value_matches(trimmed, values) {
                        return true;
                    }
                    continue;
                }
                RawEntryState::UnwantedBlockScalar if !tab_indented => continue,
                RawEntryState::WantedList if !tab_indented => {
                    if let Some(item) = strip_seq_prefix(trimmed) {
                        if raw_value_matches(item, values) {
                            return true;
                        }
                        continue;
                    }
                }
                _ => {}
            }
        } else if matches!(state, RawEntryState::WantedList)
            && let Some(item) = strip_seq_prefix(trimmed)
        {
            if raw_value_matches(item, values) {
                return true;
            }
            continue;
        }

        let Some((key, rest)) = parse_raw_entry_key(trimmed) else {
            continue;
        };
        if keys.contains(&key.to_lowercase()) {
            if is_block_scalar_indicator(rest) {
                state = RawEntryState::WantedBlockScalar;
                continue;
            }
            if raw_value_matches(rest, values) {
                return true;
            }
            state = RawEntryState::WantedList;
        } else if is_block_scalar_indicator(rest) {
            state = RawEntryState::UnwantedBlockScalar;
        } else {
            state = RawEntryState::None;
        }
    }
    false
}

fn parse_raw_entry_key(trimmed: &str) -> Option<(String, &str)> {
    if let Ok(Some(pair)) = split_map_key(trimmed) {
        return Some(pair);
    }
    let (raw_key, rest) = trimmed.split_once(':')?;
    let key = raw_key.trim().trim_matches(QUOTES).to_owned();
    Some((key, rest.trim()))
}

fn strip_seq_prefix(trimmed: &str) -> Option<&str> {
    if trimmed == "-" {
        Some("")
    } else {
        trimmed.strip_prefix("- ").map(str::trim)
    }
}

fn raw_value_matches(raw: &str, values: &[String]) -> bool {
    raw.split(',')
        .map(|part| unescape_raw_item(part.trim()))
        .any(|item| !item.is_empty() && values.contains(&item))
}

fn unescape_raw_item(part: &str) -> String {
    let unwrapped = part.trim_matches(['[', ']']).trim();
    if let Some(inner) = unwrapped
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        && let Ok(unescaped) = unescape_double_quoted_scalar(inner)
    {
        return unescaped.trim().to_lowercase();
    }
    if let Some(inner) = unwrapped
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        && let Ok(unescaped) = unescape_single_quoted_scalar(inner)
    {
        return unescaped.trim().to_lowercase();
    }
    unwrapped.trim_matches(RAW_VALUE_TRIM).trim().to_lowercase()
}

fn has_tab_indent(line: &str) -> bool {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .any(|b| b == b'\t')
}

fn is_block_scalar_indicator(rest: &str) -> bool {
    let trimmed = rest.trim_start();
    let Some(after) = trimmed.strip_prefix(['|', '>']) else {
        return false;
    };
    after.is_empty()
        || after.starts_with([' ', '\t', '-', '+'])
        || after.starts_with(|c: char| c.is_ascii_digit())
}

fn front_matter_block(text: &str) -> Option<Range<usize>> {
    let mut offset = 0_usize;
    let mut body_start = None;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            offset = offset.saturating_add(line.len());
            continue;
        }
        if trimmed == FRONT_MATTER_FENCE {
            body_start = Some(offset.saturating_add(line.len()));
            break;
        }
        return None;
    }
    let start = body_start?;
    let rest = text.get(start..)?;
    let mut end = 0_usize;
    for line in rest.split_inclusive('\n') {
        let trimmed = line.trim_end();
        if trimmed == FRONT_MATTER_FENCE || trimmed == FRONT_MATTER_END {
            return Some(start..start.saturating_add(end));
        }
        end = end.saturating_add(line.len());
    }
    None
}
