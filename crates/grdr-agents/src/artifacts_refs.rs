// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Case-insensitive skill manifest lookup and safe relative file reference extraction.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use grdr_ports::{LocalFsPort, validate_safe_rel_path};

pub(crate) struct SkillReferences {
    pub(crate) files: Vec<PathBuf>,
    pub(crate) truncated: bool,
}

pub(crate) fn find_skill_manifest(dir: &Path, fs: &dyn LocalFsPort) -> Option<PathBuf> {
    let entries = fs.read_dir_entries(dir).ok()?;
    for entry in entries {
        let is_skill_md = entry
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("SKILL.md"));
        if is_skill_md && fs.is_regular_file_nofollow(&entry) {
            return Some(entry);
        }
    }
    None
}

pub(crate) fn extract_skill_references(
    skill_root: &Path,
    manifest_path: &Path,
    max_manifest_bytes: u64,
    max_referenced_files: usize,
    fs: &dyn LocalFsPort,
) -> SkillReferences {
    let mut truncated = false;
    let Ok(bytes) = fs.read_bounded_regular_bytes(manifest_path, max_manifest_bytes) else {
        return SkillReferences {
            files: Vec::new(),
            truncated: true,
        };
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut candidates = BTreeSet::new();
    collect_markdown_links(&text, &mut candidates);
    collect_backtick_refs(&text, &mut candidates);
    collect_frontmatter_refs(&text, &mut candidates);

    let mut files = Vec::new();
    for raw in candidates {
        let cleaned = normalize_candidate(&raw);
        let Some(rel) = cleaned else {
            continue;
        };
        if validate_safe_rel_path(rel, false, false, false).is_err() {
            continue;
        }
        let target = skill_root.join(rel);
        if !fs.is_regular_file_nofollow(&target) {
            continue;
        }
        if files.len() >= max_referenced_files {
            truncated = true;
            break;
        }
        files.push(target);
    }
    SkillReferences { files, truncated }
}

fn normalize_candidate(raw: &str) -> Option<&str> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>'));
    let no_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    let stripped = no_query.strip_prefix("./").unwrap_or(no_query);
    if stripped.is_empty()
        || stripped.contains("://")
        || stripped.starts_with("mailto:")
        || stripped.starts_with('/')
        || stripped.starts_with('\\')
        || stripped.contains('\\')
        || stripped.contains(char::is_whitespace)
    {
        return None;
    }
    let has_path_shape = stripped.contains('/') || has_file_extension(stripped);
    has_path_shape.then_some(stripped)
}

fn has_file_extension(token: &str) -> bool {
    let Some((_, ext)) = token.rsplit_once('.') else {
        return false;
    };
    !ext.is_empty() && ext.len() <= 8 && ext.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn collect_markdown_links(text: &str, out: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(open) = rest.find("](") {
        let after = rest.get(open.saturating_add(2)..).unwrap_or("");
        let Some(close) = after.find(')') else {
            break;
        };
        if let Some(target) = after.get(..close) {
            let first = target.split_whitespace().next().unwrap_or("");
            if !first.is_empty() {
                out.insert(first.to_owned());
            }
        }
        rest = after.get(close.saturating_add(1)..).unwrap_or("");
    }
}

fn collect_backtick_refs(text: &str, out: &mut BTreeSet<String>) {
    let mut in_tick = false;
    let mut rest = text;
    while let Some(idx) = rest.find('`') {
        if in_tick
            && let Some(token) = rest.get(..idx)
            && !token.is_empty()
            && !token.contains('\n')
        {
            out.insert(token.to_owned());
        }
        in_tick = !in_tick;
        rest = rest.get(idx.saturating_add(1)..).unwrap_or("");
    }
}

fn collect_frontmatter_refs(text: &str, out: &mut BTreeSet<String>) {
    let Some(body) = text
        .strip_prefix("---\r\n")
        .or_else(|| text.strip_prefix("---\n"))
    else {
        return;
    };
    let Some(end) = body.find("\n---") else {
        return;
    };
    let Some(fm) = body.get(..end) else {
        return;
    };
    for line in fm.lines() {
        let trimmed = line.trim();
        if let Some(item) = trimmed.strip_prefix("- ") {
            out.insert(item.to_owned());
        } else if let Some((_, rhs)) = trimmed.split_once(':') {
            let val = rhs.trim();
            if let Some(inner) = val.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                for part in inner.split(',') {
                    out.insert(part.to_owned());
                }
            } else if !val.is_empty() {
                out.insert(val.to_owned());
            }
        }
    }
}
