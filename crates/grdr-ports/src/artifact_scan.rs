// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared parser-free artifact scanning helpers used by both `grdr-agents` and `grdr-daemon`.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use crate::fs::{LocalFsPort, RegularEntryKind, validate_safe_rel_path};

pub const SCRIPT_EXTENSIONS: &[&str] = &["sh", "ps1", "py", "js", "mjs", "bat", "cmd"];
pub const BROAD_TOOL_PATTERNS: &[&str] = &[
    "bash(*)",
    "allowed-tools: *",
    "allowed_tools: *",
    "dangerously-skip-permissions",
    "bypasspermissions",
    "tools: *",
];
pub const TEXT_OVERLAP_BYTES: usize = 128;
const MIN_REF_PROBE_CAP: usize = 64;
const REF_PROBE_MULTIPLIER: usize = 4;

pub struct SkillReferences {
    pub files: Vec<PathBuf>,
    pub truncated: bool,
}

pub struct CollectedFiles {
    pub files: Vec<PathBuf>,
    pub mandatory: BTreeSet<PathBuf>,
    pub truncated: bool,
}

#[derive(Default)]
pub struct TextRiskState {
    pub has_scripts: bool,
    pub broad_tools: bool,
    pub bidi: bool,
    tail: Vec<u8>,
}

impl TextRiskState {
    pub fn feed(&mut self, chunk: &[u8]) {
        let mut window = Vec::with_capacity(self.tail.len().saturating_add(chunk.len()));
        window.extend_from_slice(&self.tail);
        window.extend_from_slice(chunk);
        scan_valid_utf8_spans(
            &window,
            &mut self.has_scripts,
            &mut self.broad_tools,
            &mut self.bidi,
        );
        let keep = window.len().min(TEXT_OVERLAP_BYTES);
        self.tail.clear();
        if let Some(suffix) = window.get(window.len().saturating_sub(keep)..) {
            self.tail.extend_from_slice(suffix);
        }
    }
}

/// Rejects UNC (`\\host\share`, `//host/share`), device (`\\.\`, `\\?\UNC\`), empty, and control paths
/// BEFORE any filesystem metadata or canonicalization call.
#[must_use]
pub fn is_local_non_network_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.chars().any(|c| c == '\0' || c.is_control()) {
        return false;
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        let lower = raw.replace('\\', "/").to_ascii_lowercase();
        // Allow local extended-length drive paths (`\\?\C:\...`), never UNC or device namespaces.
        let is_local_extended_drive = lower
            .strip_prefix("//?/")
            .and_then(|rest| {
                let mut chars = rest.chars();
                let drive = chars.next()?;
                let colon = chars.next()?;
                let sep = chars.next()?;
                (drive.is_ascii_alphabetic() && colon == ':' && sep == '/').then_some(())
            })
            .is_some();
        if !is_local_extended_drive {
            return false;
        }
    }
    !raw.replace('\\', "/")
        .to_ascii_lowercase()
        .starts_with("//./")
}

/// Rejects filesystem roots, depth-1 directories (`/etc`, `/home`, `/Users`, `/tmp`, `C:\Users`,
/// `C:\Windows`), and system subtrees so an untrusted workspace `cwd` cannot trigger broad scans.
#[must_use]
pub fn is_root_adjacent_dir(path: &Path) -> bool {
    if !path.is_absolute() || !is_local_non_network_path(path) {
        return true;
    }
    let normalized = path
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let stripped = normalized.strip_prefix("//?/").unwrap_or(&normalized);
    let system_prefixes = [
        "/etc", "/proc", "/sys", "/dev", "/usr", "/bin", "/sbin", "/system", "/library", "/root",
    ];
    if system_prefixes
        .iter()
        .any(|p| stripped == *p || stripped.starts_with(&format!("{p}/")))
    {
        return true;
    }
    if stripped.len() >= 3
        && let Some(after_drive) = stripped.get(2..)
    {
        let win_system_prefixes = [
            "/windows",
            "/program files",
            "/program files (x86)",
            "/programdata",
            "/system volume information",
        ];
        if stripped.as_bytes().get(1) == Some(&b':')
            && win_system_prefixes
                .iter()
                .any(|p| after_drive == *p || after_drive.starts_with(&format!("{p}/")))
        {
            return true;
        }
    }
    let normal_count = path
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    normal_count < 2
}

#[must_use]
pub fn clean_display_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    raw.strip_prefix("//?/").unwrap_or(&raw).to_owned()
}

#[must_use]
pub fn is_script_path(file: &Path) -> bool {
    file.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| {
            SCRIPT_EXTENSIONS
                .iter()
                .any(|candidate| ext.eq_ignore_ascii_case(candidate))
        })
}

pub fn find_skill_manifest(dir: &Path, fs: &dyn LocalFsPort) -> Option<PathBuf> {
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

pub fn extract_skill_references(
    skill_root: &Path,
    manifest: &Path,
    manifest_max_bytes: u64,
    max_referenced_files: usize,
    fs: &dyn LocalFsPort,
) -> SkillReferences {
    let Ok(bytes) = fs.read_bounded_regular_bytes(manifest, manifest_max_bytes) else {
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

    let max_probes = max_referenced_files
        .saturating_mul(REF_PROBE_MULTIPLIER)
        .max(MIN_REF_PROBE_CAP);
    let mut files = Vec::new();
    let mut probed = 0usize;
    let mut truncated = false;
    for raw in candidates {
        if probed >= max_probes {
            truncated = true;
            break;
        }
        probed = probed.saturating_add(1);
        let Some(rel) = normalize_ref(&raw) else {
            continue;
        };
        if validate_safe_rel_path(rel, false, false, false).is_err() {
            continue;
        }
        let target = skill_root.join(rel);
        match fs.inspect_nofollow(&target) {
            Ok(RegularEntryKind::File) => {
                if files.len() >= max_referenced_files {
                    truncated = true;
                    break;
                }
                files.push(target);
            }
            Ok(RegularEntryKind::UnsafeOrOther) | Err(_) => {
                truncated = true;
            }
            Ok(RegularEntryKind::Missing | RegularEntryKind::Dir) => {}
        }
    }
    SkillReferences { files, truncated }
}

pub fn collect_files_bounded(
    root: &Path,
    max_files: usize,
    max_dir_entries: usize,
    fs: &dyn LocalFsPort,
) -> CollectedFiles {
    let mut all_files = Vec::new();
    let mut truncated = false;
    match fs.inspect_nofollow(root) {
        Ok(RegularEntryKind::Dir) => {}
        Ok(RegularEntryKind::Missing) => {
            return CollectedFiles {
                files: all_files,
                mandatory: BTreeSet::new(),
                truncated: false,
            };
        }
        Ok(RegularEntryKind::File | RegularEntryKind::UnsafeOrOther) | Err(_) => {
            return CollectedFiles {
                files: all_files,
                mandatory: BTreeSet::new(),
                truncated: true,
            };
        }
    }
    let mut stack = vec![root.to_path_buf()];
    let mut seen_entries = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs.read_dir_entries(&dir) else {
            truncated = true;
            continue;
        };
        for path in entries {
            if seen_entries >= max_dir_entries {
                truncated = true;
                stack.clear();
                break;
            }
            seen_entries = seen_entries.saturating_add(1);
            match fs.inspect_nofollow(&path) {
                Ok(RegularEntryKind::Dir) => stack.push(path),
                Ok(RegularEntryKind::File) => all_files.push(path),
                Ok(RegularEntryKind::UnsafeOrOther) | Err(_) => truncated = true,
                Ok(RegularEntryKind::Missing) => {}
            }
        }
    }
    all_files.sort();
    if all_files.len() > max_files {
        truncated = true;
        all_files.truncate(max_files);
    }
    CollectedFiles {
        files: all_files,
        mandatory: BTreeSet::new(),
        truncated,
    }
}

pub fn collect_skill_files(
    root: &Path,
    manifest: &Path,
    manifest_max_bytes: u64,
    max_referenced_files: usize,
    max_files: usize,
    max_dir_entries: usize,
    fs: &dyn LocalFsPort,
) -> CollectedFiles {
    let refs =
        extract_skill_references(root, manifest, manifest_max_bytes, max_referenced_files, fs);
    let mut mandatory = BTreeSet::new();
    mandatory.insert(manifest.to_path_buf());
    for file in refs.files {
        mandatory.insert(file);
    }
    let mut collected = collect_files_bounded(root, max_files, max_dir_entries, fs);
    collected.truncated |= refs.truncated;
    for req in &mandatory {
        if !collected.files.contains(req) {
            collected.files.push(req.clone());
        }
    }
    collected.files.sort();
    collected.files.dedup();
    collected.mandatory = mandatory;
    collected
}

fn normalize_ref(raw: &str) -> Option<&str> {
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
    let has_ext = stripped.rsplit_once('.').is_some_and(|(_, ext)| {
        !ext.is_empty() && ext.len() <= 8 && ext.bytes().all(|b| b.is_ascii_alphanumeric())
    });
    (stripped.contains('/') || has_ext).then_some(stripped)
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

fn scan_valid_utf8_spans(
    bytes: &[u8],
    has_scripts: &mut bool,
    broad_tools: &mut bool,
    bidi: &mut bool,
) {
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                inspect_text_risks(valid, has_scripts, broad_tools, bidi);
                break;
            }
            Err(err) => {
                let good = err.valid_up_to();
                if let Some(prefix) = rest.get(..good).and_then(|s| std::str::from_utf8(s).ok()) {
                    inspect_text_risks(prefix, has_scripts, broad_tools, bidi);
                }
                let skip =
                    good.saturating_add(err.error_len().unwrap_or(rest.len().saturating_sub(good)));
                rest = rest.get(skip..).unwrap_or(&[]);
            }
        }
    }
}

fn inspect_text_risks(text: &str, has_scripts: &mut bool, broad_tools: &mut bool, bidi: &mut bool) {
    if !*bidi
        && text.chars().any(|ch| {
            matches!(
                ch,
                '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
        })
    {
        *bidi = true;
    }
    let lower = text.to_ascii_lowercase();
    if !*broad_tools && BROAD_TOOL_PATTERNS.iter().any(|pat| lower.contains(pat)) {
        *broad_tools = true;
    }
    if !*has_scripts
        && (lower.contains("```bash") || lower.contains("```sh") || lower.contains("```powershell"))
    {
        *has_scripts = true;
    }
}
