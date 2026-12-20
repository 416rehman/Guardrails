// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Lightweight `$WORKSPACE/` route extraction, `SKILL.md` reference discovery, identity hashing,
//! and streaming text risk checks for `grdr-daemon` (keeps daemon parser-free, `ARCH-004`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use grdr_crypto::{Sha256Hasher, domain_sha256_digest, encode_lower_hex};
use grdr_model::{ArtifactKind, ArtifactScope};
use grdr_ports::{LocalFsPort, validate_safe_rel_path};

use crate::catalogue_guard::embedded_agent_yamls;

const IDENTITY_DOMAIN: &str = "grdr.artifact.identity";
const ID_DIGEST_BYTES: usize = 16;
const BASE32_ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz234567";
const BASE32_BITS: usize = 5;
const BASE32_GROUP_BYTES: usize = 5;
const TEXT_OVERLAP_BYTES: usize = 128;
const BROAD_TOOL_PATTERNS: &[&str] = &[
    "bash(*)",
    "allowed-tools: *",
    "allowed_tools: *",
    "dangerously-skip-permissions",
    "bypasspermissions",
    "tools: *",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum WsScanMode {
    SkillDirs,
    MarkdownFiles,
    CursorRuleFiles,
    SingleFile,
}

#[derive(Debug, Clone)]
pub(crate) struct WsRoute {
    pub(crate) rel_path: String,
    pub(crate) kind: ArtifactKind,
    pub(crate) mode: WsScanMode,
    pub(crate) source_agents: BTreeSet<String>,
}

pub(crate) struct WorkspaceRouteSet {
    pub(crate) digest_hex: String,
    pub(crate) routes: Vec<WsRoute>,
}

#[derive(Default)]
pub(crate) struct TextRiskState {
    pub(crate) has_scripts: bool,
    pub(crate) broad_tools: bool,
    pub(crate) bidi: bool,
    tail: Vec<u8>,
}

impl TextRiskState {
    pub(crate) fn feed(&mut self, chunk: &[u8]) {
        let mut window = Vec::with_capacity(self.tail.len().saturating_add(chunk.len()));
        window.extend_from_slice(&self.tail);
        window.extend_from_slice(chunk);
        scan_utf8_spans(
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

pub(crate) fn load_workspace_route_set() -> WorkspaceRouteSet {
    let mut specs: BTreeMap<(String, u8), WsRoute> = BTreeMap::new();
    for (_, raw) in embedded_agent_yamls() {
        extract_agent_workspace_routes(raw, &mut specs);
    }
    let routes: Vec<WsRoute> = specs.into_values().collect();
    let mut hasher = Sha256Hasher::new();
    for route in &routes {
        hasher.update(kind_tag(route.kind).as_bytes());
        hasher.update(b"\0");
        hasher.update(route.rel_path.as_bytes());
        hasher.update(b"\n");
    }
    WorkspaceRouteSet {
        digest_hex: encode_lower_hex(&hasher.finalize_digest()),
        routes,
    }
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
    manifest: &Path,
    manifest_max_bytes: u64,
    max_referenced_files: usize,
    fs: &dyn LocalFsPort,
) -> (Vec<PathBuf>, bool) {
    let Ok(bytes) = fs.read_bounded_regular_bytes(manifest, manifest_max_bytes) else {
        return (Vec::new(), true);
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut candidates = BTreeSet::new();
    collect_markdown_links(&text, &mut candidates);
    collect_backtick_refs(&text, &mut candidates);
    collect_frontmatter_refs(&text, &mut candidates);

    let mut files = Vec::new();
    let mut truncated = false;
    for raw in candidates {
        let Some(rel) = normalize_ref(&raw) else {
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
    (files, truncated)
}

pub(crate) fn artifact_id(
    kind: ArtifactKind,
    scope: ArtifactScope,
    route: &str,
    item: &str,
) -> String {
    let payload = [kind_tag(kind), scope_tag(scope), route, item].join("\0");
    let digest = domain_sha256_digest(IDENTITY_DOMAIN, payload.as_bytes());
    let head: Vec<u8> = digest.iter().copied().take(ID_DIGEST_BYTES).collect();
    format!("{}_{}", id_prefix(kind), encode_base32(&head))
}

pub(crate) fn clean_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    raw.strip_prefix("//?/").unwrap_or(&raw).to_owned()
}

fn extract_agent_workspace_routes(raw: &str, out: &mut BTreeMap<(String, u8), WsRoute>) {
    let mut agent_name = String::new();
    let mut agent_id = String::new();
    let mut in_routes = false;
    let mut in_artifacts = false;
    let mut active_kind: Option<(ArtifactKind, WsScanMode)> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len().saturating_sub(line.trim_start().len());
        if indent == 0 {
            in_routes = trimmed == "routes:";
            in_artifacts = false;
            active_kind = None;
            if let Some(val) = trimmed.strip_prefix("name:") {
                agent_name = strip_quotes(val);
            } else if let Some(val) = trimmed.strip_prefix("id:") {
                agent_id = strip_quotes(val);
            }
            continue;
        }
        if !in_routes {
            continue;
        }
        if indent == 2 {
            in_artifacts = trimmed == "artifacts:";
            active_kind = None;
            continue;
        }
        if !in_artifacts {
            continue;
        }
        let label = if agent_name.is_empty() {
            agent_id.as_str()
        } else {
            agent_name.as_str()
        };
        if indent == 4 {
            active_kind = None;
            let Some((lhs, rhs)) = trimmed.split_once(':') else {
                continue;
            };
            let Some((kind, default_mode)) = artifact_kind_for_key(lhs.trim()) else {
                continue;
            };
            let val = rhs.trim();
            if val.is_empty() {
                active_kind = Some((kind, default_mode));
            } else {
                for item in parse_inline_list(val) {
                    push_ws_route(out, &item, kind, default_mode, label);
                }
            }
            continue;
        }
        if indent == 6
            && let Some((kind, default_mode)) = active_kind
            && let Some(item_raw) = trimmed.strip_prefix("- ")
        {
            push_ws_route(out, &strip_quotes(item_raw), kind, default_mode, label);
        }
    }
}

fn artifact_kind_for_key(key: &str) -> Option<(ArtifactKind, WsScanMode)> {
    match key {
        "skills" => Some((ArtifactKind::Skill, WsScanMode::SkillDirs)),
        "rules" => Some((ArtifactKind::Rule, WsScanMode::MarkdownFiles)),
        "commands" => Some((ArtifactKind::Command, WsScanMode::MarkdownFiles)),
        "subagents" => Some((ArtifactKind::Subagent, WsScanMode::MarkdownFiles)),
        _ => None,
    }
}

fn push_ws_route(
    out: &mut BTreeMap<(String, u8), WsRoute>,
    template: &str,
    kind: ArtifactKind,
    default_mode: WsScanMode,
    agent_label: &str,
) {
    let Some(rest) = template.strip_prefix("$WORKSPACE/") else {
        return;
    };
    let rel = rest.trim_end_matches('/');
    if rel.is_empty() || validate_safe_rel_path(rel, false, false, false).is_err() {
        return;
    }
    let mode = if kind == ArtifactKind::Rule && rel.ends_with(".cursor/rules") {
        WsScanMode::CursorRuleFiles
    } else if kind == ArtifactKind::Rule
        && (rel.ends_with(".md")
            || rel.ends_with(".yml")
            || rel.ends_with(".yaml")
            || rel.contains("rules") && rel.rsplit('/').next().is_some_and(|n| n.starts_with('.')))
    {
        WsScanMode::SingleFile
    } else {
        default_mode
    };
    let rank = match kind {
        ArtifactKind::Skill => 0,
        ArtifactKind::Plugin => 1,
        ArtifactKind::Rule => 2,
        ArtifactKind::Command => 3,
        ArtifactKind::Subagent => 4,
        ArtifactKind::Other => 5,
    };
    out.entry((rel.to_owned(), rank))
        .or_insert_with(|| WsRoute {
            rel_path: rel.to_owned(),
            kind,
            mode,
            source_agents: BTreeSet::new(),
        })
        .source_agents
        .insert(agent_label.to_owned());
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

fn kind_tag(kind: ArtifactKind) -> &'static str {
    match kind {
        ArtifactKind::Skill => "skl",
        ArtifactKind::Rule => "rul",
        ArtifactKind::Plugin => "plg",
        ArtifactKind::Command => "cmd",
        ArtifactKind::Subagent => "sub",
        ArtifactKind::Other => "oth",
    }
}

fn scope_tag(scope: ArtifactScope) -> &'static str {
    match scope {
        ArtifactScope::User => "usr",
        ArtifactScope::Workspace => "ws",
        ArtifactScope::Managed => "mng",
    }
}

fn id_prefix(kind: ArtifactKind) -> &'static str {
    match kind {
        ArtifactKind::Skill => "skl",
        ArtifactKind::Plugin => "plg",
        _ => "art",
    }
}

fn encode_base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    for group in bytes.chunks(BASE32_GROUP_BYTES) {
        let bits = group.len().saturating_mul(8);
        let chars = bits.div_ceil(BASE32_BITS);
        let pad = chars.saturating_mul(BASE32_BITS).saturating_sub(bits);
        let value = group.iter().fold(0u64, |acc, byte| {
            acc.saturating_mul(256).saturating_add(u64::from(*byte))
        });
        let mut rest = value.saturating_mul(2u64.saturating_pow(u32::try_from(pad).unwrap_or(0)));
        let mut digits = Vec::with_capacity(chars);
        for _ in 0..chars {
            let index = usize::try_from(rest % 32).unwrap_or(0);
            digits.extend(
                BASE32_ALPHABET
                    .as_bytes()
                    .get(index)
                    .map(|b| char::from(*b)),
            );
            rest /= 32;
        }
        out.extend(digits.iter().rev());
    }
    out
}

fn strip_quotes(val: &str) -> String {
    let t = val.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        inner.to_owned()
    } else if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        inner.to_owned()
    } else {
        t.to_owned()
    }
}

fn parse_inline_list(val: &str) -> Vec<String> {
    let Some(inner) = val
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    else {
        return Vec::new();
    };
    inner
        .split(',')
        .map(strip_quotes)
        .filter(|s| !s.is_empty())
        .collect()
}

fn scan_utf8_spans(bytes: &[u8], has_scripts: &mut bool, broad_tools: &mut bool, bidi: &mut bool) {
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                inspect_text(valid, has_scripts, broad_tools, bidi);
                break;
            }
            Err(err) => {
                let good = err.valid_up_to();
                if let Some(prefix) = rest.get(..good).and_then(|s| std::str::from_utf8(s).ok()) {
                    inspect_text(prefix, has_scripts, broad_tools, bidi);
                }
                let skip =
                    good.saturating_add(err.error_len().unwrap_or(rest.len().saturating_sub(good)));
                rest = rest.get(skip..).unwrap_or(&[]);
            }
        }
    }
}

fn inspect_text(text: &str, has_scripts: &mut bool, broad_tools: &mut bool, bidi: &mut bool) {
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
    if !*broad_tools && BROAD_TOOL_PATTERNS.iter().any(|p| lower.contains(p)) {
        *broad_tools = true;
    }
    if !*has_scripts
        && (lower.contains("```bash") || lower.contains("```sh") || lower.contains("```powershell"))
    {
        *has_scripts = true;
    }
}
