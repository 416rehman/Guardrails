// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Finds console paths written as literals in web and desktop code, and deep links that
//! name a route id the registry does not have (design/27 section 3.6: links resolve by
//! route id, never by path).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::loader_extra::ensure_not_symlink;
use crate::model::GenError;
use crate::route_model::RouteTree;

/// Source trees whose code must navigate by route id.
pub const SCANNED_ROOTS: [&str; 3] = ["web/apps", "web/packages", "desktop/grdr-desktop/src"];
const SKIPPED_DIRS: [&str; 4] = ["node_modules", "dist", "__tests__", "target"];
const DEEP_LINK: &str = "grdr://open/";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteLiteral {
    pub file: PathBuf,
    pub line: usize,
    pub text: String,
    pub fix: &'static str,
}

/// Scans [`SCANNED_ROOTS`] under `repo_root`.
pub fn scan_repo(repo_root: &Path, tree: &RouteTree) -> Result<Vec<RouteLiteral>, GenError> {
    let mut files = Vec::new();
    for root in SCANNED_ROOTS {
        collect(&repo_root.join(root), &mut files)?;
    }
    files.sort();
    let mut found = scan_files(&files, tree)?;
    for literal in &mut found {
        if let Ok(rel) = literal.file.strip_prefix(repo_root) {
            literal.file = rel.to_path_buf();
        }
    }
    Ok(found)
}

pub fn scan_files(files: &[PathBuf], tree: &RouteTree) -> Result<Vec<RouteLiteral>, GenError> {
    let heads: BTreeSet<&str> = tree
        .routes
        .iter()
        .filter_map(|r| r.path.trim_start_matches('/').split('/').next())
        .filter(|h| !h.is_empty())
        .collect();
    let ids: BTreeSet<&str> = tree.routes.iter().map(|r| r.spec.id.as_str()).collect();
    let mut found = Vec::new();
    for file in files {
        let text = fs::read_to_string(file).map_err(|source| GenError::Io {
            path: file.clone(),
            source,
        })?;
        for (index, line) in text.lines().enumerate() {
            let line_no = index.saturating_add(1);
            for literal in quoted_paths(line) {
                if heads.contains(literal) {
                    found.push(RouteLiteral {
                        file: file.clone(),
                        line: line_no,
                        text: format!("/{literal}"),
                        fix: "navigate by route id (routePath or routeLink), never by a literal path",
                    });
                }
            }
            for target in deep_links(line) {
                if !ids.contains(target) {
                    found.push(RouteLiteral {
                        file: file.clone(),
                        line: line_no,
                        text: format!("{DEEP_LINK}{target}"),
                        fix: "deep links name a route id from contracts/interface/routes.toml",
                    });
                }
            }
        }
    }
    Ok(found)
}

/// Renders findings as one validation error.
pub fn literals_error(found: &[RouteLiteral]) -> GenError {
    let detail = found
        .iter()
        .map(|f| {
            format!(
                "{}:{}: '{}': {}",
                f.file.display().to_string().replace('\\', "/"),
                f.line,
                f.text,
                f.fix
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    GenError::Validation {
        file: "web and desktop sources".to_owned(),
        detail,
    }
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), GenError> {
    if !dir.is_dir() {
        return Ok(());
    }
    ensure_not_symlink(dir, "route literal scan")?;
    let entries = fs::read_dir(dir).map_err(|source| GenError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| GenError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let file_type = entry.file_type().map_err(|source| GenError::Io {
            path: path.clone(),
            source,
        })?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if !SKIPPED_DIRS.contains(&name.as_str()) {
                collect(&path, out)?;
            }
        } else if is_source(&name) {
            out.push(path);
        }
    }
    Ok(())
}

fn is_source(name: &str) -> bool {
    let generated = name.contains("generated");
    let test = name.contains(".test.");
    !generated && !test && [".ts", ".tsx", ".rs"].iter().any(|ext| name.ends_with(ext))
}

/// First path segments of string literals that start with `/`.
fn quoted_paths(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    for (i, pair) in bytes.windows(2).enumerate() {
        let [quote, slash] = pair else { continue };
        if !matches!(quote, b'"' | b'\'' | b'`') || *slash != b'/' {
            continue;
        }
        let start = i.saturating_add(2);
        let rest = line.get(start..).unwrap_or_default();
        let end = rest
            .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
            .unwrap_or(rest.len());
        let head = rest.get(..end).unwrap_or_default();
        let next = rest.get(end..).and_then(|r| r.chars().next());
        if !head.is_empty() && matches!(next, Some('/' | '"' | '\'' | '`' | '?' | '#' | '$')) {
            out.push(head);
        }
    }
    out
}

/// Route ids named by `grdr://open/<id>` literals.
fn deep_links(line: &str) -> Vec<&str> {
    line.match_indices(DEEP_LINK)
        .filter_map(|(at, _)| line.get(at.saturating_add(DEEP_LINK.len())..))
        .map(|rest| {
            let end = rest
                .find(|c: char| {
                    !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_')
                })
                .unwrap_or(rest.len());
            rest.get(..end).unwrap_or_default()
        })
        .filter(|id| !id.is_empty())
        .collect()
}
