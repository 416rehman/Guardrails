// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Every visible string of the desktop console is a language token and every radius and icon size
//! comes from the design tokens (D-69), so a translation or a designer reaches the screens without
//! editing them.

use std::fs;
use std::path::{Path, PathBuf};

const SKIPPED: &[&str] = &[
    "ipc_client.rs",
    "ipc_decode.rs",
    "ipc_snapshot.rs",
    "ipc_transport.rs",
    "icons.rs",
    "scenes.rs",
    "theme.rs",
    "tokens.rs",
    "words.rs",
];

fn source_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            source_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !SKIPPED.iter().any(|name| path.ends_with(name))
        {
            out.push(path);
        }
    }
}

/// The production part of a source file: no comments, and nothing from the test module on.
fn production_lines(text: &str) -> Vec<(usize, &str)> {
    let mut lines = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim() == "#[cfg(test)]" {
            break;
        }
        if !line.trim_start().starts_with("//") {
            lines.push((index.saturating_add(1), line));
        }
    }
    lines
}

/// The string literals of one line, without escapes resolved.
fn literals(line: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut current: Option<String> = None;
    let mut escaped = false;
    for ch in line.chars() {
        match current.as_mut() {
            None => {
                if ch == '"' {
                    current = Some(String::new());
                }
            }
            Some(open) => {
                if escaped {
                    escaped = false;
                    open.push(ch);
                } else if ch == '\\' {
                    escaped = true;
                    open.push(ch);
                } else if ch == '"' {
                    found.extend(current.take());
                } else {
                    open.push(ch);
                }
            }
        }
    }
    found
}

/// A literal a person would read: a word of letters, with some lower case, that starts a sentence
/// or holds a space. Ids such as `nav-home` or `AL0` and format glue made of braces and
/// punctuation are not.
fn is_visible_english(literal: &str) -> bool {
    let mut text = String::new();
    let mut depth = 0_u32;
    for ch in literal.chars() {
        match ch {
            '{' => depth = depth.saturating_add(1),
            '}' => depth = depth.saturating_sub(1),
            _ if depth == 0 => text.push(ch),
            _ => {}
        }
    }
    let has_word = text
        .as_bytes()
        .windows(2)
        .any(|pair| pair.iter().all(u8::is_ascii_alphabetic));
    let has_lower = text.chars().any(|ch| ch.is_ascii_lowercase());
    let starts_upper = text
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_uppercase());
    has_word && has_lower && (starts_upper || text.contains(' '))
}

fn is_raw_size(line: &str) -> bool {
    line.split(".radius(").skip(1).any(|rest| {
        rest.trim_start()
            .starts_with(|ch: char| ch.is_ascii_digit())
    })
}

fn is_raw_icon_size(line: &str) -> bool {
    line.split("icon(").skip(1).any(|args| {
        args.split(')')
            .next()
            .and_then(|inside| inside.rsplit(',').next())
            .is_some_and(|last| last.trim().parse::<f32>().is_ok())
    })
}

#[test]
fn screens_and_kit_hold_no_english_literals_or_raw_radii() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    source_files(&root, &mut files);
    assert!(!files.is_empty(), "no desktop sources found under {root:?}");

    let mut offences = Vec::new();
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else {
            offences.push(format!("{}: unreadable", path.display()));
            continue;
        };
        for (number, line) in production_lines(&text) {
            let trimmed = line.trim_start();
            if trimmed.starts_with("use ")
                || trimmed.starts_with("#[")
                || trimmed.starts_with("mod ")
            {
                continue;
            }
            for literal in literals(line) {
                if is_visible_english(&literal) {
                    offences.push(format!(
                        "{}:{number}: English literal {literal:?}",
                        path.display()
                    ));
                }
            }
            if is_raw_size(line) || is_raw_icon_size(line) {
                offences.push(format!(
                    "{}:{number}: raw radius or icon size, use the design tokens",
                    path.display()
                ));
            }
        }
    }
    assert!(offences.is_empty(), "{}", offences.join("\n"));
}
