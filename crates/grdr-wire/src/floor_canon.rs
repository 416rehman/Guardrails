// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Lexical canonical form of a floor target or pattern (`docs/design/12`, `D-02`): the same
//! command or path spelled with backslashes, shell quotes, runs of whitespace, `.` and `..`
//! segments or split short flags reads the same. A floor row decides on the raw and the
//! canonical spelling, so canonicalising only ever adds matches.

use std::borrow::Cow;

/// The canonical spelling of `raw`. Borrowed, with no allocation, when `raw` is already canonical.
#[must_use]
pub fn canonical_form(raw: &str) -> Cow<'_, str> {
    if is_canonical(raw) {
        Cow::Borrowed(raw)
    } else {
        Cow::Owned(build(raw))
    }
}

fn is_canonical(raw: &str) -> bool {
    if raw.bytes().any(is_folded_byte) {
        return false;
    }
    let inner = raw.strip_prefix(' ').unwrap_or(raw);
    let inner = inner.strip_suffix(' ').unwrap_or(inner);
    if inner.is_empty() {
        return raw.len() < 2;
    }
    let mut after_flags = false;
    for token in inner.split(' ') {
        if token.is_empty() || !path_token_is_canonical(token) {
            return false;
        }
        let flags = flag_letters(token);
        if flags.is_some() && after_flags {
            return false;
        }
        if flags.is_some_and(|letters| !letters_are_ordered(letters)) {
            return false;
        }
        after_flags = flags.is_some();
    }
    true
}

fn is_folded_byte(byte: u8) -> bool {
    matches!(byte, b'\\' | b'\'' | b'"') || (byte.is_ascii_whitespace() && byte != b' ')
}

fn build(raw: &str) -> String {
    let folded: String = raw
        .chars()
        .filter(|ch| !matches!(ch, '\'' | '"'))
        .map(|ch| match ch {
            '\\' => '/',
            ch if ch.is_ascii_whitespace() => ' ',
            ch => ch,
        })
        .collect();
    let mut tokens: Vec<String> = Vec::new();
    let mut flags: Vec<u8> = Vec::new();
    for token in folded.split(' ').filter(|token| !token.is_empty()) {
        if let Some(letters) = flag_letters(token) {
            flags.extend_from_slice(letters.as_bytes());
            continue;
        }
        tokens.extend(take_flag_cluster(&mut flags));
        tokens.push(collapse_path(token).into_owned());
    }
    tokens.extend(take_flag_cluster(&mut flags));
    // A pattern's edge space is part of what it matches (`rm ` is not `rmdir`).
    let edge = |space: bool| if space { " " } else { "" };
    let (lead, trail) = (folded.starts_with(' '), folded.ends_with(' '));
    if tokens.is_empty() {
        return edge(lead || trail).to_owned();
    }
    format!("{}{}{}", edge(lead), tokens.join(" "), edge(trail))
}

fn take_flag_cluster(flags: &mut Vec<u8>) -> Option<String> {
    if flags.is_empty() {
        return None;
    }
    flags.sort_by_key(|byte| (byte.to_ascii_lowercase(), *byte));
    flags.dedup();
    let cluster: String = flags.drain(..).map(char::from).collect();
    Some(format!("-{cluster}"))
}

/// The letters of a short flag cluster such as `-rf`; `--long`, `-` and `-9` are not clusters.
fn flag_letters(token: &str) -> Option<&str> {
    let letters = token.strip_prefix('-')?;
    (!letters.is_empty() && letters.bytes().all(|byte| byte.is_ascii_alphabetic()))
        .then_some(letters)
}

fn letters_are_ordered(letters: &str) -> bool {
    letters
        .bytes()
        .zip(letters.bytes().skip(1))
        .all(|(a, b)| (a.to_ascii_lowercase(), a) < (b.to_ascii_lowercase(), b))
}

fn has_uri_scheme(token: &str) -> bool {
    token.contains("://")
}

/// Splits the root off a path token: `//` (a UNC share) stays, any other run of slashes is one.
fn split_root(token: &str) -> (&'static str, &str) {
    if let Some(rest) = token.strip_prefix("//")
        && !rest.starts_with('/')
    {
        return ("//", rest);
    }
    match token.trim_start_matches('/') {
        rest if rest.len() < token.len() => ("/", rest),
        rest => ("", rest),
    }
}

fn path_token_is_canonical(token: &str) -> bool {
    if !token.contains('/') || has_uri_scheme(token) {
        return true;
    }
    let (root, rest) = split_root(token);
    let absolute = !root.is_empty();
    if absolute
        && token
            .get(root.len()..)
            .is_some_and(|tail| tail.starts_with('/'))
    {
        return false;
    }
    let body = rest.strip_suffix('/').unwrap_or(rest);
    if body.is_empty() {
        return absolute;
    }
    let mut seen_normal = false;
    for segment in body.split('/') {
        match segment {
            "" | "." => return false,
            ".." if absolute || seen_normal => return false,
            ".." => {}
            _ => seen_normal = true,
        }
    }
    true
}

fn collapse_path(token: &str) -> Cow<'_, str> {
    if path_token_is_canonical(token) {
        return Cow::Borrowed(token);
    }
    let (root, rest) = split_root(token);
    let absolute = !root.is_empty();
    let mut kept: Vec<&str> = Vec::new();
    for segment in rest.split('/') {
        match segment {
            "" | "." => {}
            ".." => match kept.last() {
                Some(&top) if top != ".." && !top.ends_with(':') => {
                    kept.pop();
                }
                Some(&top) if top != ".." => {}
                None if absolute => {}
                _ => kept.push(".."),
            },
            segment => kept.push(segment),
        }
    }
    let mut out = String::from(root);
    out.push_str(&kept.join("/"));
    if rest.ends_with('/') && !kept.is_empty() {
        out.push('/');
    }
    if out.is_empty() {
        out.push('.');
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_spellings_table() {
        for (raw, want) in [
            (r".claude\settings.json", ".claude/settings.json"),
            ("./src/../.claude/./settings.json", ".claude/settings.json"),
            (
                "/work/.claude//settings.json",
                "/work/.claude/settings.json",
            ),
            (
                "/work/a/b/../../.claude/settings.json",
                "/work/.claude/settings.json",
            ),
            ("/../../etc/passwd", "/etc/passwd"),
            ("../x/./y", "../x/y"),
            (
                r"C:\Users\me\..\.claude\settings.json",
                "C:/Users/.claude/settings.json",
            ),
            (r"\\srv\share\.\x", "//srv/share/x"),
            ("rm -r -f /", "rm -fr /"),
            ("rm -rf /", "rm -fr /"),
            ("rm -Rf /", "rm -fR /"),
            ("rm \"-r\" '-f' /", "rm -fr /"),
            ("r\"m\"   -rf\t/", "rm -fr /"),
            ("git commit --no-verify", "git commit --no-verify"),
            ("curl https://a.test//x/../y", "curl https://a.test//x/../y"),
            ("rm -rf -- -x", "rm -fr -- -x"),
            ("  ls  ", " ls "),
            ("rm ", "rm "),
            (" -r  -f ", " -fr "),
            ("   ", " "),
        ] {
            assert_eq!(canonical_form(raw), want, "{raw:?}");
        }
    }

    #[test]
    fn canonical_input_is_borrowed_and_canonical_form_is_idempotent() {
        for raw in [
            "",
            " ",
            "ls",
            "rm ",
            " -v ",
            "rm -fr /",
            "/work/.claude/settings.json",
            "../x/y",
            "//srv/share/x",
            "https://a.test/x//y",
            "cat src/main.rs",
            "-- -x",
        ] {
            assert!(matches!(canonical_form(raw), Cow::Borrowed(_)), "{raw:?}");
        }
        for raw in [
            r".claude\settings.json",
            "rm -r -f /",
            "a/./b/../c//d",
            "\"x\" 'y'  z",
            "///etc///passwd",
        ] {
            let once = canonical_form(raw).into_owned();
            assert!(
                matches!(canonical_form(&once), Cow::Borrowed(_)),
                "{once:?}"
            );
        }
    }
}
