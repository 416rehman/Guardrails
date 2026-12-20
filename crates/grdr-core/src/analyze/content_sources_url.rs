// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Structural remote URL matching and clause/wrapper expansion for content-source classification.

use std::net::Ipv6Addr;

use url::Url;

use crate::analyze::cmd::CommandTree;
use crate::analyze::cmd_wrappers::{extract_wrapper_invocations, unwrap_prefix_command};
use crate::analyze::exec_tokenize::tokenize_shell_for_decode;
use crate::analyze::mcp_content::is_invisible_or_bidi_char;
use crate::analyze::net_ip::parse_non_canonical_ipv4;

const MAX_WRAPPER_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoteScheme {
    Https,
    Http,
    Ssh,
    Git,
    Ftp,
    Ftps,
    Sftp,
    Gopher,
    Dict,
    Ldap,
    Ldaps,
    Tftp,
}

impl RemoteScheme {
    fn from_str(raw: &str) -> Option<Self> {
        match raw {
            "https" | "git+https" => Some(Self::Https),
            "http" => Some(Self::Http),
            "ssh" | "git+ssh" => Some(Self::Ssh),
            "git" => Some(Self::Git),
            "ftp" => Some(Self::Ftp),
            "ftps" => Some(Self::Ftps),
            "sftp" => Some(Self::Sftp),
            "gopher" => Some(Self::Gopher),
            "dict" => Some(Self::Dict),
            "ldap" => Some(Self::Ldap),
            "ldaps" => Some(Self::Ldaps),
            "tftp" => Some(Self::Tftp),
            _ => None,
        }
    }

    const fn default_port(self) -> Option<u16> {
        match self {
            Self::Https => Some(443),
            Self::Http => Some(80),
            Self::Ssh | Self::Sftp => Some(22),
            Self::Git => Some(9418),
            Self::Ftp => Some(21),
            Self::Ftps => Some(990),
            Self::Gopher => Some(70),
            Self::Dict => Some(2628),
            Self::Ldap => Some(389),
            Self::Ldaps => Some(636),
            Self::Tftp => Some(69),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedRemote {
    scheme: RemoteScheme,
    host: String,
    effective_port: Option<u16>,
    path_segments: Vec<String>,
}

/// Returns true when `remote` matches an entry in `org_remotes` at a strict scheme, host, port, and path boundary.
#[must_use]
pub fn is_org_remote(remote: &str, org_remotes: &[String]) -> bool {
    let Some(norm_remote) = normalize_remote_for_match(remote) else {
        return false;
    };
    org_remotes.iter().any(|entry| {
        let Some(norm_prefix) = normalize_remote_for_match(entry) else {
            return false;
        };
        if norm_remote.scheme != norm_prefix.scheme
            || norm_remote.host != norm_prefix.host
            || norm_remote.effective_port != norm_prefix.effective_port
        {
            return false;
        }
        norm_remote.path_segments.len() >= norm_prefix.path_segments.len()
            && norm_remote
                .path_segments
                .iter()
                .zip(norm_prefix.path_segments.iter())
                .all(|(got, want)| got == want)
    })
}

fn normalize_remote_for_match(raw: &str) -> Option<NormalizedRemote> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi_char(c))
    {
        return None;
    }
    if trimmed.contains("://") {
        let parsed = Url::parse(trimmed).ok()?;
        let scheme = RemoteScheme::from_str(parsed.scheme())?;
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return None;
        }
        // Reject authority userinfo on non-SSH schemes so `user@evil` cannot spoof org prefixes.
        if scheme != RemoteScheme::Ssh
            && (!parsed.username().is_empty() || parsed.password().is_some())
        {
            return None;
        }
        let host = parsed.host_str()?.trim().to_ascii_lowercase();
        if host.is_empty() || host.contains('\\') {
            return None;
        }
        let effective_port = parsed.port().or_else(|| scheme.default_port());
        let path_segments = decode_and_check_path_segments(parsed.path())?;
        return Some(NormalizedRemote {
            scheme,
            host,
            effective_port,
            path_segments,
        });
    }

    if let Some((lhs, rhs)) = trimmed.split_once(':') {
        if lhs.is_empty() || rhs.is_empty() || lhs.contains('/') || lhs.contains('?') {
            return None;
        }
        if rhs.starts_with("//") {
            return None;
        }
        // Reject ambiguous `host:8080/path` as SCP and fail closed on numeric prefixes after `:`.
        let rhs_head = rhs.split('/').next().unwrap_or(rhs);
        if !rhs_head.is_empty() && rhs_head.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let (user_opt, host_raw) = match lhs.split_once('@') {
            Some((u, h)) => {
                if u.is_empty() || h.contains('@') {
                    return None;
                }
                (Some(u), h)
            }
            None => (None, lhs),
        };
        if user_opt.is_none() || host_raw.is_empty() || host_raw.contains(']') {
            return None;
        }
        if rhs.contains('?') || rhs.contains('#') {
            return None;
        }
        let path_segments = decode_and_check_path_segments(rhs)?;
        return Some(NormalizedRemote {
            scheme: RemoteScheme::Ssh,
            host: host_raw.to_ascii_lowercase(),
            effective_port: RemoteScheme::Ssh.default_port(),
            path_segments,
        });
    }
    None
}

fn decode_and_check_path_segments(raw_path: &str) -> Option<Vec<String>> {
    let mut segments = Vec::new();
    for raw_seg in raw_path.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let decoded = percent_decode_strict(raw_seg)?;
        if decoded.contains('/')
            || decoded.contains('\\')
            || decoded
                .chars()
                .any(|c| c.is_control() || is_invisible_or_bidi_char(c))
        {
            return None;
        }
        let lower = decoded.to_ascii_lowercase();
        if lower == "." || lower == ".." {
            return None;
        }
        segments.push(lower);
    }
    if let Some(last) = segments.last_mut()
        && let Some(stripped) = last.strip_suffix(".git")
        && !stripped.is_empty()
    {
        *last = stripped.to_owned();
    }
    Some(segments)
}

fn percent_decode_strict(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        let Some(&b) = bytes.get(idx) else {
            break;
        };
        if b == b'%' {
            let hi = bytes.get(idx.checked_add(1)?).copied()?;
            let lo = bytes.get(idx.checked_add(2)?).copied()?;
            let val = (hex_val(hi)? << 4) | hex_val(lo)?;
            if val == 0 {
                return None;
            }
            out.push(val);
            idx = idx.checked_add(3)?;
        } else {
            out.push(b);
            idx = idx.checked_add(1)?;
        }
    }
    String::from_utf8(out).ok()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

pub(crate) fn is_git_remote_operand(op: &str) -> bool {
    let low = op.trim().to_ascii_lowercase();
    if low.starts_with("file://") {
        return false;
    }
    if low.starts_with("ext::") {
        return low.len() > "ext::".len();
    }
    if let Some((scheme, _)) = low.split_once("://") {
        return matches!(
            scheme,
            "http" | "https" | "ssh" | "git" | "git+ssh" | "git+https" | "ftps" | "sftp"
        );
    }
    if let Some((lhs, rhs)) = low.split_once(':') {
        let is_win_drive = lhs.len() == 1 && lhs.bytes().all(|b| b.is_ascii_alphabetic());
        if is_win_drive
            || lhs.is_empty()
            || rhs.is_empty()
            || lhs.contains('/')
            || lhs.contains('\\')
        {
            return false;
        }
        let host = lhs.rsplit_once('@').map_or(lhs, |(_, h)| h);
        return lhs.contains('@')
            || host.contains('.')
            || host == "localhost"
            || is_bracketed_ipv6_host(op.trim())
            || parse_non_canonical_ipv4(host).is_some();
    }
    false
}

pub(crate) fn is_web_url_operand(op: &str) -> bool {
    let trimmed = op.trim();
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("file://") || low.starts_with('/') || low.starts_with('.') {
        return false;
    }
    if let Some((scheme, _)) = low.split_once("://") {
        return matches!(
            scheme,
            "http"
                | "https"
                | "ftp"
                | "ftps"
                | "sftp"
                | "gopher"
                | "dict"
                | "ldap"
                | "ldaps"
                | "tftp"
        );
    }
    if low.contains('\\') {
        return false;
    }
    if is_bracketed_ipv6_host(trimmed) {
        return true;
    }
    let host_part = extract_bare_host(&low);
    !host_part.is_empty()
        && (host_part.contains('.')
            || host_part == "localhost"
            || parse_non_canonical_ipv4(host_part).is_some())
}

fn is_bracketed_ipv6_host(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix('[') else {
        return false;
    };
    let Some((inside, after)) = rest.split_once(']') else {
        return false;
    };
    inside.parse::<Ipv6Addr>().is_ok()
        && (after.is_empty() || after.starts_with(':') || after.starts_with('/'))
}

fn extract_bare_host(low: &str) -> &str {
    let no_path = low.split(['/', '?', '#']).next().unwrap_or(low);
    let no_user = no_path.rsplit_once('@').map_or(no_path, |(_, h)| h);
    no_user.split(':').next().unwrap_or(no_user)
}

pub(crate) fn collect_expanded_clauses(
    target: &str,
    exec_tree: Option<&CommandTree>,
) -> Vec<Vec<String>> {
    let mut initial = if let Some(tree) = exec_tree
        && !tree.clauses.is_empty()
    {
        tree.clauses.iter().map(|c| c.argv.clone()).collect()
    } else {
        split_clauses_fallback(target)
    };
    if exec_tree.is_some() {
        return initial;
    }
    let mut expanded = Vec::new();
    let mut queue: Vec<(Vec<String>, usize)> = initial.drain(..).map(|c| (c, 0)).collect();
    while let Some((clause, depth)) = queue.pop() {
        let stripped = strip_leading_env_assignments(unwrap_prefix_command(&clause));
        let argv = if stripped.is_empty() {
            clause.as_slice()
        } else {
            stripped
        };
        if depth < MAX_WRAPPER_DEPTH {
            for (_dialect, nested) in extract_wrapper_invocations(argv) {
                for sub in split_clauses_fallback(&nested) {
                    queue.push((sub, depth.saturating_add(1)));
                }
            }
            if let Some(sub) = extract_fallback_inline_exec(argv) {
                queue.push((sub, depth.saturating_add(1)));
            }
        }
        expanded.push(argv.to_vec());
    }
    expanded
}

pub(crate) fn split_raw_clauses_preserving_backslash(target: &str) -> Vec<Vec<String>> {
    let mut clauses = Vec::new();
    let mut cur_clause = Vec::new();
    let mut cur_tok = String::new();
    let mut quote: Option<char> = None;
    let mut chars = target.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur_tok.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '\n' | '\r' | ';' | '|' | '&' | '(' | ')' => {
                if !cur_tok.is_empty() {
                    cur_clause.push(std::mem::take(&mut cur_tok));
                }
                if (ch == '|' || ch == '&') && chars.peek() == Some(&ch) {
                    let _ = chars.next();
                }
                push_trimmed_clause(&mut clauses, &mut cur_clause);
            }
            c if c.is_whitespace() => {
                if !cur_tok.is_empty() {
                    cur_clause.push(std::mem::take(&mut cur_tok));
                }
            }
            other => cur_tok.push(other),
        }
    }
    if !cur_tok.is_empty() {
        cur_clause.push(cur_tok);
    }
    push_trimmed_clause(&mut clauses, &mut cur_clause);
    clauses
}

fn push_trimmed_clause(clauses: &mut Vec<Vec<String>>, cur: &mut Vec<String>) {
    if cur.is_empty() {
        return;
    }
    let trimmed = strip_leading_env_assignments(cur);
    if !trimmed.is_empty() {
        clauses.push(trimmed.to_vec());
    }
    cur.clear();
}

fn split_clauses_fallback(target: &str) -> Vec<Vec<String>> {
    let mut clauses = Vec::new();
    let mut cur = Vec::new();
    for line in target.split(['\n', '\r']) {
        for tok in tokenize_shell_for_decode(line) {
            if matches!(tok.as_str(), "&&" | "||" | ";" | "|" | "&" | "(" | ")") {
                push_trimmed_clause(&mut clauses, &mut cur);
            } else {
                cur.push(tok);
            }
        }
        push_trimmed_clause(&mut clauses, &mut cur);
    }
    clauses
}

pub(crate) fn strip_leading_env_assignments(argv: &[String]) -> &[String] {
    let mut idx = 0;
    while let Some(tok) = argv.get(idx) {
        if let Some((name, _)) = tok.split_once('=')
            && !name.is_empty()
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        {
            idx = idx.saturating_add(1);
            continue;
        }
        break;
    }
    argv.get(idx..).unwrap_or(&[])
}

fn extract_fallback_inline_exec(argv: &[String]) -> Option<Vec<String>> {
    let bin = argv
        .first()?
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if bin == "xargs" {
        let mut idx = 1;
        while let Some(tok) = argv.get(idx) {
            if tok == "--" {
                idx = idx.saturating_add(1);
                break;
            }
            if tok.starts_with('-') {
                idx = idx.saturating_add(1);
                if matches!(tok.as_str(), "-I" | "-n" | "-P" | "-L" | "-d" | "-E" | "-s") {
                    idx = idx.saturating_add(1);
                }
                continue;
            }
            break;
        }
        let rest = argv.get(idx..)?;
        return (!rest.is_empty()).then(|| rest.to_vec());
    }
    if bin == "find"
        && let Some(pos) = argv.iter().position(|a| a == "-exec" || a == "-execdir")
        && let Some(slice) = argv.get(pos.saturating_add(1)..)
    {
        let end = slice
            .iter()
            .position(|a| a == ";" || a == "+" || a == r"\;")
            .unwrap_or(slice.len());
        let cmd = slice.get(..end)?;
        return (!cmd.is_empty()).then(|| cmd.to_vec());
    }
    None
}
