// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded brace expansion, ordered glob evaluation, and protected-pattern reachability checks.

use crate::analyze::pack_lists_data::PathRulePatterns;

const MAX_BRACE_BRANCHES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchGlobRule {
    Include(String),
    Exclude(String),
    ExcludeFile(String),
    ExcludeDir(String),
}

pub(super) struct GlobEvalContext<'a> {
    pub(super) include_hidden: bool,
    pub(super) last_match_wins: bool,
    pub(super) case_sensitive: bool,
    pub(super) extension_suffixes: &'a [String],
    pub(super) rules: &'a [SearchGlobRule],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExcludeKind {
    Unified,
    FileOnly,
    DirOnly,
}

#[derive(Clone)]
enum ExpandedRule {
    Include(String),
    Exclude(String),
    ExcludeFile(String),
    ExcludeDir(String),
}

pub(super) fn first_reachable_probe(
    root: &str,
    patterns: &PathRulePatterns,
    ctx: &GlobEvalContext<'_>,
) -> Option<String> {
    let root_trim = root.trim_end_matches('/');
    let root_lower = root_trim.to_ascii_lowercase();
    let expanded = expand_rules(ctx.rules);
    let candidates = patterns
        .exact
        .iter()
        .chain(&patterns.prefixes)
        .chain(&patterns.contains)
        .chain(&patterns.segments)
        .chain(&patterns.env_exact_segments)
        .chain(&patterns.env_segment_prefixes);
    for pat in candidates {
        if pat.is_empty() {
            continue;
        }
        if pat.starts_with('/') {
            let pat_lower = pat.to_ascii_lowercase();
            let reachable = root_lower.is_empty()
                || pat_lower.starts_with(&format!("{root_lower}/"))
                || pat_lower == root_lower;
            if !reachable {
                continue;
            }
        }
        if pattern_excluded(pat, ctx, expanded.as_deref()) {
            continue;
        }
        return Some(representative_path(root_trim, pat, ctx.extension_suffixes));
    }
    None
}

fn expand_rules(rules: &[SearchGlobRule]) -> Option<Vec<ExpandedRule>> {
    let mut out = Vec::new();
    for rule in rules {
        let (kind, raw) = match rule {
            SearchGlobRule::Include(p) => (0u8, p.as_str()),
            SearchGlobRule::Exclude(p) => (1u8, p.as_str()),
            SearchGlobRule::ExcludeFile(p) => (2u8, p.as_str()),
            SearchGlobRule::ExcludeDir(p) => (3u8, p.as_str()),
        };
        let branches = expand_braces_nested(raw)?;
        for b in branches {
            out.push(match kind {
                0 => ExpandedRule::Include(b),
                1 => ExpandedRule::Exclude(b),
                2 => ExpandedRule::ExcludeFile(b),
                _ => ExpandedRule::ExcludeDir(b),
            });
        }
    }
    Some(out)
}

fn expand_braces_nested(pattern: &str) -> Option<Vec<String>> {
    let mut queue = vec![pattern.to_owned()];
    let mut done = Vec::new();
    while let Some(cur) = queue.pop() {
        let Some((open, close)) = find_innermost_or_top_brace(&cur)? else {
            done.push(cur);
            if done.len() > MAX_BRACE_BRANCHES {
                return None;
            }
            continue;
        };
        let prefix = cur.get(..open)?;
        let inner = cur.get(open.saturating_add(1)..close)?;
        let suffix = cur.get(close.saturating_add(1)..)?;
        for part in inner.split(',') {
            if queue.len().saturating_add(done.len()) >= MAX_BRACE_BRANCHES {
                return None;
            }
            queue.push(format!("{prefix}{part}{suffix}"));
        }
    }
    Some(done)
}

fn find_innermost_or_top_brace(s: &str) -> Option<Option<(usize, usize)>> {
    let mut depth = 0usize;
    let mut start: Option<usize> = None;
    for (idx, ch) in s.char_indices() {
        match ch {
            '{' => {
                if depth == 0 {
                    start = Some(idx);
                }
                depth = depth.saturating_add(1);
            }
            '}' => {
                if depth == 0 {
                    return None;
                }
                depth = depth.saturating_sub(1);
                if depth == 0
                    && let Some(open) = start
                {
                    if s.get(open.saturating_add(1)..idx)
                        .is_some_and(|inner| inner.contains('{'))
                    {
                        let inner_open = s
                            .get(open.saturating_add(1)..idx)
                            .and_then(|sub| sub.rfind('{'))
                            .map(|rel| open.saturating_add(1).saturating_add(rel))?;
                        let inner_close = s
                            .get(inner_open.saturating_add(1)..)
                            .and_then(|sub| sub.find('}'))
                            .map(|rel| inner_open.saturating_add(1).saturating_add(rel))?;
                        return Some(Some((inner_open, inner_close)));
                    }
                    return Some(Some((open, idx)));
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    Some(None)
}

fn pattern_excluded(
    pat: &str,
    ctx: &GlobEvalContext<'_>,
    expanded: Option<&[ExpandedRule]>,
) -> bool {
    let is_ext_suffix = ctx.extension_suffixes.iter().any(|ext| ext == pat);
    let is_dir = pat.ends_with('/');
    let requires_hidden = !is_ext_suffix
        && pat
            .trim_start_matches('/')
            .split('/')
            .any(|seg| seg.starts_with('.'));

    let Some(rules) = expanded else {
        return false;
    };

    let positive_mentions_dot = rules.iter().any(|r| {
        matches!(r, ExpandedRule::Include(g) if g.replace('\\', "/").split('/').any(seg_may_match_dot))
    });
    let clean_pat_lower = normalize_case(pat.trim_matches('/'), ctx.case_sensitive);
    let is_env_prefix =
        !is_ext_suffix && clean_pat_lower.starts_with('.') && clean_pat_lower.ends_with('.');
    let include_hits_env_prefix = is_env_prefix
        && rules.iter().any(|r| {
            matches!(r, ExpandedRule::Include(g) if {
                let norm = normalize_case(g.trim(), ctx.case_sensitive);
                let base = norm.rsplit('/').next().unwrap_or(&norm);
                glob_has_wildcard(base) && base.contains(&clean_pat_lower)
            })
        });
    if requires_hidden && !ctx.include_hidden && !positive_mentions_dot && !include_hits_env_prefix
    {
        return true;
    }

    if rules.is_empty() {
        return false;
    }

    if ctx.last_match_wins {
        let mut saw_positive = false;
        let mut last_decision: Option<bool> = None;
        for rule in rules {
            match rule {
                ExpandedRule::Include(g) => {
                    saw_positive = true;
                    if rule_may_include_pattern(g, pat, is_ext_suffix, ctx.case_sensitive) {
                        last_decision = Some(false);
                    }
                }
                ExpandedRule::Exclude(g) => {
                    if rule_provably_excludes_pattern(
                        g,
                        pat,
                        is_dir,
                        is_ext_suffix,
                        requires_hidden,
                        ExcludeKind::Unified,
                        ctx.case_sensitive,
                    ) {
                        last_decision = Some(true);
                    }
                }
                ExpandedRule::ExcludeFile(g) => {
                    if rule_provably_excludes_pattern(
                        g,
                        pat,
                        is_dir,
                        is_ext_suffix,
                        requires_hidden,
                        ExcludeKind::FileOnly,
                        ctx.case_sensitive,
                    ) {
                        last_decision = Some(true);
                    }
                }
                ExpandedRule::ExcludeDir(g) => {
                    if rule_provably_excludes_pattern(
                        g,
                        pat,
                        is_dir,
                        is_ext_suffix,
                        requires_hidden,
                        ExcludeKind::DirOnly,
                        ctx.case_sensitive,
                    ) {
                        last_decision = Some(true);
                    }
                }
            }
        }
        return match last_decision {
            Some(excluded) => excluded,
            None => saw_positive,
        };
    }

    let mut has_include = false;
    let mut any_include_matches = false;
    for rule in rules {
        match rule {
            ExpandedRule::Include(g) => {
                has_include = true;
                if rule_may_include_pattern(g, pat, is_ext_suffix, ctx.case_sensitive) {
                    any_include_matches = true;
                }
            }
            ExpandedRule::Exclude(g) => {
                if rule_provably_excludes_pattern(
                    g,
                    pat,
                    is_dir,
                    is_ext_suffix,
                    requires_hidden,
                    ExcludeKind::Unified,
                    ctx.case_sensitive,
                ) {
                    return true;
                }
            }
            ExpandedRule::ExcludeFile(g) => {
                if rule_provably_excludes_pattern(
                    g,
                    pat,
                    is_dir,
                    is_ext_suffix,
                    requires_hidden,
                    ExcludeKind::FileOnly,
                    ctx.case_sensitive,
                ) {
                    return true;
                }
            }
            ExpandedRule::ExcludeDir(g) => {
                if rule_provably_excludes_pattern(
                    g,
                    pat,
                    is_dir,
                    is_ext_suffix,
                    requires_hidden,
                    ExcludeKind::DirOnly,
                    ctx.case_sensitive,
                ) {
                    return true;
                }
            }
        }
    }
    has_include && !any_include_matches
}

fn rule_may_include_pattern(
    glob: &str,
    pat: &str,
    is_ext_suffix: bool,
    case_sensitive: bool,
) -> bool {
    let norm_glob = normalize_case(glob.trim(), case_sensitive);
    if norm_glob.is_empty() {
        return false;
    }
    if norm_glob.contains('/') && !pat.starts_with('/') {
        return true;
    }
    if norm_glob.contains('[') {
        return true;
    }
    let clean_pat = normalize_case(pat.trim_matches('/'), case_sensitive);
    let glob_base = norm_glob.rsplit('/').next().unwrap_or(&norm_glob);
    if is_ext_suffix {
        let probe = format!("key{clean_pat}");
        return glob_base.ends_with(&clean_pat)
            || (glob_has_wildcard(glob_base) && glob_base.contains(&clean_pat))
            || glob_matches_with_case(&norm_glob, &probe, case_sensitive)
            || glob_matches_with_case(&norm_glob, &format!("sub/{probe}"), case_sensitive);
    }
    if !is_ext_suffix && clean_pat.starts_with('.') && clean_pat.ends_with('.') {
        let local = format!("{clean_pat}local");
        let prod = format!("{clean_pat}prod");
        return glob_base.starts_with(&clean_pat)
            || (glob_has_wildcard(glob_base) && glob_base.contains(&clean_pat))
            || glob_matches_with_case(&norm_glob, &local, case_sensitive)
            || glob_matches_with_case(&norm_glob, &prod, case_sensitive)
            || glob_matches_with_case(&norm_glob, &format!("sub/{local}"), case_sensitive);
    }
    (glob_has_wildcard(glob_base) && glob_base.contains(&clean_pat))
        || glob_matches_with_case(&norm_glob, &clean_pat, case_sensitive)
        || glob_matches_with_case(&norm_glob, &format!("sub/{clean_pat}"), case_sensitive)
}

fn seg_may_match_dot(seg: &str) -> bool {
    (seg.starts_with('.') && seg != "." && seg != "..")
        || seg.starts_with('?')
        || seg.starts_with('[')
}

fn glob_has_wildcard(glob: &str) -> bool {
    glob.contains(['*', '?', '['])
}

fn rule_provably_excludes_pattern(
    ex: &str,
    pat: &str,
    is_dir: bool,
    is_ext_suffix: bool,
    requires_hidden: bool,
    exclude_kind: ExcludeKind,
    case_sensitive: bool,
) -> bool {
    let norm = normalize_case(ex.trim().trim_end_matches('/'), case_sensitive);
    if norm.is_empty() || norm.contains('[') {
        return false;
    }
    if requires_hidden
        && exclude_kind != ExcludeKind::FileOnly
        && matches!(norm.as_str(), ".*" | "**/.*" | "**/.*/**")
    {
        return true;
    }
    let pat_clean = normalize_case(pat.trim_matches('/'), case_sensitive);
    if is_dir {
        if exclude_kind == ExcludeKind::FileOnly {
            return false;
        }
        return norm == pat_clean
            || norm == format!("**/{pat_clean}")
            || norm == format!("**/{pat_clean}/**")
            || norm == format!("{pat_clean}/**");
    }
    if exclude_kind == ExcludeKind::DirOnly {
        return pat_clean
            .split('/')
            .any(|seg| !seg.is_empty() && glob_match_iter(norm.as_bytes(), seg.as_bytes()));
    }
    if is_ext_suffix {
        let base = norm.strip_prefix("**/").unwrap_or(&norm);
        return base == "*" || base == format!("*{pat_clean}");
    }
    if norm == pat_clean || norm == format!("**/{pat_clean}") {
        return true;
    }
    if !pat_clean.contains('/') {
        return glob_matches_with_case(&norm, &pat_clean, case_sensitive);
    }
    false
}

fn normalize_case(raw: &str, case_sensitive: bool) -> String {
    if case_sensitive {
        raw.replace('\\', "/")
    } else {
        raw.replace('\\', "/").to_ascii_lowercase()
    }
}

fn representative_path(root_trim: &str, pat: &str, extension_suffixes: &[String]) -> String {
    if pat.starts_with('/') {
        return if pat.ends_with('/') {
            format!("{pat}entry")
        } else {
            pat.to_owned()
        };
    }
    let tail = if pat.ends_with('.') && pat.starts_with('.') {
        format!("{pat}local")
    } else if extension_suffixes.iter().any(|ext| ext == pat) {
        format!("file{pat}")
    } else if pat.ends_with('/') {
        format!("{pat}entry")
    } else {
        pat.to_owned()
    };
    if root_trim.is_empty() {
        format!("/{tail}")
    } else {
        format!("{root_trim}/{tail}")
    }
}

fn glob_matches_with_case(pattern: &str, sample: &str, case_sensitive: bool) -> bool {
    let pat = normalize_case(pattern, case_sensitive);
    let txt = normalize_case(sample, case_sensitive);
    let file_only = txt.rsplit('/').next().unwrap_or(&txt);
    if pat.contains('/') {
        glob_match_iter(pat.as_bytes(), txt.as_bytes())
    } else {
        glob_match_iter(pat.as_bytes(), file_only.as_bytes())
            || glob_match_iter(pat.as_bytes(), txt.as_bytes())
    }
}

fn glob_match_iter(pat: &[u8], txt: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < txt.len() {
        if pat.get(pi) == Some(&b'*') {
            star_pi = Some(pi);
            star_ti = ti;
            pi = pi.saturating_add(1);
        } else if pat.get(pi) == Some(&b'?') || pat.get(pi) == txt.get(ti) {
            pi = pi.saturating_add(1);
            ti = ti.saturating_add(1);
        } else if let Some(sp) = star_pi {
            pi = sp.saturating_add(1);
            star_ti = star_ti.saturating_add(1);
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pat.get(pi) == Some(&b'*') {
        pi = pi.saturating_add(1);
    }
    pi == pat.len()
}
