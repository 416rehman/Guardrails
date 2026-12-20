// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded brace expansion, glob matching, and protected-pattern reachability checks.

use crate::analyze::pack_lists_data::PathRulePatterns;

const MAX_BRACE_BRANCHES: usize = 32;

pub(super) fn first_reachable_probe(
    root: &str,
    rules: &PathRulePatterns,
    include_hidden: bool,
    positive_globs: &[String],
    excludes: &[String],
) -> Option<String> {
    let root_trim = root.trim_end_matches('/');
    let root_lower = root_trim.to_ascii_lowercase();
    let candidates = rules
        .exact
        .iter()
        .chain(&rules.prefixes)
        .chain(&rules.contains)
        .chain(&rules.segments)
        .chain(&rules.env_exact_segments)
        .chain(&rules.env_segment_prefixes);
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
        if pattern_excluded(pat, include_hidden, positive_globs, excludes) {
            continue;
        }
        return Some(representative_path(root_trim, pat));
    }
    None
}

pub(super) fn expand_braces(pattern: &str) -> Vec<String> {
    let Some(open) = pattern.find('{') else {
        return vec![pattern.to_owned()];
    };
    let Some(rel_close) = pattern.get(open..).and_then(|s| s.find('}')) else {
        return vec![pattern.to_owned()];
    };
    let close = open.saturating_add(rel_close);
    let prefix = pattern.get(..open).unwrap_or("");
    let inner = pattern.get(open.saturating_add(1)..close).unwrap_or("");
    let suffix = pattern.get(close.saturating_add(1)..).unwrap_or("");
    let mut out = Vec::new();
    for part in inner.split(',') {
        if out.len() >= MAX_BRACE_BRANCHES {
            break;
        }
        out.push(format!("{prefix}{part}{suffix}"));
    }
    out
}

fn pattern_excluded(
    pat: &str,
    include_hidden: bool,
    positive_globs: &[String],
    excludes: &[String],
) -> bool {
    let is_ext_suffix = matches!(pat, ".pem" | ".p12" | ".pfx");
    let requires_hidden = !is_ext_suffix
        && pat
            .trim_start_matches('/')
            .split('/')
            .any(|seg| seg.starts_with('.'));
    if requires_hidden && !include_hidden {
        return true;
    }
    let samples = sample_names_for_pattern(pat, is_ext_suffix);
    if excludes
        .iter()
        .any(|ex| exclude_covers_pattern(ex, pat, requires_hidden, &samples))
    {
        return true;
    }
    if !positive_globs.is_empty() {
        return !positive_globs
            .iter()
            .any(|g| samples.iter().any(|sample| glob_matches_sample(g, sample)));
    }
    false
}

fn exclude_covers_pattern(ex: &str, pat: &str, requires_hidden: bool, samples: &[String]) -> bool {
    let norm = ex.trim().trim_end_matches('/').to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if requires_hidden && matches!(norm.as_str(), ".*" | "**/.*" | "**/.*/**") {
        return true;
    }
    let pat_dir = pat.trim_matches('/').to_ascii_lowercase();
    if norm == pat_dir || norm == format!("**/{pat_dir}") || norm == format!("**/{pat_dir}/**") {
        return true;
    }
    samples
        .iter()
        .all(|sample| glob_matches_sample(&norm, sample))
}

fn sample_names_for_pattern(pat: &str, is_ext_suffix: bool) -> Vec<String> {
    let clean = pat.trim_matches('/');
    if is_ext_suffix {
        return vec![format!("key{clean}"), format!("sub/key{clean}")];
    }
    if pat.ends_with('/') {
        let base = if clean == ".ssh" {
            "id_rsa"
        } else if clean == ".kube" {
            "config"
        } else if clean == ".aws" {
            "credentials"
        } else {
            "config.json"
        };
        return vec![format!("{clean}/{base}"), format!("sub/{clean}/{base}")];
    }
    if clean == ".env." {
        return vec![".env.production".into(), ".env.local".into()];
    }
    vec![clean.to_owned(), format!("sub/{clean}")]
}

fn representative_path(root_trim: &str, pat: &str) -> String {
    if pat.starts_with('/') {
        return if pat.ends_with('/') {
            format!("{pat}config")
        } else {
            pat.to_owned()
        };
    }
    let tail = if pat == ".env." {
        ".env.production".to_owned()
    } else if matches!(pat, ".pem" | ".p12" | ".pfx") {
        format!("key{pat}")
    } else if pat.ends_with('/') {
        format!("{pat}config")
    } else {
        pat.to_owned()
    };
    if root_trim.is_empty() {
        format!("/{tail}")
    } else {
        format!("{root_trim}/{tail}")
    }
}

fn glob_matches_sample(pattern: &str, sample: &str) -> bool {
    let pat = pattern.to_ascii_lowercase();
    let txt = sample.to_ascii_lowercase();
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
