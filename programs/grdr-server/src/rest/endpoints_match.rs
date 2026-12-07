// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Route-template segment matching and cross-plane overlap checks for REST endpoints.

pub(super) fn template_matches(template: &str, path: &str) -> bool {
    let mut template_segments = template.split('/');
    let mut path_segments = path.split('/');
    loop {
        match (template_segments.next(), path_segments.next()) {
            (None, None) => return true,
            (Some(t), Some(p)) if segment_matches(t, p) => {}
            _ => return false,
        }
    }
}

/// Whether some path matches both templates. Two placeholders are taken to overlap.
pub(super) fn templates_overlap(a: &str, b: &str) -> bool {
    let (a, b): (Vec<&str>, Vec<&str>) = (a.split('/').collect(), b.split('/').collect());
    a.len() == b.len()
        && a.iter()
            .zip(&b)
            .all(|(x, y)| match (x.contains('{'), y.contains('{')) {
                (false, false) => x == y,
                (true, false) => segment_matches(x, y),
                (false, true) => segment_matches(y, x),
                (true, true) => true,
            })
}

pub(super) fn segment_param<'a>(template: &'a str, segment: &'a str) -> Option<(&'a str, &'a str)> {
    let (prefix, rest) = template.split_once('{')?;
    let (name, suffix) = rest.split_once('}')?;
    let value = segment
        .strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(suffix))
        .filter(|value| !value.is_empty())?;
    Some((name, value))
}

fn segment_matches(template: &str, segment: &str) -> bool {
    if !template.contains('{') {
        return template == segment;
    }
    segment_param(template, segment).is_some()
}
