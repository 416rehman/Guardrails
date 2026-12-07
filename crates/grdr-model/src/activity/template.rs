// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `target_template`: the structural signature of a target. It is
//! built only from a fixed vocabulary and counts, never from the target's characters, so
//! no captured content can reach a pattern, facet or comparison.

use std::sync::OnceLock;

use grdr_schema::limits::load_embedded_limits;

static TEMPLATE_CAPS: OnceLock<(usize, usize)> = OnceLock::new();

fn resolve_template_caps(loaded: Result<(u32, u32), String>) -> (usize, usize) {
    let Ok((depth, args)) = loaded else {
        return (1, 1);
    };
    (
        usize::try_from(depth).unwrap_or(1),
        usize::try_from(args).unwrap_or(1),
    )
}

fn template_caps() -> (usize, usize) {
    *TEMPLATE_CAPS.get_or_init(|| {
        let loaded = load_embedded_limits()
            .map(|cfg| {
                (
                    cfg.activity.target_template_depth_cap,
                    cfg.activity.target_template_arg_cap,
                )
            })
            .map_err(|e| e.to_string());
        resolve_template_caps(loaded)
    })
}

fn capped(n: usize, cap: usize) -> String {
    if n >= cap {
        format!("{cap}+")
    } else {
        n.to_string()
    }
}

fn is_windows_drive(target: &str) -> bool {
    let mut chars = target.chars();
    matches!(
        (chars.next(), chars.next(), chars.next()),
        (Some(letter), Some(':'), Some('\\' | '/')) if letter.is_ascii_alphabetic()
    )
}

fn path_shape(target: &str) -> String {
    let anchor = if target.starts_with('~') {
        "home"
    } else if target.starts_with('/') || target.starts_with('\\') || is_windows_drive(target) {
        "abs"
    } else {
        "rel"
    };
    let segments: Vec<&str> = target
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != "~" && !s.ends_with(':'))
        .collect();
    let hidden = segments
        .iter()
        .any(|s| s.starts_with('.') && *s != "." && *s != "..");
    let has_ext = segments
        .last()
        .is_some_and(|last| last.trim_start_matches('.').contains('.'));
    let (depth_cap, _) = template_caps();
    let mut out = format!("path/{anchor}/d{}", capped(segments.len(), depth_cap));
    if hidden {
        out.push_str("/hidden");
    }
    if has_ext {
        out.push_str("/ext");
    }
    out
}

fn url_shape(rest: &str) -> String {
    let (authority, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = host.split(':').next().unwrap_or(host);
    let host_kind = if host.is_empty() {
        "nohost"
    } else if host.parse::<std::net::Ipv4Addr>().is_ok() || host.starts_with('[') {
        "ip"
    } else {
        "name"
    };
    let (path, query) = tail
        .split_once('?')
        .map_or((tail, false), |(p, _)| (p, true));
    let depth = path.split('/').filter(|s| !s.is_empty()).count();
    let (depth_cap, _) = template_caps();
    let mut out = format!("url/{host_kind}/d{}", capped(depth, depth_cap));
    if query {
        out.push_str("/query");
    }
    out
}

fn command_shape(target: &str) -> String {
    let args = target.split_whitespace().count();
    let piped = target.contains('|');
    let redirected = target.contains('>') || target.contains('<');
    let (_, arg_cap) = template_caps();
    let mut out = format!("cmd/a{}", capped(args, arg_cap));
    if piped {
        out.push_str("/pipe");
    }
    if redirected {
        out.push_str("/redirect");
    }
    out
}

/// Structural signature of `target` for an action of class `action_class` (a wire name).
pub fn target_template(action_class: &str, target: &str) -> String {
    let trimmed = target.trim();
    let shape = if trimmed.is_empty() {
        "empty".to_owned()
    } else if let Some((_, rest)) = trimmed.split_once("://") {
        url_shape(rest)
    } else if trimmed.contains(char::is_whitespace) {
        command_shape(trimmed)
    } else if trimmed.contains(['/', '\\']) || trimmed.starts_with('~') {
        path_shape(trimmed)
    } else {
        command_shape(trimmed)
    };
    format!("{action_class}:{shape}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANARY: &str = "CANARY7f3a";

    #[test]
    fn templates_keep_structure_and_drop_every_character() {
        let cases = [
            (
                format!("/home/{CANARY}/.ssh/id_rsa"),
                "file_read:path/abs/d4/hidden",
            ),
            (
                format!("https://{CANARY}.example/a/b?x={CANARY}"),
                "file_read:url/name/d2/query",
            ),
            (
                format!("cat {CANARY}.pem | nc {CANARY} 9"),
                "file_read:cmd/a6/pipe",
            ),
            (
                format!("C:\\Users\\{CANARY}\\key.pem"),
                "file_read:path/abs/d3/ext",
            ),
            (String::new(), "file_read:empty"),
        ];
        for (target, expected) in cases {
            let template = target_template("file_read", &target);
            assert_eq!(template, expected);
            assert!(!template.contains(CANARY));
        }
    }

    #[test]
    fn same_shape_gives_same_template() {
        assert_eq!(
            target_template("exec", "git push origin main"),
            target_template("exec", "rm -rf build tmp"),
        );
    }

    #[test]
    fn embedded_caps_truncate_deep_paths_urls_and_long_commands() {
        assert_eq!(template_caps(), (8, 8));
        assert_eq!(
            target_template("file_read", "/1/2/3/4/5/6/7/8/9/file.txt"),
            "file_read:path/abs/d8+/ext"
        );
        assert_eq!(
            target_template("file_read", "https://host.example/1/2/3/4/5/6/7/8/9"),
            "file_read:url/name/d8+"
        );
        assert_eq!(
            target_template("exec", "cmd 1 2 3 4 5 6 7 8 9"),
            "exec:cmd/a8+"
        );
    }

    #[test]
    fn template_caps_error_falls_back_conservatively() {
        assert_eq!(
            resolve_template_caps(Err("invalid limits".to_owned())),
            (1, 1)
        );
        assert_eq!(resolve_template_caps(Ok((8, 8))), (8, 8));
        assert_eq!(capped(0, 1), "0");
        assert_eq!(capped(4, 1), "1+");
    }
}
