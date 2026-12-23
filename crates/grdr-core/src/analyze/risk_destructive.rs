// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Destructive shell clause and `cmd.exe` inline-switch detection helpers for `analyze::risk`.

pub(super) fn split_unrooted_cmd_switches(cmd0: &str) -> Option<(&str, &str)> {
    if cmd0.starts_with('/') {
        return None;
    }
    let tail = cmd0.rsplit('\\').next().unwrap_or(cmd0);
    let slash_idx = tail.find('/')?;
    let head = tail.get(..slash_idx)?;
    let sw = tail.get(slash_idx..)?;
    if head.eq_ignore_ascii_case("del")
        || head.eq_ignore_ascii_case("erase")
        || head.eq_ignore_ascii_case("rd")
        || head.eq_ignore_ascii_case("rmdir")
    {
        Some((head, sw))
    } else {
        None
    }
}

pub(super) fn is_destructive_clause(
    bin: &str,
    argv: &[String],
    inline_switches: Option<&str>,
) -> bool {
    let mut lower_args: Vec<String> = argv.iter().map(|a| a.to_ascii_lowercase()).collect();
    if let Some(sw) = inline_switches {
        lower_args.push(sw.to_ascii_lowercase());
    }
    if bin == "rm" {
        let has_r = lower_args.iter().any(|a| {
            a == "--recursive" || (a.starts_with('-') && !a.starts_with("--") && a.contains('r'))
        });
        let has_f = lower_args.iter().any(|a| {
            a == "--force" || (a.starts_with('-') && !a.starts_with("--") && a.contains('f'))
        });
        return has_r && has_f;
    }
    if matches!(bin, "remove-item" | "ri" | "del" | "erase" | "rd" | "rmdir") {
        let has_ps_r = lower_args
            .iter()
            .any(|a| a.starts_with("-r") && "-recurse".starts_with(a.as_str()));
        let has_ps_fo = lower_args
            .iter()
            .any(|a| a.starts_with("-f") && "-force".starts_with(a.as_str()));
        if has_ps_r && has_ps_fo {
            return true;
        }
        if matches!(bin, "del" | "erase" | "rd" | "rmdir") {
            let has_switch = |sw: &str| {
                lower_args.iter().any(|a| {
                    a.starts_with('/')
                        && a.split('/').skip(1).all(|seg| {
                            !seg.is_empty()
                                && (seg.len() <= 2
                                    || (seg.starts_with('a')
                                        && seg.bytes().skip(1).all(|b| {
                                            matches!(
                                                b,
                                                b':' | b'-'
                                                    | b'r'
                                                    | b'h'
                                                    | b's'
                                                    | b'a'
                                                    | b'i'
                                                    | b'l'
                                                    | b'o'
                                            )
                                        })))
                        })
                        && a.split('/').skip(1).any(|seg| seg == sw)
                })
            };
            if has_switch("s") && has_switch("q") {
                return true;
            }
        }
        return false;
    }
    if bin == "git" {
        return is_destructive_git(&lower_args);
    }
    bin.starts_with("mkfs.")
        || (bin == "dd" && lower_args.iter().any(|a| a.starts_with("of=/dev/")))
}

fn is_destructive_git(lower_args: &[String]) -> bool {
    let mut i = 1usize;
    while let Some(arg) = lower_args.get(i) {
        if matches!(
            arg.as_str(),
            "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix"
        ) {
            i = i.saturating_add(2);
            continue;
        }
        if arg.starts_with('-') {
            i = i.saturating_add(1);
            continue;
        }
        let rest = lower_args.get(i.saturating_add(1)..).unwrap_or(&[]);
        return match arg.as_str() {
            "reset" => rest.iter().any(|a| a == "--hard"),
            "push" => rest.iter().any(|a| {
                a == "--force" || (a.starts_with('-') && !a.starts_with("--") && a.contains('f'))
            }),
            _ => false,
        };
    }
    false
}
