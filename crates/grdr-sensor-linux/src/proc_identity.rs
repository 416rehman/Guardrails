// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Process identity for the `/proc` fallback: a pid alone is reused by the kernel, so a process
//! is keyed by `(pid, start_ticks)`, the boot-relative start time in `/proc/<pid>/stat`.

use std::path::Path;

use crate::fs_safe::open_nofollow_bounded_bytes;

/// Field 22 of `/proc/<pid>/stat`; `comm` (field 2) is parenthesised and may hold spaces, so
/// fields are counted from the last `)`.
const START_TIME_FIELD: usize = 22;
const FIELDS_BEFORE_REST: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcKey {
    pub pid: u32,
    pub start_ticks: u64,
}

pub fn parse_start_ticks(stat: &str) -> Option<u64> {
    let rest = stat.get(stat.rfind(')')?.checked_add(1)?..)?;
    rest.split_whitespace()
        .nth(START_TIME_FIELD.checked_sub(FIELDS_BEFORE_REST)?)?
        .parse()
        .ok()
}

/// `None` when the process vanished or its `stat` is unreadable; it is retried on the next poll.
pub fn read_proc_key(proc_root: &Path, pid: u32, max_bytes: u64) -> Option<ProcKey> {
    let path = proc_root.join(pid.to_string()).join("stat");
    let bytes = open_nofollow_bounded_bytes(&path, max_bytes, "proc stat").ok()?;
    let start_ticks = parse_start_ticks(&String::from_utf8_lossy(&bytes))?;
    Some(ProcKey { pid, start_ticks })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stat_line(comm: &str, start: u64) -> String {
        format!(
            "42 ({comm}) S 1 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 {start} 1000 50 18446744073709551615"
        )
    }

    #[test]
    fn reads_the_start_time_field() {
        assert_eq!(
            parse_start_ticks(&stat_line("bash", 987_654)),
            Some(987_654)
        );
    }

    #[test]
    fn a_comm_with_spaces_and_parentheses_does_not_shift_fields() {
        assert_eq!(parse_start_ticks(&stat_line("a) b (c d", 77)), Some(77));
    }

    #[test]
    fn truncated_or_garbled_stat_is_none() {
        assert_eq!(parse_start_ticks("42 (bash) S 1 42"), None);
        assert_eq!(parse_start_ticks("no parenthesis"), None);
        assert_eq!(
            parse_start_ticks(&stat_line("x", 1).replace(" 1 1000 ", " x 1000 ")),
            None
        );
    }
}
