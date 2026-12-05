// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Allocation-free `no_std` Windows path matching for the kernel floor table.

use crate::driver_wire::DRIVER_FLOOR_PATTERN_MAX_BYTES;

/// A floor pattern folded to lower case with `/` turned into `\`.
pub(crate) struct NormalizedPattern {
    units: [u16; DRIVER_FLOOR_PATTERN_MAX_BYTES],
    len: usize,
    /// The pattern ended in a separator, so it names a directory.
    directory: bool,
}

impl NormalizedPattern {
    fn units(&self) -> &[u16] {
        self.units.get(..self.len).unwrap_or(&[])
    }
}

/// Matches a Windows UTF-16 path against a UTF-8 floor pattern without heap allocation.
///
/// The match is a case-insensitive substring match with `/` and `\` unified, the same rule the
/// daemon applies to the `contains` lists the patterns come from. A directory pattern (one that
/// ends in a separator, such as `.ssh/`) also matches the directory object itself, so opening,
/// renaming or deleting `...\.ssh` is caught and not only names under it. Windows ignores
/// trailing dots and spaces in a name, and `:stream` names an alternate data stream of the same
/// object, so `...\.ssh.` and `...\.ssh:Zone.Identifier` match too, while a sibling such as
/// `.ssh_backup` does not.
pub fn path_matches_floor_pattern_utf16(path: &[u16], pattern: &str) -> bool {
    let Some(pattern) = normalize_pattern_utf16(pattern) else {
        return false;
    };
    let path = trim_trailing_nuls(path);
    let needle = pattern.units();
    let Some(last_start) = path.len().checked_sub(needle.len()) else {
        return false;
    };
    (0..=last_start).any(|start| {
        matches_units_at(path, start, needle)
            && (!pattern.directory || ends_directory_name(path, start.saturating_add(needle.len())))
    })
}

#[cfg(test)]
pub(crate) fn path_matches_floor_pattern_utf8(path: &str, pattern: &str) -> bool {
    let units: std::vec::Vec<u16> = path.encode_utf16().collect();
    path_matches_floor_pattern_utf16(&units, pattern)
}

/// Folds `pattern`; a directory pattern drops its trailing separators and keeps the flag.
pub(crate) fn normalize_pattern_utf16(pattern: &str) -> Option<NormalizedPattern> {
    let trimmed = pattern.trim_end_matches(['/', '\\']);
    if trimmed.trim_start_matches(['/', '\\']).is_empty() {
        return None;
    }
    let mut units = [0u16; DRIVER_FLOOR_PATTERN_MAX_BYTES];
    let mut len = 0usize;
    for unit in trimmed.encode_utf16() {
        *units.get_mut(len)? = fold_path_unit(unit);
        len = len.checked_add(1)?;
    }
    Some(NormalizedPattern {
        units,
        len,
        directory: trimmed.len() != pattern.len(),
    })
}

fn trim_trailing_nuls(units: &[u16]) -> &[u16] {
    let end = units
        .iter()
        .rposition(|&unit| unit != 0)
        .map_or(0, |idx| idx.saturating_add(1));
    units.get(..end).unwrap_or(&[])
}

fn is_path_sep_unit(u: u16) -> bool {
    u == u16::from(b'\\') || u == u16::from(b'/')
}

fn fold_path_unit(u: u16) -> u16 {
    if u == u16::from(b'/') {
        u16::from(b'\\')
    } else if (u16::from(b'A')..=u16::from(b'Z')).contains(&u) {
        u.saturating_add(32)
    } else {
        u
    }
}

fn matches_units_at(path: &[u16], start: usize, needle: &[u16]) -> bool {
    path.get(start..).is_some_and(|rest| {
        rest.iter()
            .zip(needle)
            .all(|(&p, &q)| fold_path_unit(p) == q)
    })
}

/// True when the name that runs up to `end` stops there: the path ends, or a separator or a
/// stream `:` follows, after any trailing dots and spaces Windows strips from names.
fn ends_directory_name(path: &[u16], end: usize) -> bool {
    let rest = path.get(end..).unwrap_or(&[]);
    let next = rest
        .iter()
        .copied()
        .find(|&unit| unit != u16::from(b'.') && unit != u16::from(b' '));
    next.is_none_or(|unit| is_path_sep_unit(unit) || unit == u16::from(b':'))
}
