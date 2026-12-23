// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Keeps local paths and user names out of key store error text before it is logged or
//! reported (`P8`).

const MAX_DETAIL_CHARS: usize = 240;
const PATH_PLACEHOLDER: &str = "<path>";
const USER_PLACEHOLDER: &str = "<user>";
const USER_ENV_KEYS: [&str; 2] = ["USERNAME", "USER"];
/// Characters that end a path, besides whitespace.
const PATH_STOP: [char; 6] = ['\'', '"', ',', ';', '(', ')'];
const WINDOWS_SEPARATORS: &[char] = &['\\', '/'];
const UNIX_SEPARATORS: &[char] = &['/'];
/// Unix roots whose children name users or local files.
const UNIX_ROOTS: [&str; 10] = [
    "Users", "home", "tmp", "var", "private", "etc", "root", "opt", "srv", "run/user",
];

/// Key store error text with control characters, the signed-in user's name and local paths
/// removed, cut to a bounded length.
#[must_use]
pub fn sanitize_device_key_detail(raw: &str) -> String {
    redact_local_text(raw)
        .chars()
        .take(MAX_DETAIL_CHARS)
        .collect()
}

/// `sanitize_device_key_detail` without the length cut, for a caller that bounds the whole
/// message itself and must not lose its tail, such as an `(HRESULT 0x...)` suffix.
#[must_use]
pub fn redact_local_text(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .collect();
    for env_key in USER_ENV_KEYS {
        if let Ok(user) = std::env::var(env_key)
            && user.len() >= 2
        {
            out = redact_user_token(&out, &user);
        }
    }
    redact_paths(&out)
}

pub(crate) fn redact_user_token(input: &str, token: &str) -> String {
    let is_id = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let (mut out, mut last, bytes) = (String::with_capacity(input.len()), 0, input.as_bytes());
    for (idx, _) in input.match_indices(token) {
        let prev_ok = idx
            .checked_sub(1)
            .and_then(|i| bytes.get(i))
            .is_none_or(|b| !is_id(b));
        let end = idx.saturating_add(token.len());
        if prev_ok
            && bytes.get(end).is_none_or(|b| !is_id(b))
            && idx >= last
            && let Some(prefix) = input.get(last..idx)
        {
            out.push_str(prefix);
            out.push_str(USER_PLACEHOLDER);
            last = end;
        }
    }
    out.push_str(input.get(last..).unwrap_or(""));
    out
}

/// Replace every Windows drive path, UNC path and user-revealing Unix path with `<path>`.
fn redact_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut at = 0usize;
    while let Some(rest) = input.get(at..) {
        let Some(next) = rest.chars().next() else {
            break;
        };
        if let Some(len) = path_len(rest) {
            out.push_str(PATH_PLACEHOLDER);
            at = at.saturating_add(len);
        } else {
            out.push(next);
            at = at.saturating_add(next.len_utf8());
        }
    }
    out
}

/// Byte length of the path that starts `text`, if one does.
fn path_len(text: &str) -> Option<usize> {
    let (head, separators) = path_head_len(text)?;
    let body = path_body_len(text.get(head..)?, separators);
    (body > 0).then(|| head.saturating_add(body))
}

/// Length of the path's root, and the separators that carry it past a space.
fn path_head_len(text: &str) -> Option<(usize, &'static [char])> {
    match text.as_bytes() {
        [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic() => {
            Some((3, WINDOWS_SEPARATORS))
        }
        [b'\\', b'\\', ..] => Some((2, WINDOWS_SEPARATORS)),
        [b'/', ..] => {
            let after = text.get(1..)?;
            UNIX_ROOTS.iter().find_map(|root| {
                after
                    .strip_prefix(root)
                    .filter(|tail| tail.starts_with('/'))
                    .map(|_| (root.len().saturating_add(2), UNIX_SEPARATORS))
            })
        }
        _ => None,
    }
}

/// Path characters, also taking a space when the word after it continues the path (a later
/// separator, a file extension on a stem that lacked one, or a capitalized component word).
fn path_body_len(text: &str, separators: &[char]) -> usize {
    let mut end = 0usize;
    let mut current_word = "";
    loop {
        let tail = text.get(end..).unwrap_or("");
        let word_end = word_len(tail);
        if word_end > 0 {
            let chunk = tail.get(..word_end).unwrap_or("");
            if let Some(after_sep) = chunk.rsplit_once(separators).map(|(_, s)| s) {
                current_word = after_sep;
            } else if current_word.is_empty() {
                current_word = chunk;
            }
            end = end.saturating_add(word_end);
        }
        let tail = text.get(end..).unwrap_or("");
        let Some(after_space) = tail.strip_prefix(' ') else {
            return end;
        };
        let next_word = after_space.get(..word_len(after_space)).unwrap_or("");
        if next_word.is_empty() {
            return end;
        }
        let continues = next_word.contains(separators)
            || (!has_file_extension(current_word) && has_file_extension(next_word))
            || (!has_file_extension(current_word)
                && starts_ascii_upper(current_word)
                && starts_ascii_upper(next_word));
        if !continues {
            return end;
        }
        current_word = next_word
            .rsplit_once(separators)
            .map_or(next_word, |(_, s)| s);
        end = end.saturating_add(1).saturating_add(next_word.len());
    }
}

fn has_file_extension(word: &str) -> bool {
    let trimmed = word.trim_end_matches([':', '.', '!', '?']);
    let Some((stem, ext)) = trimmed.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && (1..=12).contains(&ext.len())
        && ext
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && ext.bytes().any(|b| b.is_ascii_alphabetic())
}

fn starts_ascii_upper(word: &str) -> bool {
    word.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
}

fn word_len(text: &str) -> usize {
    text.find(|c: char| c.is_whitespace() || PATH_STOP.contains(&c))
        .unwrap_or(text.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_device_key_detail_redacts_spaced_windows_and_unc_paths() {
        assert_eq!(
            sanitize_device_key_detail(
                "open failed C:\\Users\\Jane Smith\\AppData\\Local\\Temp\\tpm.log (HRESULT 0x80090009)"
            ),
            "open failed <path> (HRESULT 0x80090009)"
        );
        assert_eq!(
            sanitize_device_key_detail(
                "failed opening \\\\filesrv01\\Team Share\\keys\\device.key; denied"
            ),
            "failed opening <path>; denied"
        );
        assert_eq!(
            redact_user_token(
                "failed precondition for user John Doe at C:\\Users\\John Doe\\key",
                "John Doe"
            ),
            "failed precondition for user <user> at C:\\Users\\<user>\\key"
        );
        assert_eq!(
            redact_user_token("failed precondition for user ed", "ed"),
            "failed precondition for user <user>"
        );
    }

    #[test]
    fn unix_paths_under_user_roots_are_redacted_and_others_kept() {
        assert_eq!(
            redact_paths("open /home/ana/.local/state/grdr/keys/x.tpm2 failed"),
            "open <path> failed"
        );
        assert_eq!(
            redact_paths("key=/Users/John Doe/Library/Keychains/login.keychain-db, denied"),
            "key=<path>, denied"
        );
        assert_eq!(
            redact_paths("open failed C:\\ProgramData\\grdr\\keys\\my key.tpm"),
            "open failed <path>"
        );
        assert_eq!(
            redact_paths("open failed C:\\ProgramData\\grdr\\keys\\my key.tpm failed"),
            "open failed <path> failed"
        );
        assert_eq!(
            redact_paths("open failed C:\\ProgramData\\grdr\\keys\\my key.tpm: denied"),
            "open failed <path> denied"
        );
        assert_eq!(redact_paths("open /home/ana/my key.tpm."), "open <path>");
        assert_eq!(
            redact_paths("open /home/ana/My Keys, denied"),
            "open <path>, denied"
        );
        assert_eq!(redact_paths("stat /home/ana/My Keys"), "stat <path>");
        assert_eq!(
            redact_paths(
                "open /root/.grdr/key and /run/user/1000/grdr/sock and /opt/grdr/key and /srv/grdr/key"
            ),
            "open <path> and <path> and <path> and <path>"
        );
        assert_eq!(
            redact_paths("daemon at /run/guardrails/daemon.sock ready"),
            "daemon at /run/guardrails/daemon.sock ready"
        );
        assert_eq!(
            redact_paths("TPM at /dev/tpmrm0 busy"),
            "TPM at /dev/tpmrm0 busy"
        );
        assert_eq!(redact_paths("/homework/x"), "/homework/x");
        assert_eq!(
            redact_paths("ratio 3/4 and C: drive"),
            "ratio 3/4 and C: drive"
        );
        assert_eq!(redact_paths("ends with C:\\"), "ends with C:\\");
    }

    #[test]
    fn redacting_local_text_keeps_the_tail_the_detail_cut_drops() {
        let raw = format!("{} (HRESULT 0x80090030)", "x".repeat(300));
        assert!(!sanitize_device_key_detail(&raw).contains("0x80090030"));
        assert!(redact_local_text(&raw).ends_with("(HRESULT 0x80090030)"));
    }

    #[test]
    fn long_details_are_cut_and_control_characters_dropped() {
        let raw = format!("a\nb\u{7}{}", "x".repeat(500));
        let clean = sanitize_device_key_detail(&raw);
        assert!(clean.starts_with("ab"));
        assert_eq!(clean.chars().count(), MAX_DETAIL_CHARS);
    }
}
