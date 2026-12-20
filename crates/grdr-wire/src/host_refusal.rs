// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The record a daemon leaves in its state directory when it refuses to run on this host, so the
//! tray and `grdr doctor` can say why nothing answers (`docs/design/08` R14, `24` section 3).

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use crate::install_layout::{
    MAX_INSTALL_META_BYTES, is_reparse_or_symlink, read_bounded_regular_file,
};

/// File name of the record inside the daemon's state directory.
pub const HOST_REFUSAL_FILENAME: &str = "host-refusal.txt";

/// A coded refusal: the code on the first line, the explanation on the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRefusal {
    pub code: String,
    pub detail: String,
}

impl HostRefusal {
    /// The one-line form a person reads: `<code>: <detail>`.
    #[must_use]
    pub fn display(&self) -> String {
        format!("{}: {}", self.code, self.detail)
    }

    /// Splits an error message of the form `<code>: <detail>`.
    #[must_use]
    pub fn from_coded_message(message: &str) -> Option<Self> {
        let (code, detail) = message.split_once(": ")?;
        let detail = detail.lines().next()?.trim();
        (is_error_code(code) && !detail.is_empty()).then(|| Self {
            code: code.to_owned(),
            detail: detail.to_owned(),
        })
    }
}

fn record_path(state_dir: &Path) -> PathBuf {
    state_dir.join(HOST_REFUSAL_FILENAME)
}

fn is_error_code(raw: &str) -> bool {
    let mut parts = raw.split('-');
    let well_formed = parts.next() == Some("GRDR")
        && parts.next().is_some_and(|area| {
            !area.is_empty()
                && area
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
        && parts
            .next()
            .is_some_and(|digits| digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit()));
    well_formed && parts.next().is_none()
}

fn is_hidden_or_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    ) || (ch.is_control() && ch != ' ')
}

fn sanitize_refusal_detail(raw: &str) -> String {
    let first_line = raw.lines().next().unwrap_or_default();
    let mut out = String::with_capacity(first_line.len());
    let mut chars = first_line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek().copied() == Some('\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            out.push(' ');
            continue;
        }
        if is_hidden_or_control(ch) {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

fn open_nofollow_create_new(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o644);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::install_layout::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// Writes the record atomically via a random nofollow temp file and rename. The detail is cut at
/// its first line break so the record keeps its shape.
pub fn write_host_refusal(state_dir: &Path, refusal: &HostRefusal) -> io::Result<()> {
    let detail = refusal.detail.lines().next().unwrap_or_default();
    let payload = format!("{}\n{detail}\n", refusal.code);
    let target = record_path(state_dir);
    let mut nonce = [0u8; 16];
    crate::fill_random_bytes(&mut nonce)
        .map_err(|err| io::Error::other(format!("refusal temp nonce failed: {err}")))?;
    let mut hex = String::with_capacity(32);
    for byte in nonce {
        hex.push_str(&format!("{byte:02x}"));
    }
    let tmp_path = state_dir.join(format!(".{HOST_REFUSAL_FILENAME}.{hex}.tmp"));
    let mut file = open_nofollow_create_new(&tmp_path)?;
    let write_res = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Ok(meta) = fs::symlink_metadata(&target)
        && is_reparse_or_symlink(&meta)
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to replace symlink or reparse point",
        ));
    }
    if let Err(err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Reads the record; a missing, oversized, symlinked or malformed file is no record, and a state
/// directory that is not absolute is never searched. The returned detail is sanitized against
/// terminal escapes, directional overrides, and control characters.
#[must_use]
pub fn read_host_refusal(state_dir: &Path) -> Option<HostRefusal> {
    if !state_dir.is_absolute() {
        return None;
    }
    let raw = read_bounded_regular_file(&record_path(state_dir), MAX_INSTALL_META_BYTES)?;
    let mut lines = raw.lines();
    let code = lines.next()?.trim();
    let detail = sanitize_refusal_detail(lines.next()?);
    (is_error_code(code) && !detail.is_empty()).then(|| HostRefusal {
        code: code.to_owned(),
        detail,
    })
}

/// Removes the record once the host is accepted; absent is fine.
pub fn clear_host_refusal(state_dir: &Path) -> io::Result<()> {
    match std::fs::remove_file(record_path(state_dir)) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("grdr-refusal-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn refusal() -> HostRefusal {
        HostRefusal {
            code: "GRDR-DAEM-0024".to_owned(),
            detail: "multi-session host".to_owned(),
        }
    }

    #[test]
    fn a_written_refusal_reads_back_and_clears() {
        let dir = scratch("roundtrip");
        assert_eq!(read_host_refusal(&dir), None);
        write_host_refusal(&dir, &refusal()).expect("write");
        assert_eq!(read_host_refusal(&dir), Some(refusal()));
        assert_eq!(refusal().display(), "GRDR-DAEM-0024: multi-session host");
        clear_host_refusal(&dir).expect("clear");
        assert_eq!(read_host_refusal(&dir), None);
        clear_host_refusal(&dir).expect("clearing nothing is fine");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_coded_message_splits_into_code_and_detail() {
        assert_eq!(
            HostRefusal::from_coded_message("GRDR-DAEM-0024: multi-session host"),
            Some(refusal())
        );
        assert_eq!(HostRefusal::from_coded_message("no code here: x"), None);
        assert_eq!(HostRefusal::from_coded_message("GRDR-DAEM-0024: "), None);
        assert_eq!(HostRefusal::from_coded_message("GRDR-DAEM-0024"), None);
    }

    #[test]
    fn a_detail_with_line_breaks_keeps_the_record_one_code_and_one_line() {
        let dir = scratch("lines");
        let multi = HostRefusal {
            detail: "first\nsecond".to_owned(),
            ..refusal()
        };
        write_host_refusal(&dir, &multi).expect("write");
        assert_eq!(
            read_host_refusal(&dir).map(|r| r.detail),
            Some("first".to_owned())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_relative_state_directory_is_never_searched() {
        assert_eq!(read_host_refusal(Path::new("")), None);
        assert_eq!(read_host_refusal(Path::new("state")), None);
    }

    #[test]
    fn malformed_records_are_no_record() {
        let dir = scratch("malformed");
        for raw in [
            "",
            "GRDR-DAEM-0024\n",
            "not a code\ndetail\n",
            "GRDR-DAEM-23\ndetail\n",
            "GRDR-daem-0024\ndetail\n",
            "GRDR-DAEM-0024-9\ndetail\n",
            "GRDR-DAEM-0024\n   \n",
        ] {
            std::fs::write(record_path(&dir), raw).expect("write raw");
            assert_eq!(read_host_refusal(&dir), None, "{raw:?}");
        }
        std::fs::write(record_path(&dir), vec![b'x'; 128 * 1024]).expect("oversized");
        assert_eq!(read_host_refusal(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detail_is_sanitized_on_read_and_controls_only_is_dropped() {
        let dir = scratch("sanitize");
        let dirty = HostRefusal {
            code: "GRDR-DAEM-0024".to_owned(),
            detail: "multi-session\u{1b}[31m host\u{202e}\u{1b}]0;title\x07".to_owned(),
        };
        write_host_refusal(&dir, &dirty).expect("write dirty");
        let read = read_host_refusal(&dir).expect("read sanitized");
        assert!(!read.detail.contains('\u{1b}'));
        assert!(!read.detail.contains('\u{202e}'));
        assert!(!read.detail.contains('\x07'));
        assert!(read.detail.contains("multi-session"));
        assert!(read.detail.contains("host"));

        let empty_after_strip = HostRefusal {
            code: "GRDR-DAEM-0024".to_owned(),
            detail: "\u{1b}[31m\u{202e}\x07".to_owned(),
        };
        write_host_refusal(&dir, &empty_after_strip).expect("write controls only");
        assert_eq!(read_host_refusal(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_replace_leaves_no_temp_files() {
        let dir = scratch("replace");
        write_host_refusal(&dir, &refusal()).expect("first write");
        let updated = HostRefusal {
            detail: "second reason".to_owned(),
            ..refusal()
        };
        write_host_refusal(&dir, &updated).expect("second write");
        assert_eq!(read_host_refusal(&dir), Some(updated));
        let entries: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec![HOST_REFUSAL_FILENAME.to_owned()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_record_is_neither_read_nor_replaced() {
        let dir = scratch("symlink");
        let target = dir.join("victim.txt");
        fs::write(&target, "original").expect("victim");
        std::os::unix::fs::symlink(&target, record_path(&dir)).expect("symlink");
        assert_eq!(read_host_refusal(&dir), None);
        assert!(write_host_refusal(&dir, &refusal()).is_err());
        assert_eq!(
            fs::read_to_string(&target).expect("victim intact"),
            "original"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
