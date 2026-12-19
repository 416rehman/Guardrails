// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The record a daemon leaves in its state directory when it refuses to run on this host, so the
//! tray and `grdr doctor` can say why nothing answers (`docs/design/08` R14, `24` section 3).

use std::io;
use std::path::{Path, PathBuf};

use crate::install_layout::{MAX_INSTALL_META_BYTES, read_bounded_regular_file};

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

/// Writes the record, replacing an earlier one. The detail is cut at its first line break so the
/// record keeps its shape.
pub fn write_host_refusal(state_dir: &Path, refusal: &HostRefusal) -> io::Result<()> {
    let detail = refusal.detail.lines().next().unwrap_or_default();
    std::fs::write(
        record_path(state_dir),
        format!("{}\n{detail}\n", refusal.code),
    )
}

/// Reads the record; a missing, oversized, symlinked or malformed file is no record, and a state
/// directory that is not absolute is never searched.
#[must_use]
pub fn read_host_refusal(state_dir: &Path) -> Option<HostRefusal> {
    if !state_dir.is_absolute() {
        return None;
    }
    let raw = read_bounded_regular_file(&record_path(state_dir), MAX_INSTALL_META_BYTES)?;
    let mut lines = raw.lines();
    let code = lines.next()?.trim();
    let detail = lines.next()?.trim();
    (is_error_code(code) && !detail.is_empty()).then(|| HostRefusal {
        code: code.to_owned(),
        detail: detail.to_owned(),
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
            code: "GRDR-DAEM-0023".to_owned(),
            detail: "multi-session host".to_owned(),
        }
    }

    #[test]
    fn a_written_refusal_reads_back_and_clears() {
        let dir = scratch("roundtrip");
        assert_eq!(read_host_refusal(&dir), None);
        write_host_refusal(&dir, &refusal()).expect("write");
        assert_eq!(read_host_refusal(&dir), Some(refusal()));
        assert_eq!(refusal().display(), "GRDR-DAEM-0023: multi-session host");
        clear_host_refusal(&dir).expect("clear");
        assert_eq!(read_host_refusal(&dir), None);
        clear_host_refusal(&dir).expect("clearing nothing is fine");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_coded_message_splits_into_code_and_detail() {
        assert_eq!(
            HostRefusal::from_coded_message("GRDR-DAEM-0023: multi-session host"),
            Some(refusal())
        );
        assert_eq!(HostRefusal::from_coded_message("no code here: x"), None);
        assert_eq!(HostRefusal::from_coded_message("GRDR-DAEM-0023: "), None);
        assert_eq!(HostRefusal::from_coded_message("GRDR-DAEM-0023"), None);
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
            "GRDR-DAEM-0023\n",
            "not a code\ndetail\n",
            "GRDR-DAEM-23\ndetail\n",
            "GRDR-daem-0023\ndetail\n",
            "GRDR-DAEM-0023-9\ndetail\n",
            "GRDR-DAEM-0023\n   \n",
        ] {
            std::fs::write(record_path(&dir), raw).expect("write raw");
            assert_eq!(read_host_refusal(&dir), None, "{raw:?}");
        }
        std::fs::write(record_path(&dir), vec![b'x'; 128 * 1024]).expect("oversized");
        assert_eq!(read_host_refusal(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
