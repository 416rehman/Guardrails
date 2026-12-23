// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fmt;

use grdr_model::CodedError;

const MAX_DISPLAY_ID_CHARS: usize = 64;

/// Strips control characters and caps untrusted IDs or digests before placing them in errors.
#[must_use]
pub(crate) fn redact_id(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.chars().count() >= MAX_DISPLAY_ID_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "<empty>".to_owned()
    } else {
        out
    }
}

#[derive(Debug)]
pub enum BaselineError {
    Root(String),
    TooManyFiles {
        max: u32,
    },
    BadPath(String),
    FileTooLarge {
        path: String,
        max: u64,
    },
    SnapshotFull {
        max: u64,
    },
    NoRecordingSnapshot,
    WrongState {
        id: String,
        actual: &'static str,
        needed: &'static str,
    },
    RestoreIncomplete {
        receipt_id: String,
        restored: u32,
        left: u32,
    },
    Io(String),
    Record(String),
    NotRegular(String),
    SessionHasSnapshot(String),
    UnsafePath(String),
}

impl BaselineError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Root(_) => "GRDR-LSTORE-0021",
            Self::TooManyFiles { .. } => "GRDR-LSTORE-0022",
            Self::BadPath(_) => "GRDR-LSTORE-0023",
            Self::FileTooLarge { .. } => "GRDR-LSTORE-0024",
            Self::SnapshotFull { .. } => "GRDR-LSTORE-0025",
            Self::NoRecordingSnapshot => "GRDR-LSTORE-0026",
            Self::WrongState { .. } => "GRDR-LSTORE-0027",
            Self::RestoreIncomplete { .. } => "GRDR-LSTORE-0028",
            Self::Io(_) => "GRDR-LSTORE-0029",
            Self::Record(_) => "GRDR-LSTORE-0030",
            Self::NotRegular(_) => "GRDR-LSTORE-0031",
            Self::SessionHasSnapshot(_) => "GRDR-LSTORE-0032",
            Self::UnsafePath(_) => "GRDR-LSTORE-0033",
        }
    }

    fn write_message(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Root(path) => write!(f, "workspace root is not a usable directory: {path}"),
            Self::TooManyFiles { max } => write!(f, "workspace holds more than {max} files"),
            Self::BadPath(path) => {
                write!(
                    f,
                    "path is outside the workspace or not representable: {path}"
                )
            }
            Self::FileTooLarge { path, max } => {
                write!(f, "file is larger than the {max} byte snapshot cap: {path}")
            }
            Self::SnapshotFull { max } => {
                write!(f, "snapshot already holds {max} bytes of prior content")
            }
            Self::NoRecordingSnapshot => {
                f.write_str("session has no snapshot that is still recording")
            }
            Self::WrongState { id, actual, needed } => {
                write!(
                    f,
                    "snapshot {} is {actual}, but this step needs it {needed}",
                    redact_id(id)
                )
            }
            Self::RestoreIncomplete {
                receipt_id,
                restored,
                left,
            } => write!(
                f,
                "restore {} is incomplete: {restored} restored, {left} left in place",
                redact_id(receipt_id)
            ),
            Self::Io(detail) => write!(f, "snapshot store I/O failed: {detail}"),
            Self::Record(detail) => write!(f, "snapshot record is unknown or unreadable: {detail}"),
            Self::NotRegular(path) => write!(f, "not a regular file: {path}"),
            Self::SessionHasSnapshot(id) => {
                write!(f, "session already has snapshot {}", redact_id(id))
            }
            Self::UnsafePath(detail) => write!(f, "unsafe path refused: {detail}"),
        }
    }

    fn next_step(&self) -> &'static str {
        match self {
            Self::Root(_) | Self::BadPath(_) | Self::NotRegular(_) | Self::UnsafePath(_) => {
                "Check the path names a regular file or directory with no symlinks or reparse points."
            }
            Self::TooManyFiles { .. } | Self::FileTooLarge { .. } | Self::SnapshotFull { .. } => {
                "Exclude the large or generated paths from the snapshot scope."
            }
            Self::NoRecordingSnapshot | Self::SessionHasSnapshot(_) => {
                "Start a snapshot for the session, or freeze and restore the existing one."
            }
            Self::WrongState { .. } => "Freeze the snapshot before restoring it.",
            Self::RestoreIncomplete { .. } => {
                "Read the restore receipt for the files left in place and why."
            }
            Self::Io(_) | Self::Record(_) => "Check the snapshot store directory is intact.",
        }
    }
}

impl fmt::Display for BaselineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        self.write_message(f)
    }
}

impl std::error::Error for BaselineError {}

impl From<BaselineError> for CodedError {
    fn from(err: BaselineError) -> Self {
        Self::new(err.code(), err.to_string(), err.next_step())
    }
}
