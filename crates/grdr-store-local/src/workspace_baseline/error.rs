// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;

#[derive(Debug, thiserror::Error)]
pub enum BaselineError {
    #[error("GRDR-LSTORE-0020: workspace root is not a usable directory: {0}")]
    Root(String),
    #[error("GRDR-LSTORE-0021: workspace holds more than {max} files")]
    TooManyFiles { max: u32 },
    #[error("GRDR-LSTORE-0022: path is outside the workspace or not representable: {0}")]
    BadPath(String),
    #[error("GRDR-LSTORE-0023: file is larger than the {max} byte snapshot cap: {path}")]
    FileTooLarge { path: String, max: u64 },
    #[error("GRDR-LSTORE-0024: snapshot already holds {max} bytes of prior content")]
    SnapshotFull { max: u64 },
    #[error("GRDR-LSTORE-0025: session has no snapshot that is still recording")]
    NoRecordingSnapshot,
    #[error("GRDR-LSTORE-0026: snapshot {id} is {actual}, but this step needs it {needed}")]
    WrongState {
        id: String,
        actual: &'static str,
        needed: &'static str,
    },
    #[error(
        "GRDR-LSTORE-0027: restore {receipt_id} is incomplete: {restored} restored, {left} left in place"
    )]
    RestoreIncomplete {
        receipt_id: String,
        restored: u32,
        left: u32,
    },
    #[error("GRDR-LSTORE-0028: snapshot store I/O failed: {0}")]
    Io(String),
    #[error("GRDR-LSTORE-0029: snapshot record is unknown or unreadable: {0}")]
    Record(String),
    #[error("GRDR-LSTORE-0030: not a regular file: {0}")]
    NotRegular(String),
    #[error("GRDR-LSTORE-0031: session already has snapshot {0}")]
    SessionHasSnapshot(String),
}

impl BaselineError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Root(_) => "GRDR-LSTORE-0020",
            Self::TooManyFiles { .. } => "GRDR-LSTORE-0021",
            Self::BadPath(_) => "GRDR-LSTORE-0022",
            Self::FileTooLarge { .. } => "GRDR-LSTORE-0023",
            Self::SnapshotFull { .. } => "GRDR-LSTORE-0024",
            Self::NoRecordingSnapshot => "GRDR-LSTORE-0025",
            Self::WrongState { .. } => "GRDR-LSTORE-0026",
            Self::RestoreIncomplete { .. } => "GRDR-LSTORE-0027",
            Self::Io(_) => "GRDR-LSTORE-0028",
            Self::Record(_) => "GRDR-LSTORE-0029",
            Self::NotRegular(_) => "GRDR-LSTORE-0030",
            Self::SessionHasSnapshot(_) => "GRDR-LSTORE-0031",
        }
    }

    fn next_step(&self) -> &'static str {
        match self {
            Self::Root(_) | Self::BadPath(_) | Self::NotRegular(_) => {
                "Check the path names a regular file or directory inside the workspace."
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

impl From<BaselineError> for CodedError {
    fn from(err: BaselineError) -> Self {
        Self::new(err.code(), err.to_string(), err.next_step())
    }
}
