// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! What `grdr install apply` did last, kept in the state folder so `grdr doctor` can show a failed
//! silent install.

use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::fs_safe::{atomic_write_bytes, read_bounded_utf8};

pub const INSTALL_APPLY_RECORD_FILE: &str = "install-apply.json";

/// How the last apply ended. A failure leaves the machine standalone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum InstallApplyRecord {
    Applied {
        source: String,
        enrolled: bool,
        applied_at: Timestamp,
    },
    Failed {
        code: String,
        reason: String,
        source: String,
        failed_at: Timestamp,
    },
}

impl InstallApplyRecord {
    pub fn write(&self, state_dir: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        atomic_write_bytes(&state_dir.join(INSTALL_APPLY_RECORD_FILE), &bytes, true)
            .map_err(|e| e.to_string())
    }

    /// The last record in `state_dir`, or `None` when no apply ran or the file is unreadable.
    #[must_use]
    pub fn read(state_dir: &Path, max_bytes: u64) -> Option<Self> {
        let path = state_dir.join(INSTALL_APPLY_RECORD_FILE);
        let raw = read_bounded_utf8(&path, max_bytes).ok()?;
        serde_json::from_str(&raw).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_apply_survives_a_restart_of_the_reader() {
        let dir = std::env::temp_dir().join(format!(
            "grdr-install-status-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).expect("state dir");
        assert_eq!(InstallApplyRecord::read(&dir, 4096), None);
        let record = InstallApplyRecord::Failed {
            code: "GRDR-INST-0001".to_owned(),
            reason: "unknown key".to_owned(),
            source: "install.toml".to_owned(),
            failed_at: Timestamp::now(),
        };
        record.write(&dir).expect("write");
        assert_eq!(InstallApplyRecord::read(&dir, 4096), Some(record));
        std::fs::write(dir.join(INSTALL_APPLY_RECORD_FILE), "{").expect("corrupt");
        assert_eq!(InstallApplyRecord::read(&dir, 4096), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
