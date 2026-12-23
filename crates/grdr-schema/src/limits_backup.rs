// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u32, req_u64, req_usize};
use crate::limits_types::LimitsError;

pub(crate) const BACKUP_SECTION: &str = "server.backup";

macro_rules! backup_limits {
    ($($field:ident: $ty:ty => $read:ident),+ $(,)?) => {
        pub(crate) const BACKUP_KEYS: &[&str] = &[$(stringify!($field)),+];

        /// Bounds of `grdr server backup`, `restore` and `verify`, and of the backup drill.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub struct ServerBackupLimits {
            $(pub $field: $ty,)+
        }

        pub(crate) fn parse(sections: &SectionMap<'_>) -> Result<ServerBackupLimits, LimitsError> {
            Ok(ServerBackupLimits {
                $($field: $read(sections, BACKUP_SECTION, stringify!($field))?,)+
            })
        }

        pub(crate) fn validate(limits: &ServerBackupLimits) -> Result<(), LimitsError> {
            $(if limits.$field == 0 {
                return Err(LimitsError::InvalidBound {
                    key: format!("{BACKUP_SECTION}.{}", stringify!($field)),
                    reason: "must be positive".to_owned(),
                });
            })+
            Ok(())
        }
    };
}

backup_limits! {
    chunk_bytes: usize => req_usize,
    kdf_iterations: u32 => req_u32,
    passphrase_min_bytes: usize => req_usize,
    passphrase_max_bytes: usize => req_usize,
    max_manifest_bytes: usize => req_usize,
    max_entries: usize => req_usize,
    max_state_log_record_bytes: usize => req_usize,
    max_state_log_records: usize => req_usize,
    restore_max_age_days: u64 => req_u64,
}
