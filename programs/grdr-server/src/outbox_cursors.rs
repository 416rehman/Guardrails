// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::CodedError;
use grdr_ports::OrgId;
use rusqlite::{OptionalExtension, params};

use super::store::{OutboxStore, sql_err};

/// What a stored cursor belongs to. Each scope owns its own keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorScope {
    Poller,
}

impl CursorScope {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Poller => "poller",
        }
    }
}

impl OutboxStore {
    pub fn load_cursor(
        &self,
        org_id: &OrgId,
        scope: CursorScope,
        key: &str,
    ) -> Result<Option<String>, CodedError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT value_json FROM outbox_cursor
             WHERE organisation_id = ?1 AND scope = ?2 AND cursor_key = ?3",
            params![org_id.as_str(), scope.as_str(), key],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(sql_err)
    }

    pub fn save_cursor(
        &self,
        org_id: &OrgId,
        scope: CursorScope,
        key: &str,
        value_json: &str,
    ) -> Result<(), CodedError> {
        self.bind_organisation(org_id)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO outbox_cursor (organisation_id, scope, cursor_key, value_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(organisation_id, scope, cursor_key)
             DO UPDATE SET value_json = excluded.value_json",
            params![org_id.as_str(), scope.as_str(), key, value_json],
        )
        .map_err(sql_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::StorageBackend;

    #[test]
    fn cursors_are_scoped_by_organisation_scope_and_key() {
        let (_, store) = super::super::bootstrap::open_journal_and_store(&StorageBackend::Memory)
            .expect("store");
        let org_a = OrgId::new("org_a").expect("org");
        let org_b = OrgId::new("org_b").expect("org");
        assert_eq!(
            store
                .load_cursor(&org_a, CursorScope::Poller, "src")
                .expect("load"),
            None
        );
        store
            .save_cursor(&org_a, CursorScope::Poller, "src", "\"a\"")
            .expect("save");
        store
            .save_cursor(&org_a, CursorScope::Poller, "src", "\"b\"")
            .expect("overwrite");
        assert_eq!(
            store
                .load_cursor(&org_a, CursorScope::Poller, "src")
                .expect("load")
                .as_deref(),
            Some("\"b\"")
        );
        assert_eq!(
            store
                .load_cursor(&org_b, CursorScope::Poller, "src")
                .expect("load"),
            None
        );
        assert_eq!(
            store
                .load_cursor(&org_a, CursorScope::Poller, "other")
                .expect("load"),
            None
        );
    }
}
