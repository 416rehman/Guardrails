// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashMap;
use std::sync::Mutex;

use rusqlite::Connection;

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{CODE_LAKE_IO, LakeRecord, OrgId};

use crate::crypto::{SessionKeyLookup, load_session_key, open_content_fields};

type SessionKeyId = (String, String);

/// Opens the sealed content of rows with the session keys of one query.
///
/// Each session key is loaded once per query, under one brief catalogue lock, and the content is
/// opened after the lock is released.
pub(crate) struct ContentOpener<'a> {
    catalogue: &'a Mutex<Connection>,
    org_kek: &'a AeadKey,
    keys: Mutex<HashMap<SessionKeyId, SessionKeyLookup>>,
}

impl<'a> ContentOpener<'a> {
    pub(crate) fn new(catalogue: &'a Mutex<Connection>, org_kek: &'a AeadKey) -> Self {
        Self {
            catalogue,
            org_kek,
            keys: Mutex::new(HashMap::new()),
        }
    }

    /// Replaces each record's sealed content with its plaintext, or clears it when the session key
    /// is destroyed or unknown. Returns, per record, whether its session was crypto-shredded.
    pub(crate) fn open(
        &self,
        org_id: &OrgId,
        records: &mut [LakeRecord],
    ) -> Result<Vec<bool>, CodedError> {
        self.prime(
            records
                .iter()
                .map(|rec| (org_id, rec.root_session_id.as_str())),
        )?;
        records
            .iter_mut()
            .map(|rec| self.open_one(org_id, rec))
            .collect()
    }

    /// Loads the keys of the given `(organisation, root session)` pairs that are not cached yet,
    /// under one catalogue lock.
    pub(crate) fn prime<'r>(
        &self,
        sessions: impl Iterator<Item = (&'r OrgId, &'r str)>,
    ) -> Result<(), CodedError> {
        let missing: Vec<SessionKeyId> = {
            let keys = self.keys.lock().map_err(|_| poisoned())?;
            let mut wanted: Vec<SessionKeyId> = sessions
                .map(|(org, session)| (org.as_str().to_string(), session.to_string()))
                .filter(|id| !keys.contains_key(id))
                .collect();
            wanted.sort();
            wanted.dedup();
            wanted
        };
        if missing.is_empty() {
            return Ok(());
        }
        let loaded = {
            let conn = self.catalogue.lock().map_err(|_| poisoned())?;
            missing
                .into_iter()
                .map(|id| {
                    OrgId::new(&id.0)
                        .and_then(|org| load_session_key(&conn, self.org_kek, &org, &id.1))
                        .map(|state| (id, state))
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        self.keys.lock().map_err(|_| poisoned())?.extend(loaded);
        Ok(())
    }

    /// Opens one record whose session key was primed. Returns whether its session is shredded.
    pub(crate) fn open_one(
        &self,
        org_id: &OrgId,
        rec: &mut LakeRecord,
    ) -> Result<bool, CodedError> {
        let keys = self.keys.lock().map_err(|_| poisoned())?;
        let state = keys
            .get(&(org_id.as_str().to_string(), rec.root_session_id.clone()))
            .unwrap_or(&SessionKeyLookup::Missing);
        match state {
            SessionKeyLookup::Active(key) if !rec.content_fields.is_empty() => {
                rec.content_fields =
                    open_content_fields(key, org_id, &rec.event_id, &rec.content_fields)?;
            }
            _ => rec.content_fields.clear(),
        }
        Ok(matches!(
            state,
            SessionKeyLookup::Erased | SessionKeyLookup::RetentionDestroyed
        ))
    }
}

fn poisoned() -> CodedError {
    CodedError::new(
        CODE_LAKE_IO,
        "Lake session key cache mutex poisoned.",
        "Restart storage subsystem.",
    )
}
