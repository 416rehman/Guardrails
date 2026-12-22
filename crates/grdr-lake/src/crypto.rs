// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension};
use zeroize::Zeroizing;

use grdr_crypto::{AeadKey, SigningKeypair, open_token, seal_token, sha256_digest};
use grdr_model::CodedError;
use grdr_ports::{CODE_LAKE_IO, LakeBatch, OrgId, RetentionClass};

use crate::memtable::{ArchiveState, PendingTailBatch};
use crate::schema::lake_sql_err;

const SESSION_KEY_DOMAIN: &str = "lake.session_key.v1";
const CONTENT_SEAL_DOMAIN: &str = "lake.content.v1";
const RETIRE_RECORD_PREFIX: &str = "retire-";
const MIN_LAKE_YEAR: i16 = 1970;
const MAX_LAKE_YEAR: i16 = 9999;

#[derive(Debug, Clone)]
pub(crate) enum SessionKeyLookup {
    Active(AeadKey),
    Erased,
    RetentionDestroyed,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionDestruction {
    None,
    Erased,
    RetentionDestroyed,
}

fn classify_destruction(destruction_record_id: Option<&str>) -> SessionDestruction {
    if destruction_record_id.is_some_and(|id| id.starts_with(RETIRE_RECORD_PREFIX)) {
        SessionDestruction::RetentionDestroyed
    } else {
        SessionDestruction::Erased
    }
}

fn lookup_from_destruction(kind: SessionDestruction) -> SessionKeyLookup {
    match kind {
        SessionDestruction::Erased => SessionKeyLookup::Erased,
        SessionDestruction::RetentionDestroyed => SessionKeyLookup::RetentionDestroyed,
        SessionDestruction::None => SessionKeyLookup::Missing,
    }
}

pub(crate) fn ensure_session_key(
    conn: &Connection,
    org_kek: &AeadKey,
    org_id: &OrgId,
    root_session_id: &str,
    now_ms: i64,
) -> Result<SessionKeyLookup, CodedError> {
    let existing: Option<(String, String, Option<String>)> = conn
        .query_row(
            "SELECT state, wrapped_key, destruction_record_id FROM lake_content_keys
             WHERE organisation_id = ?1 AND root_session_id = ?2",
            rusqlite::params![org_id.as_str(), root_session_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(lake_sql_err)?;

    if let Some((state, wrapped, record_id)) = existing {
        if state == "destroyed" {
            return Ok(lookup_from_destruction(classify_destruction(
                record_id.as_deref(),
            )));
        }
        let key = unwrap_session_key(org_kek, org_id, root_session_id, &wrapped)?;
        return Ok(SessionKeyLookup::Active(key));
    }

    let kp = SigningKeypair::generate().map_err(|e| {
        CodedError::new(
            CODE_LAKE_IO,
            format!("Failed generating session content key: {e}"),
            "Verify OS entropy availability.",
        )
    })?;
    let seed_b64 = Zeroizing::new(kp.seed_b64());
    let aad = build_aad(&[org_id.as_str(), root_session_id]);
    let wrapped =
        seal_token(org_kek, SESSION_KEY_DOMAIN, &aad, seed_b64.as_bytes()).map_err(|e| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Failed wrapping session content key: {e}"),
                "Check organisation KEK configuration.",
            )
        })?;
    let key_id = format!("sck-{}", kp.key_id());
    let destroy_after_ms = now_ms.saturating_add(RetentionClass::Content.retention_ms());
    conn.execute(
        "INSERT INTO lake_content_keys (
            organisation_id, root_session_id, key_id, wrapped_key,
            created_at_ms, destroy_after_ms, state, destroyed_at_ms, destruction_record_id
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', NULL, NULL)",
        rusqlite::params![
            org_id.as_str(),
            root_session_id,
            key_id,
            wrapped,
            now_ms,
            destroy_after_ms
        ],
    )
    .map_err(lake_sql_err)?;

    Ok(SessionKeyLookup::Active(
        kp.derive_aead_key(CONTENT_SEAL_DOMAIN),
    ))
}

/// Distinguishes GDPR erasure tombstones from content retention expiry.
pub(crate) fn session_destruction_kind(
    conn: &Connection,
    org_id: &OrgId,
    root_session_id: &str,
) -> Result<SessionDestruction, CodedError> {
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT state, destruction_record_id FROM lake_content_keys
             WHERE organisation_id = ?1 AND root_session_id = ?2",
            rusqlite::params![org_id.as_str(), root_session_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(lake_sql_err)?;
    Ok(match row {
        Some((state, record_id)) if state == "destroyed" => {
            classify_destruction(record_id.as_deref())
        }
        _ => SessionDestruction::None,
    })
}

/// Returns the subset of `session_ids` with GDPR erasure tombstones in `conn`.
pub(crate) fn load_erased_sessions(
    conn: &Connection,
    org_id: &OrgId,
    session_ids: &BTreeSet<String>,
) -> Result<BTreeSet<String>, CodedError> {
    let mut erased = BTreeSet::new();
    for session_id in session_ids {
        if session_destruction_kind(conn, org_id, session_id)? == SessionDestruction::Erased {
            erased.insert(session_id.clone());
        }
    }
    Ok(erased)
}

/// Seals active content fields and scrubs erased or retention-expired records before buffering.
pub(crate) fn prepare_batch_for_append(
    conn: &Connection,
    org_kek: &AeadKey,
    org_id: &OrgId,
    batch: &LakeBatch,
) -> Result<PendingTailBatch, CodedError> {
    let mut sealed_batch = batch.clone();
    let mut erased_sessions = BTreeSet::new();
    let mut touches_destroyed = false;
    let mut has_surviving = false;
    for rec in &mut sealed_batch.records {
        let lookup = if rec.content_fields.is_empty() {
            match session_destruction_kind(conn, org_id, &rec.root_session_id)? {
                SessionDestruction::None => {
                    has_surviving = true;
                    continue;
                }
                kind => lookup_from_destruction(kind),
            }
        } else {
            ensure_session_key(
                conn,
                org_kek,
                org_id,
                &rec.root_session_id,
                rec.received_at_ms,
            )?
        };
        match lookup {
            SessionKeyLookup::Active(session_key) => {
                rec.content_fields =
                    seal_content_fields(&session_key, org_id, &rec.event_id, &rec.content_fields)?;
                has_surviving = true;
            }
            SessionKeyLookup::Erased => {
                rec.content_fields.clear();
                rec.fields.clear();
                rec.observables.clear();
                erased_sessions.insert(rec.root_session_id.clone());
                touches_destroyed = true;
            }
            SessionKeyLookup::RetentionDestroyed => {
                rec.content_fields.clear();
                touches_destroyed = true;
                has_surviving = true;
            }
            SessionKeyLookup::Missing => {
                rec.content_fields.clear();
                has_surviving = true;
            }
        }
    }
    let archive = if touches_destroyed {
        let state = if has_surviving && !sealed_batch.archive_bytes.is_empty() {
            ArchiveState::Reduced {
                digest: sha256_digest(&sealed_batch.archive_bytes),
            }
        } else {
            ArchiveState::Raw
        };
        sealed_batch.archive_bytes.clear();
        state
    } else {
        ArchiveState::Raw
    };
    Ok(PendingTailBatch {
        batch: Arc::new(sealed_batch),
        archive,
        erased_sessions,
    })
}

pub(crate) fn load_session_key(
    conn: &Connection,
    org_kek: &AeadKey,
    org_id: &OrgId,
    root_session_id: &str,
) -> Result<SessionKeyLookup, CodedError> {
    let existing: Option<(String, String, Option<String>)> = conn
        .query_row(
            "SELECT state, wrapped_key, destruction_record_id FROM lake_content_keys
             WHERE organisation_id = ?1 AND root_session_id = ?2",
            rusqlite::params![org_id.as_str(), root_session_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(lake_sql_err)?;
    match existing {
        None => Ok(SessionKeyLookup::Missing),
        Some((state, _, record_id)) if state == "destroyed" => Ok(lookup_from_destruction(
            classify_destruction(record_id.as_deref()),
        )),
        Some((_, wrapped, _)) => {
            let key = unwrap_session_key(org_kek, org_id, root_session_id, &wrapped)?;
            Ok(SessionKeyLookup::Active(key))
        }
    }
}

pub(crate) fn seal_content_fields(
    session_key: &AeadKey,
    org_id: &OrgId,
    event_id: &str,
    plaintext: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, CodedError> {
    let mut out = BTreeMap::new();
    for (field_path, val) in plaintext {
        let aad = build_aad(&[org_id.as_str(), event_id, field_path]);
        let sealed =
            seal_token(session_key, CONTENT_SEAL_DOMAIN, &aad, val.as_bytes()).map_err(|e| {
                CodedError::new(
                    CODE_LAKE_IO,
                    format!("Failed sealing content field `{field_path}`: {e}"),
                    "Check session AEAD key state.",
                )
            })?;
        out.insert(field_path.clone(), sealed);
    }
    Ok(out)
}

pub(crate) fn open_content_fields(
    session_key: &AeadKey,
    org_id: &OrgId,
    event_id: &str,
    sealed: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, CodedError> {
    let mut out = BTreeMap::new();
    for (field_path, token) in sealed {
        let aad = build_aad(&[org_id.as_str(), event_id, field_path]);
        let bytes = Zeroizing::new(
            open_token(session_key, CONTENT_SEAL_DOMAIN, &aad, token).map_err(|e| {
                CodedError::new(
                    CODE_LAKE_IO,
                    format!("Failed unsealing content field `{field_path}`: {e}"),
                    "Session key may have rotated or token was tampered.",
                )
            })?,
        );
        let text = String::from_utf8(bytes.to_vec()).map_err(|e| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Unsealed content field `{field_path}` is not valid UTF-8: {e}"),
                "Inspect sealed content integrity.",
            )
        })?;
        out.insert(field_path.clone(), text);
    }
    Ok(out)
}

pub(crate) fn derive_segment_dek(
    org_kek: &AeadKey,
    org_id: &OrgId,
    class_label: &str,
    day: &str,
) -> (String, AeadKey) {
    let key_id = format!("dek-{}-{class_label}-{day}", org_id.as_str());
    let domain = format!(
        "lake.dek.v1.{}:{}.{}:{}.{}:{}",
        org_id.as_str().len(),
        org_id.as_str(),
        class_label.len(),
        class_label,
        day.len(),
        day
    );
    (key_id, org_kek.derive_subkey(&domain))
}

pub(crate) use grdr_crypto::sha256_hex;

pub(crate) fn day_from_ms(ms: i64) -> Result<String, CodedError> {
    if ms < 0 {
        return Err(CodedError::new(
            CODE_LAKE_IO,
            format!("Lake timestamp `{ms}` cannot be negative."),
            "Supply non-negative UTC millisecond timestamps.",
        ));
    }
    let secs = ms.div_euclid(1_000);
    let ts = Timestamp::from_second(secs).map_err(|e| {
        CodedError::new(
            CODE_LAKE_IO,
            format!("Invalid lake timestamp `{ms}`: {e}"),
            "Supply UTC millisecond timestamps within valid date bounds.",
        )
    })?;
    let iso = ts.to_string();
    let Some(day) = iso.get(..10) else {
        return Err(CodedError::new(
            CODE_LAKE_IO,
            format!("Unexpected timestamp format `{iso}`."),
            "Supply UTC millisecond timestamps within 1970..=9999.",
        ));
    };
    let year: i16 = day.get(..4).and_then(|y| y.parse().ok()).ok_or_else(|| {
        CodedError::new(
            CODE_LAKE_IO,
            format!("Lake timestamp year `{day}` out of valid range."),
            "Supply UTC millisecond timestamps within 1970..=9999.",
        )
    })?;
    if !(MIN_LAKE_YEAR..=MAX_LAKE_YEAR).contains(&year) {
        return Err(CodedError::new(
            CODE_LAKE_IO,
            format!("Lake timestamp year `{year}` out of valid range."),
            "Supply UTC millisecond timestamps within 1970..=9999.",
        ));
    }
    Ok(day.to_string())
}

pub(crate) fn build_aad(parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        let len_bytes = u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes();
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(part.as_bytes());
    }
    out
}

fn unwrap_session_key(
    org_kek: &AeadKey,
    org_id: &OrgId,
    root_session_id: &str,
    wrapped: &str,
) -> Result<AeadKey, CodedError> {
    let aad = build_aad(&[org_id.as_str(), root_session_id]);
    let seed_bytes = Zeroizing::new(
        open_token(org_kek, SESSION_KEY_DOMAIN, &aad, wrapped).map_err(|e| {
            CodedError::new(
                CODE_LAKE_IO,
                format!("Failed unwrapping session content key: {e}"),
                "Check organisation KEK consistency.",
            )
        })?,
    );
    let seed_str = Zeroizing::new(String::from_utf8(seed_bytes.to_vec()).map_err(|e| {
        CodedError::new(
            CODE_LAKE_IO,
            format!("Invalid UTF-8 in wrapped session key: {e}"),
            "Inspect lake_content_keys table.",
        )
    })?);
    let kp = SigningKeypair::from_seed_b64(&seed_str).map_err(|e| {
        CodedError::new(
            CODE_LAKE_IO,
            format!("Invalid unwrapped session key seed: {e}"),
            "Inspect lake_content_keys table.",
        )
    })?;
    Ok(kp.derive_aead_key(CONTENT_SEAL_DOMAIN))
}
