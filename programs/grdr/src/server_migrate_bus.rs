// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::path::Path;

use grdr_bus_log::SqliteLogBus;
use grdr_crypto::{Sha256Hasher, sha256_hex};
use grdr_model::CodedError;
use grdr_ports::{BusAppendMessage, BusMessage, BusPort, OrgId, SingleCtx, TenantCtx};

use crate::server_migrate::source::{migrate_sql_err, open_sqlite_readonly, table_exists};
use crate::server_migrate::state::{DigestAlgorithm, ParityRecord};
use crate::server_migrate::{CODE_MIGRATE_SOURCE_INVALID, CODE_MIGRATE_TARGET_NOT_EMPTY};

/// JetStream deduplicates on this header, and a resumed run skips messages carrying it.
const MSG_ID_HEADER: &str = "Nats-Msg-Id";
/// Headers the bus transport owns; they never cross an adapter boundary unchanged.
const TRANSPORT_HEADER_PREFIX: &str = "x-grdr-";

/// One organisation's partition of one stream in the source bus.
#[derive(Debug, Clone)]
pub(super) struct Partition {
    org: OrgId,
    stream: String,
    partition: u32,
}

impl Partition {
    fn msg_id(&self, source_offset: u64) -> String {
        format!("{}{source_offset}", self.msg_id_prefix())
    }

    fn msg_id_prefix(&self) -> String {
        format!(
            "migrate/{}/{}/p{}/",
            self.org.as_str(),
            self.stream,
            self.partition
        )
    }
}

/// Every (organisation, stream, partition) the source bus holds messages for.
pub(super) fn source_partitions(bus_path: &Path) -> Result<Vec<Partition>, CodedError> {
    let conn = open_sqlite_readonly(bus_path)?;
    if !table_exists(&conn, "bus_message")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT DISTINCT organisation_id, stream, partition FROM bus_message ORDER BY 1, 2, 3",
        )
        .map_err(migrate_sql_err)?;
    let rows: Vec<(String, String, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(migrate_sql_err)?
        .collect::<Result<_, _>>()
        .map_err(migrate_sql_err)?;
    rows.into_iter()
        .map(|(org, stream, raw)| {
            let partition = u32::try_from(raw).map_err(|_| {
                CodedError::new(
                    CODE_MIGRATE_SOURCE_INVALID,
                    format!("Invalid bus partition {raw} for `{org}`/{stream}."),
                    "Repair bus_message partition values in bus.sqlite3.",
                )
            })?;
            Ok(Partition {
                org: OrgId::new(org)?,
                stream,
                partition,
            })
        })
        .collect()
}

/// Refuses a target bus that already holds messages for any source partition.
pub(super) fn ensure_target_empty(
    target: &dyn BusPort,
    partitions: &[Partition],
) -> Result<(), CodedError> {
    for p in partitions {
        let read = TenantCtx::Single(SingleCtx::new(p.org.clone()));
        if !target
            .fetch(&read, &p.stream, p.partition, None, 1)?
            .is_empty()
        {
            return Err(CodedError::new(
                CODE_MIGRATE_TARGET_NOT_EMPTY,
                format!(
                    "The target bus already holds `{}` messages for organisation `{}` (partition {}).",
                    p.stream,
                    p.org.as_str(),
                    p.partition
                ),
                "Migrate into an empty NATS account, or pass --resume to finish a run this tool started.",
            ));
        }
    }
    Ok(())
}

/// Replays every message no consumer group has committed yet onto the target bus in offset
/// order, keeping its delegation and append time, and verifies the target's copy. Each
/// message carries a `Nats-Msg-Id` derived from its source offset, so a resumed run
/// appends only what is missing.
pub(super) fn replay_unconsumed_tail(
    bus_path: &Path,
    partitions: &[Partition],
    target: Option<&dyn BusPort>,
    batch: usize,
) -> Result<ParityRecord, CodedError> {
    let src = SqliteLogBus::open(bus_path)?;
    let mut source = Transcript::default();
    let mut replayed = Transcript::default();
    for p in partitions {
        let read = TenantCtx::Single(SingleCtx::new(p.org.clone()));
        let present = match target {
            Some(bus) => replayed_ids(bus, &read, p, batch)?,
            None => BTreeSet::new(),
        };
        let mut after = committed_floor(bus_path, &p.stream, p.partition)?;
        loop {
            let page = src.fetch(&read, &p.stream, p.partition, after, batch)?;
            let Some(last) = page.last() else {
                break;
            };
            after = Some(last.offset);
            source.add_all(&page);
            if let Some(bus) = target {
                let missing: Vec<&BusMessage> = page
                    .iter()
                    .filter(|m| !present.contains(&p.msg_id(m.offset)))
                    .collect();
                append_preserving(bus, p, &missing)?;
            }
            if page.len() < batch {
                break;
            }
        }
        if let Some(bus) = target {
            replayed.add_all(&read_replayed(bus, &read, p, batch)?);
        }
    }
    Ok(ParityRecord {
        item: "bus_tail".into(),
        digest_algorithm: DigestAlgorithm::Sha256,
        source_count: source.count,
        target_count: replayed.count,
        source_digest: source.digest(),
        target_digest: if target.is_some() {
            replayed.digest()
        } else {
            String::new()
        },
    })
}

/// Appends runs of messages that share a delegation and append time, so the target keeps
/// both exactly.
fn append_preserving(
    bus: &dyn BusPort,
    p: &Partition,
    messages: &[&BusMessage],
) -> Result<(), CodedError> {
    for run in messages.chunk_by(|a, b| {
        a.delegation_id == b.delegation_id
            && a.delegation_epoch == b.delegation_epoch
            && a.appended_at_ms == b.appended_at_ms
    }) {
        let Some(first) = run.first() else {
            continue;
        };
        let ctx = match (&first.delegation_id, first.delegation_epoch) {
            (Some(id), Some(epoch)) => SingleCtx::with_delegation(p.org.clone(), id, epoch)?,
            _ => SingleCtx::new(p.org.clone()),
        };
        let batch: Vec<BusAppendMessage> = run
            .iter()
            .map(|m| {
                let mut headers = m.headers.clone();
                headers.retain(|k, _| !k.eq_ignore_ascii_case(MSG_ID_HEADER));
                headers.insert(MSG_ID_HEADER.into(), p.msg_id(m.offset));
                BusAppendMessage {
                    key: m.key.clone(),
                    headers,
                    payload: m.payload.clone(),
                }
            })
            .collect();
        bus.append(&ctx, &p.stream, p.partition, &batch, first.appended_at_ms)?;
    }
    Ok(())
}

/// Messages an earlier or this run replayed into the target partition, in target order.
fn read_replayed(
    bus: &dyn BusPort,
    read: &TenantCtx,
    p: &Partition,
    batch: usize,
) -> Result<Vec<BusMessage>, CodedError> {
    let prefix = p.msg_id_prefix();
    let mut out = Vec::new();
    let mut after = None;
    loop {
        let page = bus.fetch(read, &p.stream, p.partition, after, batch)?;
        let Some(last) = page.last() else {
            return Ok(out);
        };
        after = Some(last.offset);
        let full = page.len() >= batch;
        out.extend(
            page.into_iter()
                .filter(|m| msg_id(m).is_some_and(|id| id.starts_with(&prefix))),
        );
        if !full {
            return Ok(out);
        }
    }
}

fn replayed_ids(
    bus: &dyn BusPort,
    read: &TenantCtx,
    p: &Partition,
    batch: usize,
) -> Result<BTreeSet<String>, CodedError> {
    Ok(read_replayed(bus, read, p, batch)?
        .iter()
        .filter_map(|m| msg_id(m).map(str::to_string))
        .collect())
}

fn msg_id(m: &BusMessage) -> Option<&str> {
    m.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(MSG_ID_HEADER))
        .map(|(_, v)| v.as_str())
}

/// The lowest offset every consumer group has committed, or `None` when any group (or no
/// group at all) has yet to consume the partition.
fn committed_floor(
    bus_path: &Path,
    stream: &str,
    partition: u32,
) -> Result<Option<u64>, CodedError> {
    let conn = open_sqlite_readonly(bus_path)?;
    if !table_exists(&conn, "bus_consumer")? {
        return Ok(None);
    }
    let (groups, uncommitted, floor): (i64, i64, Option<i64>) = conn
        .query_row(
            "SELECT COUNT(*), SUM(committed_offset IS NULL), MIN(committed_offset)
             FROM bus_consumer WHERE stream = ?1 AND partition = ?2",
            rusqlite::params![stream, i64::from(partition)],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                    r.get(2)?,
                ))
            },
        )
        .map_err(migrate_sql_err)?;
    if groups == 0 || uncommitted > 0 {
        return Ok(None);
    }
    Ok(floor.and_then(|f| u64::try_from(f).ok()))
}

/// A running digest over everything a replayed message must keep: organisation, stream,
/// partition, key, payload, application headers, delegation and append time.
#[derive(Default)]
struct Transcript {
    count: u64,
    hasher: Sha256Hasher,
}

impl Transcript {
    fn add_all(&mut self, messages: &[BusMessage]) {
        for m in messages {
            self.count = self.count.saturating_add(1);
            let fields = [
                m.organisation_id.as_str().to_string(),
                m.stream.clone(),
                m.partition.to_string(),
                m.key.clone(),
                sha256_hex(&m.payload),
                m.delegation_id.clone().unwrap_or_default(),
                m.delegation_epoch
                    .map(|e| e.to_string())
                    .unwrap_or_default(),
                m.appended_at_ms.to_string(),
            ];
            for field in fields {
                self.hasher.update(field.as_bytes());
                self.hasher.update(&[0x1f]);
            }
            for (k, v) in m.headers.iter().filter(|(k, _)| is_application_header(k)) {
                self.hasher.update(k.as_bytes());
                self.hasher.update(b"=");
                self.hasher.update(v.as_bytes());
                self.hasher.update(&[0x1f]);
            }
            self.hasher.update(&[0x1e]);
        }
    }

    fn digest(self) -> String {
        self.hasher.finalize_hex()
    }
}

fn is_application_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !lower.eq_ignore_ascii_case(MSG_ID_HEADER) && !lower.starts_with(TRANSPORT_HEADER_PREFIX)
}
