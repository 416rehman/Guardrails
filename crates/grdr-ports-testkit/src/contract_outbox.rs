// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ports::{
    OrgId, OutboxDeadLetterRow, OutboxDestinationRow, OutboxImportPort, OutboxSnapshot, SingleCtx,
};
use serde_json::Value;

/// What every `OutboxImportPort` must do: read back what it imported, in order, keep each
/// organisation's rows to itself, count them, replace rather than duplicate on a second
/// import, and converge on a smaller snapshot.
pub fn assert_outbox_import_port_contract(
    port: &dyn OutboxImportPort,
    org_a: &str,
    org_b: &str,
) -> Result<(), String> {
    let ctx = |id: &str| {
        OrgId::new(id)
            .map(SingleCtx::new)
            .map_err(|e| e.to_string())
    };
    let (a, b) = (ctx(org_a)?, ctx(org_b)?);
    let snapshot = OutboxSnapshot {
        destinations: vec![
            destination("a-sink", "https://a.example/t"),
            destination("b-sink", "https://b.example/t"),
        ],
        dead_letters: vec![dead_letter("item-1"), dead_letter("item-2")],
        egress_json: Some(r#"{"allow":["a.example"]}"#.to_owned()),
    };
    let export = |ctx: &SingleCtx| port.export_outbox(ctx).map_err(|e| e.to_string());
    if !export(&a)?.is_empty() {
        return Err("expected an empty outbox before the import".into());
    }
    for _ in 0..2 {
        port.import_outbox(&a, &snapshot)
            .map_err(|e| e.to_string())?;
    }
    let read = export(&a)?;
    if read.row_count() != snapshot.row_count() {
        return Err(format!(
            "expected {} rows after a repeated import, read {}",
            snapshot.row_count(),
            read.row_count()
        ));
    }
    let ids: Vec<&str> = read
        .destinations
        .iter()
        .map(|d| d.destination_id.as_str())
        .collect();
    if ids != ["a-sink", "b-sink"] {
        return Err(format!(
            "expected destinations in identifier order, read {ids:?}"
        ));
    }
    if read.dead_letters != snapshot.dead_letters || read.egress_json != snapshot.egress_json {
        return Err("dead letters or egress settings did not read back unchanged".into());
    }
    for (got, want) in read.destinations.iter().zip(&snapshot.destinations) {
        if json(&got.spec_json)? != json(&want.spec_json)? {
            return Err(format!("destination `{}` changed", want.destination_id));
        }
    }
    if !export(&b)?.is_empty() {
        return Err("another organisation read the imported rows".into());
    }
    let counted = port.count_outbox_rows(&a).map_err(|e| e.to_string())?;
    if counted != snapshot.row_count() {
        return Err(format!(
            "expected {} rows counted, counted {counted}",
            snapshot.row_count()
        ));
    }
    let smaller = OutboxSnapshot {
        destinations: vec![destination("b-sink", "https://b.example/moved")],
        dead_letters: vec![dead_letter("item-2")],
        egress_json: None,
    };
    port.import_outbox(&a, &smaller)
        .map_err(|e| e.to_string())?;
    let read = export(&a)?;
    let ids: Vec<&str> = read
        .destinations
        .iter()
        .map(|d| d.destination_id.as_str())
        .collect();
    if ids != ["b-sink"] || read.dead_letters != smaller.dead_letters || read.egress_json.is_some()
    {
        return Err("a second, smaller import did not replace the first".into());
    }
    for (got, want) in read.destinations.iter().zip(&smaller.destinations) {
        if json(&got.spec_json)? != json(&want.spec_json)? {
            return Err("a second import did not replace the destination's settings".into());
        }
    }
    if port.count_outbox_rows(&b).map_err(|e| e.to_string())? != 0 {
        return Err("another organisation counted the imported rows".into());
    }
    Ok(())
}

fn destination(id: &str, url: &str) -> OutboxDestinationRow {
    OutboxDestinationRow {
        destination_id: id.to_owned(),
        spec_json: format!(r#"{{"destination_id":"{id}","endpoint_url":"{url}","paused":false}}"#)
            .into(),
    }
}

fn dead_letter(item: &str) -> OutboxDeadLetterRow {
    OutboxDeadLetterRow {
        item_id: item.to_owned(),
        entry_json: format!(r#"{{"item_id":"{item}","destination_id":"b-sink","reason":"x"}}"#)
            .into(),
        dead_lettered_at_secs: 1_700_000_000,
    }
}

fn json(raw: &str) -> Result<Value, String> {
    serde_json::from_str(raw).map_err(|e| e.to_string())
}
