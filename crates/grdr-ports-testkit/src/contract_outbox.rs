// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_ports::{
    OrgId, OutboxConfigSnapshot, OutboxDeadLetterRow, OutboxDestinationRow, OutboxImportPort,
    SingleCtx,
};
use serde_json::Value;

/// What every `OutboxImportPort` must do: read back what it imported in identifier byte
/// order across bounded dead-letter pages, keep each organisation's rows to itself, count
/// them, replace rather than duplicate on a second import, and converge across chunks.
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
    let config = OutboxConfigSnapshot {
        destinations: vec![
            destination("a-sink", "https://a.example/t"),
            destination("b-sink", "https://b.example/t"),
        ],
        egress_json: Some(r#"{"allow":["a.example"]}"#.to_owned()),
    };
    let long_reason = "x".repeat(800);
    let dlq = [
        dead_letter_with_reason("item-1", "x"),
        dead_letter_with_reason("item-2", "x"),
        dead_letter_with_reason("item-3", &long_reason),
    ];
    let export_cfg = |ctx: &SingleCtx| port.export_outbox_config(ctx).map_err(|e| e.to_string());
    if !export_cfg(&a)?.is_empty() || !export_all_dead_letters(port, &a, 4096, 100)?.is_empty() {
        return Err("expected an empty outbox before the import".into());
    }
    for _ in 0..2 {
        port.import_outbox_config(&a, &config)
            .map_err(|e| e.to_string())?;
        port.import_dead_letter_batch(&a, None, &dlq[..2], false)
            .map_err(|e| e.to_string())?;
        port.import_dead_letter_batch(&a, Some("item-2"), &dlq[2..], true)
            .map_err(|e| e.to_string())?;
    }
    let read_cfg = export_cfg(&a)?;
    let read_dlq = export_all_dead_letters(port, &a, 100, 1)?;
    let expected_count = config.row_count().saturating_add(dlq.len());
    if read_cfg.row_count().saturating_add(read_dlq.len()) != expected_count {
        return Err(format!(
            "expected {expected_count} rows after a repeated chunked import, read {}",
            read_cfg.row_count().saturating_add(read_dlq.len())
        ));
    }
    let ids: Vec<&str> = read_cfg
        .destinations
        .iter()
        .map(|d| d.destination_id.as_str())
        .collect();
    if ids != ["a-sink", "b-sink"] {
        return Err(format!(
            "expected destinations in identifier order, read {ids:?}"
        ));
    }
    if read_dlq != dlq || read_cfg.egress_json != config.egress_json {
        return Err("dead letters or egress settings did not read back unchanged".into());
    }
    // Tight byte cap smaller than one row must still admit one row per page.
    let single = port
        .export_dead_letter_batch(&a, None, 8, 10)
        .map_err(|e| e.to_string())?;
    if single != dlq[..1] {
        return Err("tight byte cap must still admit the first dead letter".into());
    }
    // Byte cap between two small rows and the third larger row splits the page without hitting max_rows.
    let page_one = port
        .export_dead_letter_batch(&a, None, 600, 10)
        .map_err(|e| e.to_string())?;
    let page_two = port
        .export_dead_letter_batch(&a, Some("item-2"), 600, 10)
        .map_err(|e| e.to_string())?;
    if page_one != dlq[..2] || page_two != dlq[2..] {
        return Err("byte-bounded export must split before exceeding max_bytes".into());
    }
    for (got, want) in read_cfg.destinations.iter().zip(&config.destinations) {
        if json(&got.spec_json)? != json(&want.spec_json)? {
            return Err(format!("destination `{}` changed", want.destination_id));
        }
    }
    if !export_cfg(&b)?.is_empty() || !export_all_dead_letters(port, &b, 4096, 100)?.is_empty() {
        return Err("another organisation read the imported rows".into());
    }
    let counted = port.count_outbox_rows(&a).map_err(|e| e.to_string())?;
    if counted != expected_count {
        return Err(format!(
            "expected {expected_count} rows counted, counted {counted}"
        ));
    }
    let smaller_cfg = OutboxConfigSnapshot {
        destinations: vec![destination("b-sink", "https://b.example/moved")],
        egress_json: None,
    };
    port.import_outbox_config(&a, &smaller_cfg)
        .map_err(|e| e.to_string())?;
    // Convergence across chunks: remove `item-1`, keep `item-2`, then remove tail `item-3`.
    port.import_dead_letter_batch(&a, None, &dlq[1..2], false)
        .map_err(|e| e.to_string())?;
    port.import_dead_letter_batch(&a, Some("item-2"), &[], true)
        .map_err(|e| e.to_string())?;
    let read_cfg = export_cfg(&a)?;
    let read_dlq = export_all_dead_letters(port, &a, 4096, 10)?;
    let ids: Vec<&str> = read_cfg
        .destinations
        .iter()
        .map(|d| d.destination_id.as_str())
        .collect();
    if ids != ["b-sink"] || read_dlq != dlq[1..2] || read_cfg.egress_json.is_some() {
        return Err("a second, smaller chunked import did not converge".into());
    }
    for (got, want) in read_cfg.destinations.iter().zip(&smaller_cfg.destinations) {
        if json(&got.spec_json)? != json(&want.spec_json)? {
            return Err("a second import did not replace the destination's settings".into());
        }
    }
    if port.count_outbox_rows(&b).map_err(|e| e.to_string())? != 0 {
        return Err("another organisation counted the imported rows".into());
    }
    port.import_dead_letter_batch(&a, None, &[], true)
        .map_err(|e| e.to_string())?;
    if !export_all_dead_letters(port, &a, 4096, 10)?.is_empty() {
        return Err("final empty dead-letter batch did not clear all dead letters".into());
    }
    Ok(())
}

fn export_all_dead_letters(
    port: &dyn OutboxImportPort,
    ctx: &SingleCtx,
    max_bytes: usize,
    max_rows: usize,
) -> Result<Vec<OutboxDeadLetterRow>, String> {
    let mut all = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = port
            .export_dead_letter_batch(ctx, after.as_deref(), max_bytes, max_rows)
            .map_err(|e| e.to_string())?;
        if page.is_empty() {
            break;
        }
        after = page.last().map(|r| r.item_id.clone());
        all.extend(page);
    }
    Ok(all)
}

fn destination(id: &str, url: &str) -> OutboxDestinationRow {
    OutboxDestinationRow {
        destination_id: id.to_owned(),
        spec_json: format!(r#"{{"destination_id":"{id}","endpoint_url":"{url}","paused":false}}"#)
            .into(),
    }
}

fn dead_letter_with_reason(item: &str, reason: &str) -> OutboxDeadLetterRow {
    OutboxDeadLetterRow {
        item_id: item.to_owned(),
        entry_json: format!(
            r#"{{"item_id":"{item}","destination_id":"b-sink","reason":"{reason}"}}"#
        )
        .into(),
        dead_lettered_at_secs: 1_700_000_000,
    }
}

fn json(raw: &str) -> Result<Value, String> {
    serde_json::from_str(raw).map_err(|e| e.to_string())
}
