// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! `SL14`: the Activity field registry never groups, ranks or sorts a person field and
//! never filters on a content field.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use grdr_proto::descriptor::{DescriptorSet, load_embedded_descriptor_set};
use grdr_schema_lint::{LintFinding, check_descriptor_set};

type TestRes = Result<(), Box<dyn Error>>;

const ACTIVITY_FILE: &str = "grdr/api/activity/v1alpha1/activity.proto";
const GROUPABLE_TAG: u64 = 50007;
const FILTERABLE_TAG: u64 = 50005;
const SORTABLE_TAG: u64 = 50006;
const BUBBLEUP_TAG: u64 = 50009;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn push_varint_opt(buf: &mut Vec<u8>, tag: u64, val: u64) {
    for mut n in [tag << 3, val] {
        while n >= 0x80 {
            buf.push(((n & 0x7f) as u8) | 0x80);
            n >>= 7;
        }
        buf.push(n as u8);
    }
}

fn mark(set: &mut DescriptorSet, field: &str, tag: u64) -> TestRes {
    let file = set
        .files
        .iter_mut()
        .find(|f| f.name == ACTIVITY_FILE)
        .ok_or("activity.proto in descriptor set")?;
    let msg = file
        .messages
        .iter_mut()
        .find(|m| m.name == "ActivityEvent")
        .ok_or("ActivityEvent message")?;
    let target = msg
        .fields
        .iter_mut()
        .find(|f| f.name == field)
        .ok_or("field in ActivityEvent")?;
    push_varint_opt(&mut target.raw_options, tag, 1);
    Ok(())
}

fn lint(set: &DescriptorSet) -> Result<Vec<LintFinding>, Box<dyn Error>> {
    let root = repo_root();
    let foreign = fs::read_to_string(root.join("crates/grdr-schema-lint/foreign_files.toml"))?;
    let brand = fs::read_to_string(root.join("contracts/interface/brand/brand.toml"))?;
    let surfaces = fs::read_to_string(root.join("contracts/surfaces.toml"))?;
    let disk_paths: Vec<String> = set
        .files
        .iter()
        .filter(|f| f.name.starts_with("grdr/"))
        .map(|f| f.name.clone())
        .collect();
    let mut findings = Vec::new();
    check_descriptor_set(set, &disk_paths, &foreign, &brand, &surfaces, &mut findings)?;
    Ok(findings)
}

fn sl14_on(findings: &[LintFinding], field: &str) -> bool {
    findings.iter().any(|f| {
        f.message.contains("SL14") && f.target.ends_with(&format!("ActivityEvent.{field}"))
    })
}

#[test]
fn live_registry_has_no_sl14_finding() -> TestRes {
    let findings = lint(&load_embedded_descriptor_set()?)?;
    let sl14: Vec<_> = findings
        .iter()
        .filter(|f| f.message.contains("SL14"))
        .collect();
    if sl14.is_empty() {
        Ok(())
    } else {
        Err(format!("unexpected SL14 findings: {sl14:?}").into())
    }
}

#[test]
fn groupable_or_bubbleup_person_field_fails() -> TestRes {
    let mut set = load_embedded_descriptor_set()?;
    mark(&mut set, "user_id", GROUPABLE_TAG)?;
    mark(&mut set, "user_display", BUBBLEUP_TAG)?;
    let findings = lint(&set)?;
    if sl14_on(&findings, "user_id") && sl14_on(&findings, "user_display") {
        Ok(())
    } else {
        Err(format!("expected SL14 on user_id and user_display, got {findings:?}").into())
    }
}

#[test]
fn sortable_person_field_in_analytics_message_fails() -> TestRes {
    let mut set = load_embedded_descriptor_set()?;
    mark(&mut set, "user_id", SORTABLE_TAG)?;
    let findings = lint(&set)?;
    if sl14_on(&findings, "user_id") {
        Ok(())
    } else {
        Err(format!("expected SL14 on sortable user_id, got {findings:?}").into())
    }
}

#[test]
fn filterable_content_field_fails() -> TestRes {
    let mut set = load_embedded_descriptor_set()?;
    mark(&mut set, "target", FILTERABLE_TAG)?;
    let findings = lint(&set)?;
    if sl14_on(&findings, "target") {
        Ok(())
    } else {
        Err(format!("expected SL14 on filterable target, got {findings:?}").into())
    }
}
